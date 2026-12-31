"""
Auto-Carving & Recursive Scanning module for StegPwn (--carve).

When embedded or appended ZIP, GZIP, PNG, JPEG, or PDF payloads are detected,
this module extracts them into a temporary directory, unpacks archives
(trying empty password + harvested metadata/filename hints), and recursively
scans extracted files for flags.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import struct
import tarfile
import tempfile
import zipfile
import zlib
from typing import Callable

import numpy as np
from PIL import ExifTags, Image

from png_recovery import recover_png_dimensions

CARVE_SIGNATURES: list[tuple[bytes, str]] = [
    (b"PK\x03\x04", "ZIP"),
    (b"\x1f\x8b\x08", "GZIP"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"%PDF-", "PDF"),
    (b"\xff\xd8\xff", "JPEG"),
]

MAX_RECURSION_DEPTH = 3
MAX_EXTRACTED_FILES = 150
MAX_EXTRACTED_BYTES = 50 * 1024 * 1024  # 50 MB safety cap


def harvest_hints(
    img: Image.Image | None,
    raw_data: bytes,
    path: str,
    extra_hints: list[str] | None = None,
) -> list[str]:
    """
    Collect candidate archive passwords from filename, EXIF/info metadata,
    and keyword-adjacent printable strings.
    """
    candidates: list[str] = [""]
    seen: set[str] = {""}

    def _add(val: str) -> None:
        v = val.strip()
        if v and len(v) <= 64 and v not in seen:
            seen.add(v)
            candidates.append(v)

    stem = os.path.splitext(os.path.basename(path))[0]
    _add(stem)
    _add(stem.lower())
    for tok in re.findall(r"[A-Za-z0-9_@!#$%-]{3,32}", stem):
        _add(tok)

    if extra_hints:
        for h in extra_hints:
            _add(h)

    if img is not None:
        try:
            exif = img.getexif()
            if exif:
                for val in exif.values():
                    s = str(val).strip()
                    if 1 <= len(s) <= 64:
                        _add(s)
                    for tok in re.findall(r"[A-Za-z0-9_@!#$%-]{3,32}", s[:256]):
                        _add(tok)
        except Exception:
            pass

        if img.info:
            for k, v in img.info.items():
                if k in ("icc_profile", "exif"):
                    continue
                s = v.decode("latin-1", "ignore") if isinstance(v, (bytes, bytearray)) else str(v)
                if 1 <= len(s.strip()) <= 64:
                    _add(s.strip())
                for tok in re.findall(r"[A-Za-z0-9_@!#$%-]{3,32}", s[:512]):
                    _add(tok)

    # Keyword-adjacent hints in raw printable strings (e.g. "password: secret", "key=1234")
    for m in re.finditer(
        rb"(?:pass(?:word|phrase)?|pwd|key|secret|hint|zip)\s*[:=\-]\s*([\x21-\x7e]{2,48})",
        raw_data,
        re.IGNORECASE,
    ):
        _add(m.group(1).decode("latin-1", "ignore"))

    return candidates[:200]


def _slice_payload(data: bytes, off: int, kind: str) -> bytes:
    """Extract a clean byte slice for a carved file starting at `off`."""
    tail = data[off:]
    if kind == "PNG":
        iend = tail.find(b"IEND\xaeB`\x82")
        if iend != -1:
            return tail[: iend + 8]
    elif kind == "PDF":
        eof = tail.find(b"%%EOF")
        if eof != -1:
            return tail[: eof + 5]
    elif kind == "JPEG":
        eoi = tail.find(b"\xff\xd9", 2)
        if eoi != -1:
            return tail[: eoi + 2]
    return tail


def _scan_pdf_streams(
    pdf_bytes: bytes,
    regex: re.Pattern[str],
    source: str,
    check_flag: Callable,
    check_fragments: Callable,
    try_decode: Callable,
) -> None:
    """Decompress FlateDecode (zlib) streams inside a PDF and scan them for flags."""
    for idx, m in enumerate(re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, re.DOTALL)):
        raw_stream = m.group(1)
        try:
            decompressed = zlib.decompress(raw_stream)
        except Exception:
            continue
        text = decompressed.decode("latin-1", "ignore")
        if not check_flag(decompressed, regex, f"{source}:pdf_stream[{idx}]"):
            check_fragments(text, f"{source}:pdf_stream[{idx}]")
        try_decode(text, regex, f"{source}:pdf_stream[{idx}]")


def _extract_lsb_1bit(flat: np.ndarray, order: str = "big") -> bytes:
    vals = np.asarray(flat, dtype=np.uint8).ravel()
    return np.packbits(vals & 1, bitorder=order).tobytes()


def _scan_carved_image(
    img_path: str,
    regex: re.Pattern[str],
    source: str,
    check_flag: Callable,
    check_fragments: Callable,
    try_decode: Callable,
) -> None:
    """Inspect a carved/extracted image's metadata, PNG chunks, and 1-bit LSB."""
    try:
        img = Image.open(img_path)
    except Exception:
        # Attempt IHDR recovery if it's a tampered PNG
        rec = recover_png_dimensions(img_path)
        if rec is None:
            return
        print(
            f"  [+] Carved PNG recovered ({source}): "
            f"{rec.orig_width}x{rec.orig_height} -> {rec.recovered_width}x{rec.recovered_height}"
        )
        try:
            img = Image.open(rec.output_path)
        except Exception:
            return

    # Metadata / EXIF
    try:
        exif = img.getexif()
        if exif:
            for tag_id, val in exif.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                s = str(val)
                if not check_flag(s, regex, f"{source}:EXIF:{tag_name}"):
                    check_fragments(s, f"{source}:EXIF:{tag_name}")
                try_decode(s, regex, f"{source}:EXIF:{tag_name}")
    except Exception:
        pass

    if img.info:
        for k, v in img.info.items():
            if k in ("icc_profile", "exif"):
                if isinstance(v, (bytes, bytearray)):
                    check_flag(bytes(v), regex, f"{source}:info:{k}")
                continue
            s = v.decode("latin-1", "ignore") if isinstance(v, (bytes, bytearray)) else str(v)
            if not check_flag(s, regex, f"{source}:info:{k}"):
                check_fragments(s, f"{source}:info:{k}")
            try_decode(s, regex, f"{source}:info:{k}")

    # Fast 1-bit RGB LSB scan (MSB & LSB)
    if (img.format or "").upper() != "JPEG":
        try:
            rgb = np.array(img.convert("RGB"), dtype=np.uint8)
            flat = rgb.reshape(-1)
            for order in ("big", "little"):
                lsb = _extract_lsb_1bit(flat, order=order)
                check_flag(lsb, regex, f"{source}:LSB(RGB,{order})")
        except Exception:
            pass


def _find_carve_offsets(data: bytes, skip_offset_zero: bool = True) -> list[tuple[int, str]]:
    """Locate embedded ZIP, GZIP, PNG, PDF, and JPEG signatures."""
    offsets: list[tuple[int, str]] = []
    for sig, kind in CARVE_SIGNATURES:
        pos = 1 if skip_offset_zero else 0
        step = max(len(sig), 1)
        while True:
            idx = data.find(sig, pos)
            if idx == -1:
                break
            offsets.append((idx, kind))
            pos = idx + step
    offsets.sort()
    return offsets


class _CarveRunner:
    def __init__(
        self,
        regex: re.Pattern[str],
        hints: list[str],
        check_flag: Callable,
        check_fragments: Callable,
        try_decode: Callable,
        work_dir: str,
    ) -> None:
        self.regex = regex
        self.hints = hints
        self.check_flag = check_flag
        self.check_fragments = check_fragments
        self.try_decode = try_decode
        self.work_dir = work_dir
        self.seen_hashes: set[str] = set()
        self.files_extracted = 0
        self.bytes_extracted = 0

    def _can_extract(self, size: int) -> bool:
        return (
            self.files_extracted < MAX_EXTRACTED_FILES
            and self.bytes_extracted + size <= MAX_EXTRACTED_BYTES
        )

    def _write_temp(self, payload: bytes, name: str) -> str | None:
        if not self._can_extract(len(payload)):
            return None
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:80]
        self.files_extracted += 1
        self.bytes_extracted += len(payload)
        out_path = os.path.join(self.work_dir, f"{self.files_extracted:03d}_{safe_name}")
        with open(out_path, "wb") as f:
            f.write(payload)
        return out_path

    def scan_bytes(self, payload: bytes, source: str, depth: int) -> None:
        if not payload or depth > MAX_RECURSION_DEPTH:
            return
        digest = hashlib.sha256(payload).hexdigest()
        if digest in self.seen_hashes:
            return
        self.seen_hashes.add(digest)

        text = payload.decode("latin-1", "ignore")
        if not self.check_flag(payload, self.regex, source):
            self.check_fragments(text, source)
        self.try_decode(text, self.regex, source)

        # Dispatch based on magic header
        handled_archive = False
        if payload.startswith(b"PK\x03\x04"):
            handled_archive = self._handle_zip(payload, source, depth)
        elif payload.startswith(b"\x1f\x8b\x08"):
            handled_archive = self._handle_gzip(payload, source, depth)
        elif payload.startswith(b"%PDF-"):
            _scan_pdf_streams(
                payload, self.regex, source,
                self.check_flag, self.check_fragments, self.try_decode,
            )
        elif payload.startswith(b"\x89PNG\r\n\x1a\n") or payload.startswith(b"\xff\xd8\xff"):
            ext = ".png" if payload.startswith(b"\x89PNG") else ".jpg"
            img_path = self._write_temp(payload, f"carved{ext}")
            if img_path:
                _scan_carved_image(
                    img_path, self.regex, source,
                    self.check_flag, self.check_fragments, self.try_decode,
                )

        # Recurse into any nested signatures inside non-archive payloads
        if not handled_archive and depth < MAX_RECURSION_DEPTH:
            nested = _find_carve_offsets(payload, skip_offset_zero=True)
            for off, kind in nested[:10]:
                sliced = _slice_payload(payload, off, kind)
                self.scan_bytes(sliced, f"{source}->{kind}@{off}", depth + 1)

    def _handle_zip(self, payload: bytes, source: str, depth: int) -> bool:
        try:
            zf = zipfile.ZipFile(io.BytesIO(payload))
        except Exception as e:
            print(f"  [ ] ZIP parse failed ({source}): {e}")
            return False

        with zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if not infos:
                return False
            print(f"  [+] Unpacking ZIP ({source}): {len(infos)} file(s)")

            unlocked_pw: bytes | None = None
            for info in infos:
                if not self._can_extract(info.file_size):
                    print(f"  [!] Skipping {info.filename} (extraction safety limit reached)")
                    continue

                data: bytes | None = None
                is_encrypted = bool(info.flag_bits & 0x1)

                if not is_encrypted:
                    try:
                        data = zf.read(info)
                    except Exception:
                        is_encrypted = True

                if is_encrypted:
                    pw_list = ([unlocked_pw] if unlocked_pw is not None else []) + [
                        h.encode("utf-8", "ignore") for h in self.hints
                    ]
                    for pw in pw_list:
                        try:
                            data = zf.read(info, pwd=pw)
                            if unlocked_pw is None:
                                pw_disp = "<empty>" if not pw else pw.decode("utf-8", "ignore")
                                print(f"  [+] Unlocked encrypted ZIP ({source}) with password: {pw_disp}")
                            unlocked_pw = pw
                            break
                        except Exception:
                            continue

                if data is None:
                    print(f"  [!] Encrypted ZIP entry could not be unlocked: {info.filename}")
                    continue

                member_name = os.path.basename(info.filename) or "zip_entry"
                print(f"      -> Extracted {info.filename} ({len(data)} bytes)")
                self._write_temp(data, member_name)
                self.scan_bytes(data, f"{source}/{info.filename}", depth + 1)
            return True

    def _handle_gzip(self, payload: bytes, source: str, depth: int) -> bool:
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            data = decomp.decompress(payload, MAX_EXTRACTED_BYTES)
        except Exception as e:
            print(f"  [ ] GZIP decompress failed ({source}): {e}")
            return False

        if not data:
            return False
        print(f"  [+] Decompressed GZIP ({source}): {len(data)} bytes")
        self._write_temp(data, "gunzipped.bin")

        # Check if decompressed stream is a TAR archive (.tar.gz)
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                members = [m for m in tf.getmembers() if m.isfile()]
                if members:
                    print(f"  [+] Unpacking TAR inside GZIP ({source}): {len(members)} file(s)")
                    for m in members:
                        if not self._can_extract(m.size):
                            continue
                        fobj = tf.extractfile(m)
                        if fobj is None:
                            continue
                        mdata = fobj.read(MAX_EXTRACTED_BYTES)
                        print(f"      -> Extracted {m.name} ({len(mdata)} bytes)")
                        self.scan_bytes(mdata, f"{source}/{m.name}", depth + 1)
                    return True
        except Exception:
            pass

        self.scan_bytes(data, f"{source}:gunzip", depth + 1)
        return True


def carve_and_scan(
    path: str,
    img: Image.Image | None,
    regex: re.Pattern[str],
    check_flag: Callable,
    check_fragments: Callable,
    try_decode: Callable,
    appended_data: bytes | None = None,
    extra_hints: list[str] | None = None,
) -> None:
    """
    Carve embedded/appended ZIP, GZIP, PNG, JPEG, and PDF files into a temporary
    directory, unpack archives using empty + harvested passwords, and recursively
    scan all extracted content for flags.
    """
    with open(path, "rb") as f:
        raw_data = f.read()

    hints = harvest_hints(img, raw_data, path, extra_hints=extra_hints)
    embedded = _find_carve_offsets(raw_data, skip_offset_zero=True)

    if not embedded and not (appended_data and appended_data.strip(b"\x00")):
        print("  [ ] No carvable embedded or appended payloads found")
        return

    print(f"  [*] Harvested {len(hints)} password hint(s) for archive unlocking")

    with tempfile.TemporaryDirectory(prefix="stegpwn_carve_") as td:
        runner = _CarveRunner(
            regex=regex,
            hints=hints,
            check_flag=check_flag,
            check_fragments=check_fragments,
            try_decode=try_decode,
            work_dir=td,
        )

        # 1. Process appended data after EOF first
        if appended_data and appended_data.strip(b"\x00"):
            print(f"  [*] Carving appended EOF payload ({len(appended_data)} bytes)")
            runner.scan_bytes(appended_data, "carve:appended", depth=0)

        # 2. Process embedded signatures at offset > 0
        for off, kind in embedded:
            sliced = _slice_payload(raw_data, off, kind)
            print(f"  [*] Carving embedded {kind} at offset {off} (0x{off:x}, {len(sliced)} bytes)")
            runner.scan_bytes(sliced, f"carve:{kind}@{off}", depth=0)
