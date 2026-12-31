#!/usr/bin/env python3
"""
CTF Image Steganography Solver (stegpwn)
Usage: python stegtool.py <image_file> [--all] [--carve] [--prefix PREFIX] [--regex REGEX] [--steghide] [--outguess] [--wordlist FILE] [--zsteg] [--color | --no-color] [--no-anim]
       python stegtool.py [--help | -h | --man | man | --version | -V | --examples | --check-tools]
"""

import base64
import ctypes
import os
import re
import struct
import subprocess
import sys
import tempfile
import zlib

from animations import typewriter
from banner import show_banner
from carver import carve_and_scan
from cli_help import (
    APP_VERSION,
    build_parser,
    format_version,
    show_examples,
    show_manual,
    show_tool_check,
)
from png_recovery import recover_png_dimensions

__version__ = APP_VERSION

try:
    from PIL import ExifTags, Image
    import numpy as np
except ImportError:
    print("[!] Please install: pip install pillow numpy")
    sys.exit(1)

DEFAULT_FLAG_REGEX = (
    r'(?:flag|ctf|CTF|FLAG)\{[\x20-\x7a\x7c\x7e]{1,128}\}'
    r'|[A-Za-z][A-Za-z0-9_-]{2,20}\{[\x20-\x7a\x7c\x7e]{4,128}\}'
)
STANDARD_PNG_CHUNKS = {
    'IHDR', 'PLTE', 'IDAT', 'IEND',
    'cHRM', 'gAMA', 'iCCP', 'sBIT', 'sRGB', 'cICP', 'mDCV', 'cLLI',
    'bKGD', 'hIST', 'tRNS', 'pHYs', 'sPLT', 'tIME',
    'iTXt', 'tEXt', 'zTXt', 'eXIf',
    'acTL', 'fcTL', 'fdAT',
}

# Maps discovered flag string -> first source where it was found
FOUND_FLAGS: dict[str, str] = {}
USE_COLOR: bool = False


def _enable_windows_ansi() -> bool:
    """Enable Virtual Terminal Processing on Windows consoles for ANSI colors."""
    if os.name != 'nt':
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        if not (mode.value & ENABLE_VIRTUAL_TERMINAL_PROCESSING):
            if not kernel32.SetConsoleMode(handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING):
                return False
        return True
    except Exception:
        return False


def configure_color(force_color: bool = False, no_color: bool = False) -> None:
    """Configure terminal color output for Windows and Linux."""
    global USE_COLOR
    if no_color or "NO_COLOR" in os.environ:
        USE_COLOR = False
        return
    if force_color:
        _enable_windows_ansi()
        USE_COLOR = True
        return
    if sys.stdout.isatty():
        USE_COLOR = _enable_windows_ansi()
    else:
        USE_COLOR = False


def highlight_flag(flag: str) -> str:
    """Highlight a captured flag using high-contrast red ANSI styling when color is enabled."""
    if USE_COLOR:
        return f"\033[1;97;41m {flag} \033[0m"
    return flag


def style_success(text: str) -> str:
    """Style a flag capture label in bold bright red when color is enabled."""
    if USE_COLOR:
        return f"\033[1;91m{text}\033[0m"
    return text


def banner(msg: str) -> None:
    print(f"\n{'=' * 60}\n[*] {msg}\n{'=' * 60}")


def compile_regex(pattern: str | re.Pattern[str]) -> re.Pattern[str]:
    return pattern if isinstance(pattern, re.Pattern) else re.compile(pattern)


def expand_flag_regex(pattern: str, prefix: str | None = None) -> tuple[str, str | None]:
    """
    Build a flag regex from --prefix or auto-expand shorthand like 'HTB{}'
    into 'HTB\\{[\\x20-\\x7a\\x7c\\x7e]{1,128}\\}'.
    Returns (final_pattern, optional_notice).
    """
    if prefix:
        clean = prefix.rstrip('{}')
        expanded = rf'{re.escape(clean)}\{{[\x20-\x7a\x7c\x7e]{{1,128}}\}}'
        return expanded, f"Using flag prefix '{clean}' -> {expanded}"

    shorthand = re.fullmatch(r'([A-Za-z][A-Za-z0-9_-]{0,32})\{\}', pattern.strip())
    if shorthand:
        clean = shorthand.group(1)
        expanded = rf'{re.escape(clean)}\{{[\x20-\x7a\x7c\x7e]{{1,128}}\}}'
        return expanded, f"Expanded shorthand --regex '{pattern}' -> {expanded}"

    return pattern, None


FLAG_FRAGMENT_REGEX = re.compile(
    r"(?:flag|ctf|fragment|part\s*\d?)[^'\"]{0,40}['\"]([^'\"]{4,128})['\"]"
    r"|\b[A-Za-z0-9_-]{3,}\}",
    re.IGNORECASE,
)

BASE64_CANDIDATE_REGEX = re.compile(r'(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])')
HEX_CANDIDATE_REGEX = re.compile(r'(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){8,}(?![0-9a-fA-F])')


def try_decode_candidates(text: str, regex: re.Pattern[str], source: str) -> None:
    """Attempt Base64 and Hex decoding on candidate tokens inside text."""
    seen: set[str] = set()
    for m in BASE64_CANDIDATE_REGEX.finditer(text):
        tok = m.group(0)
        if tok in seen or len(tok) > 4096:
            continue
        seen.add(tok)
        padded = tok + '=' * ((-len(tok)) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True)
        except Exception:
            continue
        if decoded and sum(32 <= b <= 126 for b in decoded) / len(decoded) >= 0.8:
            dec_str = decoded.decode('ascii', 'ignore')
            check_flag(dec_str, regex, f"b64:{source}")
            check_flag_fragments(dec_str, f"b64:{source}")

    for m in HEX_CANDIDATE_REGEX.finditer(text):
        tok = m.group(0)
        if tok in seen or len(tok) > 4096:
            continue
        seen.add(tok)
        try:
            decoded = bytes.fromhex(tok)
        except Exception:
            continue
        if decoded and sum(32 <= b <= 126 for b in decoded) / len(decoded) >= 0.8:
            dec_str = decoded.decode('ascii', 'ignore')
            check_flag(dec_str, regex, f"hex:{source}")
            check_flag_fragments(dec_str, f"hex:{source}")


def check_flag(data: bytes | str, regex: re.Pattern[str] | str, source: str = "unknown") -> bool:
    """Search for flag patterns in bytes/string data. Returns True if any new flag is found."""
    rx = compile_regex(regex)
    if isinstance(data, bytes):
        text = data.decode('latin-1', errors='ignore')
    else:
        text = data

    found_any = False
    for m in rx.finditer(text):
        flag = m.group(0)
        if flag not in FOUND_FLAGS:
            FOUND_FLAGS[flag] = source
            print(f"  {style_success('[+++] POSSIBLE FLAG')} ({source}): {highlight_flag(flag)}")
            found_any = True
    return found_any


def check_flag_fragments(text: str, source: str) -> bool:
    """Detect partial/split flag fragments in structured text (metadata, comments, strings)."""
    if not any(w in text.lower() for w in ('flag', 'fragment', 'ctf', 'part')):
        return False
    found_any = False
    for m in FLAG_FRAGMENT_REGEX.finditer(text):
        frag = (m.group(1) or m.group(0)).strip()
        if len(frag) >= 4 and frag not in FOUND_FLAGS:
            FOUND_FLAGS[frag] = f"fragment:{source}"
            print(f"  {style_success('[+++] POSSIBLE FLAG FRAGMENT')} ({source}): {highlight_flag(frag)}")
            found_any = True
    return found_any


# ============================================================
# 1. METADATA / EXIF
# ============================================================
def check_metadata(img: Image.Image, path: str, regex: re.Pattern[str]) -> None:
    banner("Checking metadata / EXIF")
    try:
        exif = img.getexif()
        if exif:
            for tag_id, val in exif.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                print(f"  EXIF {tag_name} ({tag_id}): {str(val)[:200]}")
                check_flag(str(val), regex, f"EXIF:{tag_name}")

            # Inspect nested EXIF / GPS IFDs if present
            for ifd_key in (0x8769, 0x8825):
                try:
                    ifd = exif.get_ifd(ifd_key)
                except Exception:
                    ifd = None
                if ifd:
                    for sub_id, sub_val in ifd.items():
                        sub_name = ExifTags.TAGS.get(sub_id, str(sub_id))
                        print(f"  EXIF IFD {sub_name} ({sub_id}): {str(sub_val)[:200]}")
                        check_flag(str(sub_val), regex, f"EXIF:{sub_name}")
        else:
            print("  [ ] No EXIF data")
    except Exception as e:
        print(f"  [ ] EXIF error: {e}")

    # Format-agnostic info dictionary (PNG text chunks, JPEG comments, GIF comments, etc.)
    if img.info:
        fmt = img.format or "IMG"
        for k, v in img.info.items():
            if k in ('icc_profile', 'exif'):
                print(f"  {fmt} info {k}: <{len(v)} bytes>")
                if isinstance(v, (bytes, bytearray)):
                    check_flag(bytes(v), regex, f"{fmt}.info:{k}")
                continue
            val_preview = v.decode('latin-1', 'ignore') if isinstance(v, (bytes, bytearray)) else str(v)
            print(f"  {fmt} info {k}: {val_preview[:200]}")
            if not check_flag(val_preview, regex, f"{fmt}.info:{k}"):
                check_flag_fragments(val_preview, f"{fmt}.info:{k}")
            try_decode_candidates(val_preview, regex, f"{fmt}.info:{k}")


# ============================================================
# 2. STRINGS
# ============================================================
def check_strings(path: str, regex: re.Pattern[str]) -> None:
    banner("Extracting printable strings")
    with open(path, 'rb') as f:
        data = f.read()

    strings = re.findall(rb'[\x20-\x7e]{4,}', data)
    matches = 0
    for s in strings:
        s_dec = s.decode('ascii', 'ignore')
        if regex.search(s_dec):
            check_flag(s_dec, regex, "strings")
            matches += 1
        elif any(w in s_dec.lower() for w in ('flag', 'ctf', 'secret', 'key', 'pass')):
            print(f"  [~] Interesting: {s_dec[:120]}")
            check_flag_fragments(s_dec, "strings")
            try_decode_candidates(s_dec, regex, "strings")
            matches += 1
        elif len(s_dec) >= 16:
            try_decode_candidates(s_dec, regex, "strings")
    if matches == 0:
        print("  [ ] No interesting strings found")


# ============================================================
# 3. VECTORIZED LSB (Least Significant Bit)
# ============================================================
def extract_lsb_bytes(flat: np.ndarray, bits: int = 1, order: str = 'big') -> bytes:
    """
    Vectorized extraction of the lowest `bits` bits from a 1D uint8 array.
    order='big' packs MSB-first; order='little' packs LSB-first.
    """
    vals = np.asarray(flat, dtype=np.uint8).ravel()
    if bits == 1:
        bit_stream = vals & 1
    else:
        if order == 'big':
            shifts = np.arange(bits - 1, -1, -1, dtype=np.uint8)
        else:
            shifts = np.arange(0, bits, 1, dtype=np.uint8)
        bit_stream = ((vals[:, None] >> shifts) & 1).ravel()
    return np.packbits(bit_stream, bitorder=order).tobytes()


def _scan_lsb_stream(
    data: bytes,
    regex: re.Pattern[str],
    label: str,
    min_str_len: int = 10,
    max_snippets: int = 3,
) -> None:
    check_flag(data, regex, f"LSB:{label}")
    pattern = rb'[\x20-\x7e]{' + str(min_str_len).encode() + rb',}'
    found = [s for s in re.findall(pattern, data) if len(set(s)) > 3]
    if found:
        for s in found[:max_snippets]:
            print(f"  [{label}] readable: {s[:100]}")


def lsb_extract(img: Image.Image, regex: re.Pattern[str], deep: bool = False) -> None:
    mode_desc = "deep: 1-3 bits, RGB/BGR/RGBA, row/col, MSB/LSB" if deep else "fast: 1 bit, RGB/RGBA, row, MSB/LSB"
    banner(f"LSB extraction ({mode_desc})")
    if (img.format or "").upper() == 'JPEG':
        print("  [!] Note: JPEG uses lossy compression; spatial pixel LSB rarely holds data.")
        print("      Focus on JPEG markers, EXIF/COM, appended data, steghide, or stegseek.")

    rgb = np.array(img.convert('RGB'), dtype=np.uint8)
    has_alpha = img.mode in ('RGBA', 'LA', 'PA')
    rgba = np.array(img.convert('RGBA'), dtype=np.uint8) if has_alpha else None

    bit_depths = (1, 2, 3) if deep else (1,)
    scan_orders = ('row', 'col') if deep else ('row',)
    bit_orders = ('big', 'little')

    # Multi-channel configurations
    channel_configs: list[tuple[str, np.ndarray]] = [('RGB', rgb)]
    if has_alpha and rgba is not None:
        channel_configs.append(('RGBA', rgba))
    if deep:
        channel_configs.append(('BGR', rgb[:, :, ::-1]))
        if has_alpha and rgba is not None:
            channel_configs.append(('BGRA', rgba[:, :, [2, 1, 0, 3]]))

    for ch_name, arr in channel_configs:
        for scan in scan_orders:
            ordered = arr if scan == 'row' else np.transpose(arr, (1, 0, 2))
            flat = ordered.reshape(-1)
            for bits in bit_depths:
                for order in bit_orders:
                    data = extract_lsb_bytes(flat, bits=bits, order=order)
                    label = f"{ch_name},b={bits},{scan},{order}"
                    _scan_lsb_stream(data, regex, label, min_str_len=10 if bits == 1 else 12)

    # Single-channel LSBs (R, G, B, and A if present)
    single_channels: list[tuple[str, np.ndarray]] = [
        ('R', rgb[:, :, 0]),
        ('G', rgb[:, :, 1]),
        ('B', rgb[:, :, 2]),
    ]
    if has_alpha and rgba is not None:
        single_channels.append(('A', rgba[:, :, 3]))

    for ch_name, plane in single_channels:
        for scan in scan_orders:
            ordered = plane if scan == 'row' else plane.T
            flat = ordered.reshape(-1)
            for bits in bit_depths:
                for order in bit_orders:
                    data = extract_lsb_bytes(flat, bits=bits, order=order)
                    label = f"{ch_name},b={bits},{scan},{order}"
                    _scan_lsb_stream(data, regex, label, min_str_len=10)

    print("  [ ] LSB extraction complete")


def check_alpha_anomalies(img: Image.Image, regex: re.Pattern[str]) -> None:
    """Check for hidden RGB data under fully transparent (alpha=0) pixels."""
    if img.mode not in ('RGBA', 'LA', 'PA'):
        return
    banner("Alpha channel anomaly check")
    rgba = np.array(img.convert('RGBA'), dtype=np.uint8)
    alpha = rgba[:, :, 3]
    transparent_mask = alpha == 0
    count = int(np.sum(transparent_mask))
    if count > 0:
        hidden_rgb = rgba[:, :, :3][transparent_mask]
        if np.any(hidden_rgb != 0):
            unique_colors = len(np.unique(hidden_rgb.reshape(-1, 3), axis=0))
            print(f"  [!] {count} fully transparent pixels contain non-zero RGB data ({unique_colors} unique colors)")
            print("      Hint: set alpha=255 to visually inspect hidden RGB content.")
            # Also check raw bytes of those pixels in case ASCII is stored directly
            check_flag(hidden_rgb.tobytes(), regex, "alpha0:raw_rgb")
    else:
        print("  [ ] No fully transparent pixels")


# ============================================================
# 4. ZSTEG (via subprocess if available)
# ============================================================
def run_zsteg(path: str, regex: re.Pattern[str]) -> None:
    banner("zsteg (if installed)")
    try:
        result = subprocess.run(
            ['zsteg', '-a', path],
            capture_output=True,
            text=True,
            timeout=60,
        )
        output = result.stdout
        non_empty = [
            line for line in output.splitlines()
            if line.strip() and not line.rstrip().endswith('..')
        ]
        filtered = "\n".join(non_empty)
        print(filtered[:3000] if filtered else "  [ ] No non-empty zsteg results")
        check_flag(output, regex, "zsteg")
    except FileNotFoundError:
        print("  [ ] zsteg not installed (gem install zsteg)")
    except subprocess.TimeoutExpired:
        print("  [!] zsteg timeout")
    except Exception as e:
        print(f"  [ ] zsteg error: {e}")


# ============================================================
# 5. APPENDED DATA AFTER EOF (format-aware)
# ============================================================
def check_appended_data(
    img: Image.Image,
    path: str,
    regex: re.Pattern[str],
    deep: bool = False,
) -> bytes | None:
    banner("Checking appended data after EOF")
    with open(path, 'rb') as f:
        data = f.read()

    extra: bytes | None = None
    reason = ""

    fmt = (img.format or "").upper()
    if fmt == 'PNG' or data.startswith(b'\x89PNG\r\n\x1a\n'):
        marker = b'IEND\xaeB`\x82'
        idx = data.rfind(marker)
        if idx != -1 and idx + len(marker) < len(data):
            extra = data[idx + len(marker):]
            reason = "PNG IEND"
    elif fmt == 'JPEG' or data.startswith(b'\xff\xd8'):
        # Use rfind so embedded EXIF thumbnails with \xff\xd9 don't trigger false positives
        marker = b'\xff\xd9'
        idx = data.rfind(marker)
        if idx != -1 and idx + len(marker) < len(data):
            extra = data[idx + len(marker):]
            reason = "JPEG EOI"
    elif fmt == 'BMP' or data.startswith(b'BM'):
        if len(data) >= 6:
            bf_size = struct.unpack('<I', data[2:6])[0]
            if 0 < bf_size < len(data):
                extra = data[bf_size:]
                reason = f"BMP bfSize ({bf_size})"

    if extra and extra.strip(b'\x00'):
        print(f"  [+] Found {len(extra)} bytes appended after {reason}")
        check_flag(extra, regex, f"appended:{reason}")
        if extra.startswith(b'PK\x03\x04'):
            print("  [+] Appended ZIP archive detected")
        elif extra.startswith(b'\x89PNG\r\n\x1a\n'):
            print("  [+] Appended PNG detected")
        elif extra.startswith(b'\xff\xd8\xff'):
            print("  [+] Appended JPEG detected")
        elif extra.startswith(b'Rar!'):
            print("  [+] Appended RAR detected")
        elif extra.startswith(b'7z\xbc\xaf\x27\x1c'):
            print("  [+] Appended 7z archive detected")
        elif extra.startswith(b'\x1f\x8b'):
            print("  [+] Appended GZIP stream detected")

        if deep:
            xor_bruteforce(extra, regex, source=f"appended:{reason}")
        return extra

    print("  [ ] No appended data found")
    return None


# ============================================================
# 6. PNG CHUNK PARSING (with CRC & unknown chunk detection)
# ============================================================
def parse_png_chunks(
    path: str,
    regex: re.Pattern[str],
    already_recovered: bool = False,
) -> None:
    banner("PNG chunk parsing")
    with open(path, 'rb') as f:
        sig = f.read(8)
        if sig != b'\x89PNG\r\n\x1a\n':
            print("  [ ] Not a PNG")
            return

        while True:
            header = f.read(8)
            if len(header) < 8:
                break
            length, ctype = struct.unpack('>I4s', header)
            data = f.read(length)
            crc_bytes = f.read(4)
            if len(data) < length or len(crc_bytes) < 4:
                print(f"  [!] Truncated chunk {ctype!r} (declared {length} bytes)")
                break

            stored_crc = struct.unpack('>I', crc_bytes)[0]
            calc_crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
            crc_ok = stored_crc == calc_crc

            ctype_str = ctype.decode('latin-1', 'ignore')
            is_standard = ctype_str in STANDARD_PNG_CHUNKS
            interesting = ctype_str in ('tEXt', 'zTXt', 'iTXt', 'eXIf', 'pHYs', 'sRGB', 'tIME')

            if not crc_ok:
                marker = "[!]"
                crc_note = f"  <-- BAD CRC (stored=0x{stored_crc:08x}, calc=0x{calc_crc:08x})"
            elif not is_standard:
                marker = "[!]"
                crc_note = "  <-- NON-STANDARD CHUNK"
            elif interesting:
                marker = "[+]"
                crc_note = ""
            else:
                marker = "   "
                crc_note = ""

            print(f"  {marker} {ctype_str}: {length} bytes{crc_note}")

            if ctype_str == 'IHDR' and not crc_ok:
                print("      Hint: Bad IHDR CRC often indicates tampered width/height (cropped PNG).")
                if not already_recovered:
                    print("      [*] Attempting automatic IHDR CRC32 dimension recovery...")
                    rec = recover_png_dimensions(path)
                    if rec is not None:
                        print(
                            f"      {style_success('[+] Recovered dimensions:')} "
                            f"{rec.orig_width}x{rec.orig_height} -> "
                            f"{rec.recovered_width}x{rec.recovered_height} "
                            f"({rec.method}, {rec.elapsed_ms:.1f} ms)"
                        )
                        print(f"      [+] Repaired PNG written to: {rec.output_path}")
                    else:
                        print("      [ ] Could not recover valid (width, height) from IHDR CRC32")

            if interesting or not is_standard:
                try:
                    if ctype_str == 'tEXt':
                        text = data.decode('latin-1', 'ignore')
                        print(f"      -> {text[:200]}")
                        check_flag(text, regex, "PNG:tEXt")
                    elif ctype_str == 'zTXt':
                        kw, rest = data.split(b'\x00', 1)
                        decompressed = zlib.decompress(rest[1:])
                        print(f"      -> {kw.decode('latin-1', 'ignore')}: {decompressed[:200]}")
                        check_flag(decompressed, regex, "PNG:zTXt")
                    elif ctype_str == 'iTXt':
                        parts = data.split(b'\x00', 1)
                        if len(parts) == 2 and len(parts[1]) >= 2:
                            kw = parts[0].decode('latin-1', 'ignore')
                            comp_flag = parts[1][0]
                            rem = parts[1][2:]
                            sub = rem.split(b'\x00', 2)
                            payload = sub[2] if len(sub) == 3 else rem
                            if comp_flag == 1:
                                payload = zlib.decompress(payload)
                            print(f"      -> {kw}: {payload[:200]}")
                            check_flag(payload, regex, "PNG:iTXt")
                        else:
                            check_flag(data, regex, "PNG:iTXt")
                    elif ctype_str == 'eXIf' or not is_standard:
                        printable = re.findall(rb'[\x20-\x7e]{4,}', data)
                        if printable:
                            print(f"      -> strings: {b' | '.join(printable[:5])[:200]}")
                        check_flag(data, regex, f"PNG:{ctype_str}")
                except Exception as e:
                    print(f"      -> parse error: {e}")

            if ctype_str == 'IEND':
                break


# ============================================================
# 6B. JPEG MARKER / SEGMENT PARSING & STEGHIDE / STEGSEEK
# ============================================================
JPEG_MARKER_NAMES = {
    0xD8: 'SOI', 0xD9: 'EOI', 0xDA: 'SOS', 0xDB: 'DQT', 0xC4: 'DHT',
    0xC0: 'SOF0', 0xC1: 'SOF1', 0xC2: 'SOF2', 0xDD: 'DRI', 0xFE: 'COM',
}


def parse_jpeg_markers(path: str, regex: re.Pattern[str]) -> None:
    with open(path, 'rb') as f:
        data = f.read()
    if not data.startswith(b'\xff\xd8'):
        return

    banner("JPEG marker / segment parsing")
    pos = 2
    n = len(data)
    while pos < n - 1:
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1

        if marker == 0x00 or (0xD0 <= marker <= 0xD7) or marker == 0x01:
            continue
        if marker == 0xD9:
            print(f"      EOI at offset {pos - 2} (0x{pos - 2:x})")
            if pos < n:
                trailing = data[pos:]
                if trailing.strip(b'\x00'):
                    print(f"  [!] {len(trailing)} trailing bytes after EOI")
                    check_flag(trailing, regex, "JPEG:post_EOI")
            break

        if pos + 2 > n:
            break
        seg_len = struct.unpack('>H', data[pos:pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            print(f"  [!] Malformed marker 0xFF{marker:02X} (length {seg_len})")
            break
        payload = data[pos + 2:pos + seg_len]
        pos += seg_len

        if 0xE0 <= marker <= 0xEF:
            name = f"APP{marker - 0xE0}"
        else:
            name = JPEG_MARKER_NAMES.get(marker, f"0xFF{marker:02X}")

        interesting = marker == 0xFE or (0xE1 <= marker <= 0xEF)
        tag = "[+]" if interesting else "   "
        print(f"  {tag} {name}: {len(payload)} bytes")

        if interesting and payload:
            text = payload.decode('latin-1', 'ignore')
            printable = re.findall(rb'[\x20-\x7e]{4,}', payload)
            if printable:
                preview = b' | '.join(printable[:5]).decode('ascii', 'ignore')
                print(f"      -> {preview[:200]}")
            if not check_flag(text, regex, f"JPEG:{name}"):
                check_flag_fragments(text, f"JPEG:{name}")
            try_decode_candidates(text, regex, f"JPEG:{name}")

        if marker == 0xDA:
            # Skip entropy-coded scan data until next standalone marker (EOI)
            eoi = data.rfind(b'\xff\xd9')
            if eoi != -1 and eoi >= pos:
                pos = eoi
            else:
                break


def _inspect_extracted_payload(data: bytes, regex: re.Pattern[str], source: str) -> None:
    print(f"  [+] Extracted {len(data)} bytes via {source}")
    preview = data[:300].decode('latin-1', 'ignore').replace('\r', '')
    if preview.strip():
        print(f"      Preview: {preview[:200]}")
    if not check_flag(data, regex, source):
        check_flag_fragments(preview, source)
    try_decode_candidates(data.decode('latin-1', 'ignore'), regex, source)


DEFAULT_WORDLISTS = (
    '/usr/share/wordlists/rockyou.txt',
    '/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt',
)


def find_default_wordlist() -> str | None:
    """Return the first installed default wordlist (e.g. Kali rockyou.txt), if present."""
    for candidate in DEFAULT_WORDLISTS:
        if os.path.isfile(candidate):
            return candidate
    if os.path.isfile('/usr/share/wordlists/rockyou.txt.gz'):
        print("  [!] Found /usr/share/wordlists/rockyou.txt.gz (compressed). Run: sudo gunzip /usr/share/wordlists/rockyou.txt.gz")
    return None


def run_steghide(
    img: Image.Image,
    path: str,
    regex: re.Pattern[str],
    wordlist: str | None = None,
    auto_wordlist: bool = False,
) -> None:
    fmt = (img.format or "").upper()
    if fmt not in ('JPEG', 'BMP', 'WAV', 'AU'):
        return

    banner("steghide / stegseek (JPEG/BMP)")
    stem = os.path.splitext(os.path.basename(path))[0]
    passphrases = ["", stem]

    steghide_found = True
    extracted_hit = False
    with tempfile.TemporaryDirectory() as td:
        out_path = os.path.join(td, "steghide_out.bin")
        for pw in passphrases:
            try:
                res = subprocess.run(
                    ['steghide', 'extract', '-sf', path, '-p', pw, '-xf', out_path, '-f'],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
            except FileNotFoundError:
                steghide_found = False
                print("  [ ] steghide not installed (sudo apt install steghide)")
                break
            except subprocess.TimeoutExpired:
                print("  [!] steghide timeout")
                break
            except Exception as e:
                print(f"  [ ] steghide error: {e}")
                break

            if res.returncode == 0 and os.path.exists(out_path):
                data = open(out_path, 'rb').read()
                pw_label = "<empty>" if pw == "" else pw
                _inspect_extracted_payload(data, regex, f"steghide(pw={pw_label})")
                extracted_hit = True
                break

        if steghide_found and not extracted_hit:
            print("  [ ] steghide: no payload with empty passphrase or filename stem")

        # Run stegseek if a wordlist was provided or auto-detected on Linux/Kali
        wl = wordlist
        if wl and not os.path.exists(wl):
            print(f"  [!] Wordlist not found: {wl}")
            wl = None
        elif not wl and auto_wordlist and not extracted_hit:
            wl = find_default_wordlist()
            if wl:
                print(f"  [*] Auto-detected wordlist: {wl}")

        if wl and not extracted_hit:
            seek_out = os.path.join(td, "stegseek_out.bin")
            try:
                res = subprocess.run(
                    ['stegseek', '--crack', path, wl, seek_out],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                combined = (res.stdout or "") + "\n" + (res.stderr or "")
                if res.returncode == 0 and os.path.exists(seek_out):
                    data = open(seek_out, 'rb').read()
                    for line in combined.splitlines():
                        if 'passphrase' in line.lower() or 'found' in line.lower():
                            print(f"  [+] stegseek: {line.strip()}")
                    _inspect_extracted_payload(data, regex, "stegseek")
                else:
                    print("  [ ] stegseek: passphrase not found in wordlist")
            except FileNotFoundError:
                print("  [ ] stegseek not installed (https://github.com/RickdeJager/stegseek)")
            except subprocess.TimeoutExpired:
                print("  [!] stegseek timeout (120s)")
            except Exception as e:
                print(f"  [ ] stegseek error: {e}")


def run_outguess(img: Image.Image, path: str, regex: re.Pattern[str]) -> None:
    """Attempt JPEG DCT extraction with outguess (default key and filename stem)."""
    fmt = (img.format or "").upper()
    if fmt != 'JPEG':
        return

    banner("outguess (JPEG DCT)")
    stem = os.path.splitext(os.path.basename(path))[0]
    keys: list[str | None] = [None, stem]
    known_magics = (b'PK\x03\x04', b'\x89PNG\r\n\x1a\n', b'\xff\xd8\xff', b'%PDF-', b'\x1f\x8b\x08')

    found_meaningful = False
    with tempfile.TemporaryDirectory() as td:
        # outguess only recognizes the 3-letter .jpg extension (rejects .jpeg)
        jpg_input = os.path.join(td, "input.jpg")
        with open(path, 'rb') as src, open(jpg_input, 'wb') as dst:
            dst.write(src.read())

        for key in keys:
            out_path = os.path.join(td, "outguess_out.bin")
            if os.path.exists(out_path):
                os.remove(out_path)
            cmd = ['outguess', '-r']
            if key is not None:
                cmd.extend(['-k', key])
            cmd.extend([jpg_input, out_path])

            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            except FileNotFoundError:
                print("  [ ] outguess not installed (build from https://github.com/resurrecting-open-source-projects/outguess)")
                return
            except subprocess.TimeoutExpired:
                print("  [!] outguess timeout")
                return
            except Exception as e:
                print(f"  [ ] outguess error: {e}")
                return

            if res.returncode == 0 and os.path.exists(out_path):
                data = open(out_path, 'rb').read()
                if not data:
                    continue
                key_label = "<default>" if key is None else key
                source = f"outguess(key={key_label})"
                sample = data[:512]
                printable_ratio = sum(32 <= b <= 126 or b in (9, 10, 13) for b in sample) / len(sample)
                has_magic = any(data.startswith(m) for m in known_magics)
                text = data.decode('latin-1', 'ignore')
                has_flag = bool(regex.search(text))

                if has_flag or has_magic or printable_ratio >= 0.75:
                    _inspect_extracted_payload(data, regex, source)
                    found_meaningful = True
                    break

    if not found_meaningful:
        print("  [ ] outguess: no readable payload found with default key or filename stem")


# ============================================================
# 7. BIT PLANE ANALYSIS
# ============================================================
def bit_plane_check(img: Image.Image, regex: re.Pattern[str]) -> None:
    banner("Bit plane analysis (bits 0..7)")
    arr = np.array(img.convert('RGB'), dtype=np.uint8)
    for bit in range(8):
        plane = (arr >> bit) & 1
        for order in ('big', 'little'):
            packed = np.packbits(plane.ravel(), bitorder=order).tobytes()
            check_flag(packed, regex, f"bitplane:{bit},{order}")
            found = re.findall(rb'[\x20-\x7e]{12,}', packed)
            if found:
                for s in found[:2]:
                    print(f"  [bit {bit} {order}] {s[:100]}")


# ============================================================
# 8. VECTORIZED XOR BRUTE FORCE
# ============================================================
def xor_bruteforce(data: bytes, regex: re.Pattern[str], source: str = "data") -> None:
    if not data:
        return
    sample = np.frombuffer(data[:4096], dtype=np.uint8)
    full_buf = np.frombuffer(data[:2_000_000], dtype=np.uint8)

    for key in range(1, 256):
        decoded = (sample ^ key).tobytes()
        low = decoded.lower()
        decoded_str = decoded.decode('latin-1', errors='ignore')
        if b'flag{' in low or b'ctf{' in low or b'flag' in low or regex.search(decoded_str):
            print(f"  [+] XOR key=0x{key:02x} ({key}) on {source} reveals candidate data")
            full_decoded = (full_buf ^ key).tobytes()
            check_flag(full_decoded, regex, f"XOR(0x{key:02x}):{source}")


def lsb_xor_check(img: Image.Image, regex: re.Pattern[str]) -> None:
    banner("LSB XOR brute force")
    arr = np.array(img.convert('RGB'), dtype=np.uint8).ravel()
    for order in ('big', 'little'):
        lsb_bytes = extract_lsb_bytes(arr, bits=1, order=order)
        xor_bruteforce(lsb_bytes, regex, f"LSB({order})")


# ============================================================
# 9. EMBEDDED FILE SIGNATURES
# ============================================================
def find_embedded_files(path: str, regex: re.Pattern[str]) -> None:
    banner("Searching for embedded file signatures")
    with open(path, 'rb') as f:
        data = f.read()

    signatures = [
        (b'PK\x03\x04', 'ZIP'),
        (b'\x89PNG\r\n\x1a\n', 'PNG'),
        (b'\xff\xd8\xff', 'JPEG'),
        (b'GIF87a', 'GIF'),
        (b'GIF89a', 'GIF'),
        (b'%PDF-', 'PDF'),
        (b'\x1f\x8b\x08', 'GZIP'),
        (b'Rar!\x1a\x07', 'RAR'),
        (b'7z\xbc\xaf\x27\x1c', '7Z'),
    ]

    offsets: list[tuple[int, str]] = []
    for sig, name in signatures:
        pos = 0
        step = max(len(sig), 1)
        while True:
            idx = data.find(sig, pos)
            if idx == -1:
                break
            offsets.append((idx, name))
            pos = idx + step

    offsets.sort()
    for off, name in offsets:
        print(f"  [+] {name} at offset {off} (0x{off:x})")
        if off > 0:
            print(f"      Try: dd if={path} bs=1 skip={off} of=extracted_{off}.{name.lower()}")


# ============================================================
# 10. IMAGE & PALETTE ANALYSIS
# ============================================================
def analyze(img: Image.Image, path: str, regex: re.Pattern[str]) -> None:
    banner("Image analysis")
    arr = np.array(img)
    print(f"  Format: {img.format}, Mode: {img.mode}, Size: {img.size}, Shape: {arr.shape}")
    print(f"  Min/Max/Mean: {arr.min()}/{arr.max()}/{arr.mean():.2f}")

    if img.mode == 'P':
        print("  [!] Palette mode - inspecting palette bytes & index LSBs")
        palette = img.getpalette()
        if palette:
            pal_bytes = bytes(palette)
            print(f"  Palette size: {len(pal_bytes)} bytes")
            check_flag(pal_bytes, regex, "palette:raw")
            for order in ('big', 'little'):
                pal_lsb = extract_lsb_bytes(np.frombuffer(pal_bytes, dtype=np.uint8), bits=1, order=order)
                check_flag(pal_lsb, regex, f"palette:LSB({order})")
        idx_flat = arr.astype(np.uint8).ravel()
        for order in ('big', 'little'):
            idx_lsb = extract_lsb_bytes(idx_flat, bits=1, order=order)
            check_flag(idx_lsb, regex, f"palette_idx:LSB({order})")


# ============================================================
# MAIN
# ============================================================
def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.show_version:
        print(format_version())
        sys.exit(0)

    if args.show_man:
        show_manual(use_pager=not args.no_pager)
        sys.exit(0)

    if args.show_examples:
        show_examples()
        sys.exit(0)

    if args.check_tools:
        show_tool_check()
        sys.exit(0)

    # Support friendly positional shortcuts (man / help / version / examples)
    # when no regular file with that name exists in the current directory.
    if args.image and not os.path.isfile(args.image):
        shortcut = args.image.lower()
        if shortcut == "man":
            show_manual(use_pager=not args.no_pager)
            sys.exit(0)
        if shortcut == "help":
            parser.print_help()
            sys.exit(0)
        if shortcut == "version":
            print(format_version())
            sys.exit(0)
        if shortcut == "examples":
            show_examples()
            sys.exit(0)

    if not args.image:
        parser.print_usage(sys.stderr)
        print(
            "stegtool.py: error: missing target image.\n"
            "Try 'python stegtool.py -h' for options, '--man' for the full manual, "
            "'--examples' for common commands, or '--version' for version info.",
            file=sys.stderr,
        )
        sys.exit(2)

    configure_color(force_color=args.color, no_color=args.no_color)
    show_banner(use_color=USE_COLOR, animate=not args.no_anim)

    if not os.path.exists(args.image):
        print(f"[!] File not found: {args.image}")
        sys.exit(1)
    if not os.path.isfile(args.image):
        print(f"[!] Not a file: {args.image}")
        sys.exit(1)

    regex_pattern = args.regex if args.regex is not None else DEFAULT_FLAG_REGEX
    final_pattern, regex_note = expand_flag_regex(regex_pattern, prefix=args.prefix)
    if regex_note:
        print(f"[*] {regex_note}")

    try:
        regex = re.compile(final_pattern)
    except re.error as e:
        print(f"[!] Invalid regex: {e}")
        sys.exit(1)

    FOUND_FLAGS.clear()
    typewriter(f"[*] Analyzing: {args.image}", delay=0.015, animate=not args.no_anim)
    print(f"[*] Size: {os.path.getsize(args.image)} bytes")

    recovered_png = None
    try:
        img = Image.open(args.image)
    except Exception as e:
        print(f"[!] Cannot open image directly: {e}")
        print("[*] Checking if PNG has tampered IHDR dimensions (CRC32 brute-force)...")
        recovered_png = recover_png_dimensions(args.image)
        if recovered_png is not None:
            print(
                f"  {style_success('[+] Recovered PNG dimensions:')} "
                f"{recovered_png.orig_width}x{recovered_png.orig_height} -> "
                f"{recovered_png.recovered_width}x{recovered_png.recovered_height} "
                f"({recovered_png.method}, {recovered_png.elapsed_ms:.1f} ms)"
            )
            print(f"  [+] Repaired PNG written to: {recovered_png.output_path}")
            try:
                img = Image.open(recovered_png.output_path)
            except Exception as e2:
                print(f"[!] Cannot open repaired image: {e2}")
                sys.exit(1)
        else:
            sys.exit(1)

    analyze(img, args.image, regex)
    check_metadata(img, args.image, regex)
    check_strings(args.image, regex)
    appended_data = check_appended_data(img, args.image, regex, deep=args.all)
    parse_png_chunks(args.image, regex, already_recovered=recovered_png is not None)
    parse_jpeg_markers(args.image, regex)
    find_embedded_files(args.image, regex)
    if args.carve:
        banner("Auto-carving & recursive scanning")
        carve_and_scan(
            path=args.image,
            img=img,
            regex=regex,
            check_flag=check_flag,
            check_fragments=check_flag_fragments,
            try_decode=try_decode_candidates,
            appended_data=appended_data,
        )
    check_alpha_anomalies(img, regex)
    lsb_extract(img, regex, deep=args.all)

    if args.all:
        bit_plane_check(img, regex)
        lsb_xor_check(img, regex)

    if args.all or args.steghide or args.wordlist:
        run_steghide(img, args.image, regex, wordlist=args.wordlist, auto_wordlist=args.all)

    if args.all or args.outguess:
        run_outguess(img, args.image, regex)

    if args.zsteg:
        run_zsteg(args.image, regex)

    banner("Summary")
    if FOUND_FLAGS:
        print(style_success(f"[+] Found {len(FOUND_FLAGS)} possible flag(s):"))
        for flag, source in FOUND_FLAGS.items():
            print(f"    >>> {highlight_flag(flag)}  [{source}]")
    else:
        print("[ ] No flags found automatically. Manual inspection recommended.")
        if not args.all:
            print("    Tip: Re-run with --all for deep LSB (2-3 bits, BGR, col-major), bit planes, and XOR brute-force.")
        print("    Next steps:")
        print("    - Try: steghide extract -sf <img>")
        print("    - Try: stegsolve (bit plane visual analysis)")
        print("    - Try: exiftool <img>")
        print("    - Try: binwalk -e <img>")
        print("    - Check: strings <img> | less")


if __name__ == "__main__":
    main()
