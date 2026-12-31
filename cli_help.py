"""
CLI argument parser, help text, built-in manual page, examples,
version info, and external tool diagnostics for StegPwn.
"""

from __future__ import annotations

import argparse
import os
import platform
import pydoc
import shutil
import sys

APP_NAME = "stegpwn"
APP_VERSION = "1.2.0"
APP_AUTHOR = "OyanibTech-iii"
APP_COPYRIGHT = f"Copyright (c) 2026 {APP_AUTHOR}. All rights reserved."

_ROCKYOU_CANDIDATES = (
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
)

_HELP_EPILOG = """\
quick examples:
  python stegtool.py challenge.png
  python stegtool.py challenge.png --all --carve
  python stegtool.py challenge.jpg --all --prefix HTB --wordlist rockyou.txt
  python stegtool.py --man
  python stegtool.py --examples
  python stegtool.py --check-tools
  python stegtool.py --version

tips:
  Use --man (or `python stegtool.py man`) for the full UNIX-style manual page.
  Use --examples for a quick CTF command cheat sheet.

Copyright (c) 2026 OyanibTech-iii. All rights reserved.
"""


def build_parser() -> argparse.ArgumentParser:
    """Build and return the configured ArgumentParser for stegtool.py."""
    parser = argparse.ArgumentParser(
        prog="stegtool.py",
        add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            f"{APP_NAME} v{APP_VERSION} - CTF Image Steganography Solver\n"
            "Fast, cross-platform image forensics, PNG IHDR recovery, auto-carving,\n"
            "vectorized LSB/bit-plane extraction, and external stego tool integration."
        ),
        epilog=_HELP_EPILOG,
    )

    target_group = parser.add_argument_group("target")
    target_group.add_argument(
        "image",
        nargs="?",
        help="Path to the target image file (PNG, JPEG, BMP, GIF, WebP, etc.)",
    )

    mode_group = parser.add_argument_group("analysis modes")
    mode_group.add_argument(
        "--all",
        action="store_true",
        help=(
            "Run deep checks: 1-3 bit LSB, BGR/BGRA, col-major, all 8 bit planes, "
            "XOR brute-force, steghide/stegseek (auto rockyou.txt), and outguess"
        ),
    )
    mode_group.add_argument(
        "--carve",
        action="store_true",
        help=(
            "Auto-carve embedded/appended ZIP/GZIP/PNG/PDF/JPEG payloads into a "
            "temp directory and recursively scan extracted files for flags"
        ),
    )

    flag_group = parser.add_argument_group("flag matching")
    flag_group.add_argument(
        "--prefix",
        metavar="PREFIX",
        help="Flag prefix shortcut (e.g. --prefix HTB matches HTB{...})",
    )
    flag_group.add_argument(
        "--regex",
        "--flag-regex",
        dest="regex",
        metavar="REGEX",
        default=None,
        help="Custom flag regex pattern (shorthand like HTB{} auto-expands to HTB{...})",
    )

    ext_group = parser.add_argument_group("external tools")
    ext_group.add_argument(
        "--steghide",
        action="store_true",
        help="Try steghide/stegseek extraction (JPEG/BMP)",
    )
    ext_group.add_argument(
        "--outguess",
        action="store_true",
        help="Try outguess DCT extraction (JPEG)",
    )
    ext_group.add_argument(
        "--wordlist",
        metavar="FILE",
        help="Wordlist path for stegseek cracking (auto-detects rockyou.txt under --all)",
    )
    ext_group.add_argument(
        "--zsteg",
        action="store_true",
        help="Run zsteg -a if installed on PATH (PNG/BMP)",
    )

    display_group = parser.add_argument_group("display & output")
    color_group = display_group.add_mutually_exclusive_group()
    color_group.add_argument(
        "--color",
        action="store_true",
        help="Force ANSI color highlighting even when stdout is redirected",
    )
    color_group.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color highlighting (also honors NO_COLOR env var)",
    )
    display_group.add_argument(
        "--no-anim",
        action="store_true",
        help="Disable startup ASCII banner and appearing-text animations",
    )
    display_group.add_argument(
        "--no-pager",
        action="store_true",
        help="Print --man output directly to stdout without a terminal pager",
    )

    info_group = parser.add_argument_group("information & help")
    info_group.add_argument(
        "-h",
        "--help",
        "-help",
        action="help",
        help="Show this help message and exit",
    )
    info_group.add_argument(
        "-V",
        "-v",
        "--version",
        "-version",
        dest="show_version",
        action="store_true",
        help="Show version and environment information and exit",
    )
    info_group.add_argument(
        "--man",
        "-man",
        dest="show_man",
        action="store_true",
        help="Display the full UNIX-style manual page (also: `stegtool.py man`)",
    )
    info_group.add_argument(
        "--examples",
        dest="show_examples",
        action="store_true",
        help="Show a categorized cheat sheet of common CTF commands and exit",
    )
    info_group.add_argument(
        "--check-tools",
        dest="check_tools",
        action="store_true",
        help="Check Python dependencies and optional external stego tools and exit",
    )

    return parser


def _pkg_version(module_name: str) -> str:
    try:
        mod = __import__(module_name)
        return getattr(mod, "__version__", "installed")
    except Exception:
        return "not installed"


def format_version() -> str:
    """Return a clean multi-line version and runtime summary."""
    py_ver = platform.python_version()
    pil_ver = _pkg_version("PIL")
    np_ver = _pkg_version("numpy")
    sys_info = f"{platform.system()} {platform.release()} ({platform.machine()})"
    return (
        f"{APP_NAME} {APP_VERSION} (stegtool.py)\n"
        f"{APP_COPYRIGHT}\n"
        f"Python {py_ver} | Pillow {pil_ver} | NumPy {np_ver} | {sys_info}"
    )


def get_manual_text() -> str:
    """Return the full UNIX-style STEGPWN(1) manual page."""
    return f"""\
STEGPWN(1)                      User Commands                     STEGPWN(1)

NAME
       stegpwn (stegtool.py) - CTF image steganography solver and forensics tool

SYNOPSIS
       python stegtool.py <image> [OPTIONS]
       python stegtool.py [ -h | --help | -help ]
       python stegtool.py [ -V | -v | --version | -version ]
       python stegtool.py [ --man | -man | man ] [--no-pager]
       python stegtool.py --examples
       python stegtool.py --check-tools

DESCRIPTION
       stegpwn is a standalone Python image steganography solver built for
       Capture The Flag (CTF) competitions on Windows and Linux.

       Given an image file, stegtool.py runs a fast default pipeline covering:
         - Image format, mode, dimensions, and palette inspection
         - EXIF tags, nested EXIF/GPS IFDs, and PNG/JPEG/GIF text metadata
         - Printable string extraction with keyword and flag regex matching
         - Format-aware trailing EOF payload detection (PNG IEND, JPEG EOI, BMP)
         - PNG chunk & CRC32 forensics with automatic IHDR (width, height)
           CRC32 brute-force recovery (writes fixed.png on tampered dimensions)
         - JPEG marker/segment forensics (APP0..APP15, COM, trailing EOI bytes)
         - Embedded file signature detection (ZIP, PNG, JPEG, GIF, PDF, GZIP,
           RAR, 7z)
         - Alpha channel anomaly detection (non-zero RGB behind alpha = 0)
         - Vectorized NumPy 1-bit row-major LSB extraction (RGB/RGBA/R/G/B)
         - Automatic Base64 and Hex decoding of discovered strings and payloads

       Passing --all enables deep analysis (2-3 bit LSB, BGR/BGRA, column-major
       scans, all 8 bit planes, single-byte XOR brute-force, steghide/stegseek
       with automatic rockyou.txt detection, and outguess for JPEG).

OPTIONS
   Target
       image
              Path to the target image file (PNG, JPEG, BMP, GIF, WebP, etc.).

   Analysis Modes
       --all
              Run deep checks: 1-3 bit LSB, BGR/BGRA, column-major scans, all
              8 bit planes, single-byte XOR brute-force (0x01..0xFF),
              steghide/stegseek (auto-detecting /usr/share/wordlists/rockyou.txt),
              and outguess (on JPEG).

       --carve
              Automatically carve embedded or appended ZIP, GZIP (including
              .tar.gz), PNG, PDF (with FlateDecode decompression), and JPEG
              payloads into a temporary directory, attempt empty and harvested
              passwords on encrypted ZIPs, and recursively scan extracted files
              for flags (up to depth 3 with zip-bomb limits).

   Flag Matching
       --prefix PREFIX
              Shortcut for competition flag prefixes. For example, --prefix HTB
              matches HTB{{...}}.

       --regex REGEX, --flag-regex REGEX
              Custom regular expression for matching flags. Shorthand forms
              such as HTB{{}} are automatically expanded to match HTB{{...}}.

   External Tools
       --steghide
              Run steghide extraction checks on JPEG/BMP files (tests empty
              passphrase and filename stem).

       --outguess
              Run outguess DCT extraction on JPEG files (stages a temporary
              .jpg copy automatically for .jpeg inputs).

       --wordlist FILE
              Crack JPEG/BMP steghide passphrases using stegseek with FILE.

       --zsteg
              Run `zsteg -a` if zsteg is available on PATH (PNG/BMP).

   Display & Output
       --color
              Force ANSI color highlighting even when stdout is redirected.

       --no-color
              Disable ANSI color highlighting.

       --no-anim
              Disable startup ASCII art banner and appearing-text animations.

       --no-pager
              Print --man output directly to stdout instead of using a pager.

   Information & Help
       -h, --help, -help
              Display grouped usage help and exit.

       -V, -v, --version, -version
              Display version, Python/Pillow/NumPy versions, and OS info.

       --man, -man
              Display this manual page (also available via `stegtool.py man`).

       --examples
              Print a categorized cheat sheet of common CTF commands.

       --check-tools
              Check installed Python dependencies and optional external tools.

OUTPUT MARKERS
       [+++]  Possible flag or flag fragment captured (highlighted in red).
       [+]    Notable finding (appended data, embedded file, XOR candidate).
       [!]    Anomaly (bad PNG CRC32, custom chunk, alpha/palette anomaly).
       [~]    Printable string containing a keyword of interest.
       [ ]    Check completed with no findings.

EXAMPLES
       Fast default scan:
              python stegtool.py challenge.png

       Deep scan with auto-carving:
              python stegtool.py challenge.png --all --carve

       Match a custom competition flag prefix:
              python stegtool.py challenge.jpeg --all --prefix HTB

       Crack a JPEG with stegseek and rockyou.txt:
              python stegtool.py challenge.jpg --wordlist /usr/share/wordlists/rockyou.txt

       Save clean report without ANSI codes or animations:
              python stegtool.py challenge.png --all --no-color --no-anim > report.txt

ENVIRONMENT
       NO_COLOR
              When set (any value), disables ANSI color output unless --color
              is explicitly passed.

FILES
       fixed.png
              Created alongside the input PNG when tampered IHDR dimensions are
              automatically recovered via CRC32 brute-force.

       /usr/share/wordlists/rockyou.txt
              Auto-detected by --all when stegseek is installed.

       man/stegpwn.1
              Installable UNIX roff manual page (`man ./man/stegpwn.1`).

EXIT STATUS
       0      Successful execution or info/help command completed.
       1      Runtime error (missing dependency, file not found, invalid regex,
              or unreadable image).
       2      Invalid CLI arguments or missing target image.

SEE ALSO
       exiftool(1), strings(1), pngcheck(1), zsteg(1), steghide(1),
       stegseek(1), outguess(1), binwalk(1), foremost(1)

AUTHOR
       {APP_AUTHOR}

COPYRIGHT
       {APP_COPYRIGHT}

stegpwn {APP_VERSION}                                                    STEGPWN(1)
"""


def show_manual(use_pager: bool = True) -> None:
    """Display the built-in manual page, optionally using the system pager."""
    text = get_manual_text()
    if use_pager and sys.stdout.isatty() and sys.stdin.isatty():
        pydoc.pager(text)
    else:
        print(text, end="")


def show_examples() -> None:
    """Print a concise cheat sheet of common StegPwn commands."""
    print(
        f"""\
{APP_NAME} v{APP_VERSION} - Common CTF Examples
==================================================

1. Fast default scan (metadata, strings, EOF, PNG/JPEG chunks, 1-bit LSB):
   python stegtool.py challenge.png

2. Deep scan (1-3 bit LSB, BGR/BGRA, col-major, bit planes, XOR, steghide/outguess):
   python stegtool.py challenge.png --all

3. Auto-carve & recursively scan embedded/appended ZIP, GZIP, PNG, PDF, JPEG:
   python stegtool.py challenge.png --carve
   python stegtool.py challenge.png --all --carve

4. Match custom competition flag formats:
   python stegtool.py challenge.png --prefix HTB
   python stegtool.py challenge.png --prefix picoCTF
   python stegtool.py challenge.png --regex 'HTB{{}}'

5. JPEG passphrase & DCT stego (Linux / Kali / WSL):
   python stegtool.py challenge.jpeg --steghide
   python stegtool.py challenge.jpeg --outguess
   python stegtool.py challenge.jpeg --wordlist /usr/share/wordlists/rockyou.txt

6. Include zsteg on PNG/BMP (Linux / WSL):
   python stegtool.py challenge.png --all --zsteg

7. Save clean output to a file (no ANSI colors, no animations):
   python stegtool.py challenge.png --all --no-color --no-anim > report.txt

8. Help, manual, version, and tool diagnostics:
   python stegtool.py --help
   python stegtool.py --man
   python stegtool.py --version
   python stegtool.py --check-tools
"""
    )


def show_tool_check() -> None:
    """Check Python dependencies and optional external tools on PATH."""
    print(f"{APP_NAME} v{APP_VERSION} - Environment & Tool Check")
    print("=" * 56)
    print("\nCore Python Environment:")
    print(f"  [OK] Python   : {platform.python_version()} ({sys.executable})")

    for mod_name, label in (("PIL", "Pillow"), ("numpy", "NumPy")):
        ver = _pkg_version(mod_name)
        status = "[OK]" if ver != "not installed" else "[!!]"
        print(f"  {status} {label:<8} : {ver}")

    print("\nIntegrated External Stego Tools (optional):")
    integrated = (
        ("steghide", "JPEG/BMP passphrase extraction (--steghide / --all)"),
        ("stegseek", "Fast steghide wordlist cracking (--wordlist / --all)"),
        ("outguess", "JPEG DCT extraction (--outguess / --all)"),
        ("zsteg", "Exhaustive PNG/BMP LSB scanner (--zsteg)"),
    )
    for cmd, desc in integrated:
        found = shutil.which(cmd)
        if found:
            print(f"  [OK] {cmd:<10} : {found}")
        else:
            print(f"  [--] {cmd:<10} : not found ({desc})")

    print("\nWordlists:")
    rockyou_found = None
    for candidate in _ROCKYOU_CANDIDATES:
        if os.path.isfile(candidate):
            rockyou_found = candidate
            break
    if rockyou_found:
        note = " (compressed - run gunzip for stegseek)" if rockyou_found.endswith(".gz") else ""
        print(f"  [OK] rockyou   : {rockyou_found}{note}")
    else:
        print("  [--] rockyou   : not found in /usr/share/wordlists/")

    print("\nOptional Manual Forensics Tools:")
    for cmd in ("exiftool", "binwalk", "foremost", "pngcheck", "strings"):
        found = shutil.which(cmd)
        if found:
            print(f"  [OK] {cmd:<10} : {found}")
        else:
            print(f"  [--] {cmd:<10} : not found")
