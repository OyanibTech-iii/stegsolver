# stegpwn (`stegtool.py`)

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-0078D6?style=flat-square)](#installation)
[![Dependencies](https://img.shields.io/badge/Dependencies-Pillow%20%7C%20NumPy-013243?style=flat-square)](#requirements)
[![Category](https://img.shields.io/badge/Category-CTF%20Steganography-2EA44F?style=flat-square)](#features)

A fast, standalone Python image steganography solver for Capture The Flag (CTF) competitions. Designed to run natively on both **Windows** and **Linux** with minimal dependencies and vectorized NumPy LSB extraction.

---

## Features

- **Metadata and EXIF Inspection**: Extracts EXIF tags (resolved to human-readable names), nested EXIF/GPS IFDs, and format-specific info blocks (PNG text chunks, JPEG comments, GIF comments, ICC profiles).
- **Printable String Extraction**: Scans raw file bytes for flag patterns and common CTF keywords (`flag`, `ctf`, `secret`, `key`, `pass`).
- **Format-Aware Appended Data Detection**: Checks for trailing payloads after PNG `IEND`, JPEG final `EOI` (`\xff\xd9`, avoiding EXIF thumbnail false positives), and BMP `bfSize`, identifying appended ZIP, PNG, JPEG, RAR, 7z, and GZIP streams.
- **PNG Chunk Forensics**: Lists all chunks, validates CRC32 checksums (flagging bad `IHDR` CRCs from tampered dimensions), highlights non-standard/custom chunks, and decodes `tEXt`, `zTXt`, `iTXt` (including compressed payloads), and `eXIf`.
- **Embedded File Signature Carving Hints**: Locates embedded ZIP, PNG, JPEG, GIF, PDF, GZIP, RAR, and 7z headers with byte offsets.
- **Alpha Channel Anomaly Detection**: Detects non-zero RGB values hidden behind fully transparent (`alpha = 0`) pixels.
- **Palette Mode (`P`) Analysis**: Inspects raw palette bytes, palette LSBs, and palette-index LSBs.
- **Vectorized LSB Extraction**: Fast NumPy bit-packing across:
  - Channel layouts: `RGB`, `RGBA`, `BGR`, `BGRA`, and individual `R`, `G`, `B`, `A` channels
  - Bit depths: `1` bit (fast default) or `1`, `2`, `3` bits (`--all`)
  - Scan orders: row-major (default) and column-major (`--all`)
  - Bit orders: `big` (MSB-first) and `little` (LSB-first)
- **Bit Plane Analysis (`--all`)**: Scans all 8 bit planes (`0..7`) in both MSB and LSB bit orders.
- **Vectorized Single-Byte XOR Brute-Force (`--all`)**: Brute-forces keys `0x01..0xFF` on LSB streams and appended EOF payloads.
- **Optional `zsteg` Integration**: Runs `zsteg -a` via `--zsteg` when installed.
- **Cross-Platform Flag Highlighting**: Automatically highlights captured flags in high-contrast ANSI color on both Windows (via Virtual Terminal Processing) and Linux terminals.

---

## Requirements

- **Python 3.10 or higher**
- **Pillow** (`pillow`)
- **NumPy** (`numpy`)
- *(Optional)* **zsteg** (Ruby gem, primarily for Linux/WSL)

---

## Installation

### Linux (Ubuntu / Debian / Kali / Arch)

```bash
# Clone or navigate to the project directory
cd stegpwn

# Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install required packages
pip install pillow numpy
```

Optional: install `zsteg` for additional PNG/BMP checks:

```bash
sudo apt install ruby-full   # Debian/Ubuntu/Kali
gem install zsteg
```

### Windows (PowerShell)

```powershell
# Navigate to the project directory
cd stegpwn

# Create and activate a virtual environment
py -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install required packages
pip install pillow numpy
```

If PowerShell blocks script activation, run:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### Windows (Command Prompt / `cmd.exe`)

```cmd
cd stegpwn
py -m venv .venv
.venv\Scripts\activate.bat
pip install pillow numpy
```

> **Note for Windows users**: `zsteg` is a Ruby gem typically used on Linux or WSL. All built-in Python checks in `stegtool.py` work natively on Windows without `zsteg`.

---

## Usage

```text
python stegtool.py <image_file> [--all] [--regex REGEX] [--zsteg] [--color | --no-color]
```

### CLI Options

| Option | Description |
| :--- | :--- |
| `image` | Path to the target image file (PNG, JPEG, BMP, GIF, WebP, etc.). |
| `--all` | Run deep checks: 1-3 bit LSB, `BGR`/`BGRA`, column-major scans, all 8 bit planes, and XOR brute-force on LSB and appended data. |
| `--regex`, `--flag-regex REGEX` | Custom regular expression for matching flags. |
| `--zsteg` | Run `zsteg -a` if `zsteg` is installed on `PATH`. |
| `--color` | Force ANSI color highlighting even when stdout is redirected. |
| `--no-color` | Disable ANSI color highlighting (also respected when `NO_COLOR` env var is set). |

---

## Examples

### Fast Scan (Default)

Runs metadata, strings, appended EOF data, PNG chunk/CRC parsing, embedded signatures, alpha/palette checks, and 1-bit row-major LSB (`RGB`/`RGBA`/`R`/`G`/`B`, MSB and LSB):

**Linux:**
```bash
python3 stegtool.py challenge.png
```

**Windows (PowerShell / cmd):**
```powershell
python stegtool.py challenge.png
```

### Deep Scan (`--all`)

Adds 2-bit and 3-bit LSB, `BGR`/`BGRA`, column-major scans, all 8 bit planes, and single-byte XOR brute-force:

**Linux:**
```bash
python3 stegtool.py challenge.png --all
```

**Windows:**
```powershell
python stegtool.py challenge.png --all
```

### Custom Flag Format (`--regex`)

Match a competition-specific flag prefix such as `picoCTF{...}` or `HTB{...}`:

**Linux:**
```bash
python3 stegtool.py challenge.png --all --regex 'picoCTF\{[^}]+\}'
```

**Windows (PowerShell):**
```powershell
python stegtool.py challenge.png --all --regex 'picoCTF\{[^}]+\}'
```

### Including `zsteg` (Linux / WSL)

```bash
python3 stegtool.py challenge.png --all --zsteg
```

### Saving Output Without ANSI Codes

**Linux:**
```bash
python3 stegtool.py challenge.png --all --no-color > report.txt
```

**Windows (PowerShell):**
```powershell
python stegtool.py challenge.png --all --no-color | Out-File report.txt
```

---

## Output Markers and Flag Highlighting

| Marker | Meaning |
| :--- | :--- |
| `[+++]` | Possible flag captured. The flag value is highlighted in high-contrast green in interactive terminals and listed again in the final `Summary` with its exact source (for example, `LSB:BGR,b=2,col,little` or `PNG:stEg`). |
| `[+]` | Notable finding (appended EOF data, embedded file header, XOR candidate, or interesting PNG metadata chunk). |
| `[!]` | Anomaly detected (bad PNG CRC32, non-standard PNG chunk, transparent pixels containing non-zero RGB data, or palette mode). |
| `[~]` | Printable string containing a keyword of interest. |
| `[ ]` | Check completed with no findings. |

ANSI highlighting is enabled automatically in interactive Windows (Windows Terminal, PowerShell, `cmd.exe`) and Linux terminals. To disable it globally, set the `NO_COLOR=1` environment variable or pass `--no-color`.

---

## Extracting Embedded or Appended Files

When `stegtool.py` reports an embedded file at a byte offset (for example, offset `12345`), you can extract it on either platform:

**Linux (`dd`):**
```bash
dd if=challenge.png bs=1 skip=12345 of=extracted.zip
```

**Windows and Linux (Python one-liner):**
```powershell
python -c "data=open('challenge.png','rb').read(); open('extracted.zip','wb').write(data[12345:])"
```

---

## Recommended Manual Follow-Up

If no flag is captured automatically, try these complementary CTF tools:

- **Visual bit-plane / color-map inspection**: `stegsolve` or `Aperisolve`
- **JPEG passphrased steganography**: `steghide extract -sf challenge.jpg`
- **Deep metadata inspection**: `exiftool challenge.png`
- **Automated file carving**: `binwalk -e challenge.png`
- **PNG structure / CRC repair**: `pngcheck -v challenge.png`
# stegsolver
