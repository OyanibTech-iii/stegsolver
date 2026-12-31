# stegpwn (`stegtool.py`)

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-0078D6?style=flat-square)](#installation)
[![Dependencies](https://img.shields.io/badge/Dependencies-Pillow%20%7C%20NumPy-013243?style=flat-square)](#requirements)
[![Category](https://img.shields.io/badge/Category-CTF%20Steganography-2EA44F?style=flat-square)](#features)

A fast, standalone Python image steganography solver for Capture The Flag (CTF) competitions. Designed to run natively on both **Windows** and **Linux** with minimal dependencies and vectorized NumPy LSB extraction.

![stegpwn CLI banner](assets/banner.png)

---

## Features

- **Metadata and EXIF Inspection**: Extracts EXIF tags (resolved to human-readable names), nested EXIF/GPS IFDs, and format-specific info blocks (PNG text chunks, JPEG comments, GIF comments, ICC profiles).
- **Printable String Extraction**: Scans raw file bytes for flag patterns and common CTF keywords (`flag`, `ctf`, `secret`, `key`, `pass`).
- **Format-Aware Appended Data Detection**: Checks for trailing payloads after PNG `IEND`, JPEG final `EOI` (`\xff\xd9`, avoiding EXIF thumbnail false positives), and BMP `bfSize`, identifying appended ZIP, PNG, JPEG, RAR, 7z, and GZIP streams.
- **PNG Chunk Forensics & Auto IHDR Dimension Recovery (`png_recovery.py`)**: Lists all chunks, validates CRC32 checksums, highlights non-standard/custom chunks, decodes `tEXt`, `zTXt`, `iTXt`, and `eXIf`, and **automatically brute-forces tampered `(width, height)`** against the stored `IHDR` CRC32 (IDAT-guided `O(W)` solver + 1D/2D fallbacks), writing a repaired `fixed.png` and continuing analysis on it.
- **Auto-Carving & Recursive Scanning (`--carve`, `carver.py`)**: Automatically extracts embedded or appended `ZIP`, `GZIP` (including `.tar.gz`), `PNG`, `PDF` (with FlateDecode stream decompression), and `JPEG` payloads into a temporary directory, unlocks encrypted ZIPs using empty + harvested metadata/filename hints, and recursively scans all extracted files for flags (up to depth 3 with zip-bomb safety limits).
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
- **JPEG Marker and Segment Forensics**: Walks raw JPEG segments (`APP0..APP15`, `COM`, `DQT`, `DHT`, `SOF*`, `SOS`, `EOI`), extracts and scans `COM` and `APP1..APP15` payloads, and flags trailing bytes after `EOI`.
- **Automatic `steghide`, `stegseek`, and `outguess` Support (JPEG/BMP)**: Tests empty passphrases and filename stems via `steghide` and `outguess`, and supports wordlist cracking via `stegseek` (automatically detecting Kali's `/usr/share/wordlists/rockyou.txt` under `--all`, or using `--wordlist`).
- **Auto-Decoding (Base64 / Hex)**: Automatically decodes Base64 and Hex strings discovered in metadata, JPEG/PNG comments, strings, and extracted `steghide` payloads.
- **Optional `zsteg` Integration**: Runs `zsteg -a` via `--zsteg` when installed (PNG/BMP), filtering empty lines.
- **Cross-Platform Flag Highlighting & Modular Banner (`banner.py`, `animations.py`)**: Displays an animated `STEGPWN` ASCII art banner on startup (disable with `--no-anim`, auto-skipped when piped) and highlights captured flags and flag fragments in high-contrast red ANSI color on both Windows (via Virtual Terminal Processing) and Linux terminals.

---

## Project Structure

| File | Purpose |
| :--- | :--- |
| `stegtool.py` | Main CLI entry point and core steganography analysis pipeline. |
| `cli_help.py` | Grouped CLI parser, help text, built-in `STEGPWN(1)` manual page, examples, version info, and tool diagnostics. |
| `animations.py` | Modular terminal sleep / appearing-text (`typewriter`, `reveal_lines`) animations. |
| `banner.py` | Modular `STEGPWN` ASCII art banner renderer. |
| `png_recovery.py` | Automatic PNG `IHDR` CRC32 `(width, height)` recovery (`fixed.png` writer). |
| `carver.py` | Auto-carving & recursive scanner (`--carve`) for ZIP, GZIP/TAR.GZ, PNG, PDF, and JPEG payloads. |
| `man/stegpwn.1` | Installable UNIX roff manual page (`man ./man/stegpwn.1`). |

---

## Requirements

### Core (Required -- Windows and Linux)
- **Python 3.10 or higher**
- **Pillow** (`pillow`)
- **NumPy** (`numpy`)

### Prerequisite External Tools (Recommended for Full `--all` Coverage)
`stegtool.py` runs all built-in Python checks without external binaries, and automatically integrates with these tools when installed on `PATH`:

| Tool | Purpose | Used By |
| :--- | :--- | :--- |
| `steghide` | JPEG/BMP passphrase extraction | `--all`, `--steghide` |
| `stegseek` + `rockyou.txt` | Fast JPEG/BMP `steghide` wordlist cracking | `--all`, `--wordlist` |
| `outguess` | JPEG DCT steganography extraction | `--all`, `--outguess` |
| `zsteg` | Exhaustive PNG/BMP bit-plane & LSB scanning | `--zsteg` |

---

## Installation

### 1. Python Dependencies

#### Linux (Ubuntu / Debian / Kali / Arch)

```bash
# Clone or navigate to the project directory
cd stegpwn

# Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install required packages
pip install pillow numpy
```

#### Windows (PowerShell)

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

#### Windows (Command Prompt / `cmd.exe`)

```cmd
cd stegpwn
py -m venv .venv
.venv\Scripts\activate.bat
pip install pillow numpy
```

---

### 2. Prerequisite External Tools (Linux / Kali / WSL)

> **Note for Windows users**: All built-in Python checks in `stegtool.py` (metadata, strings, PNG/JPEG chunk/marker parsing, appended data, alpha/palette anomalies, vectorized LSB, bit planes, XOR, Base64/Hex decoding) work natively on Windows. To use Linux-native binaries (`steghide`, `stegseek`, `outguess`, `zsteg`), install them inside **WSL (Ubuntu/Kali)** or on a Linux/Kali machine.

#### Install `steghide` and Decompress `rockyou.txt`

```bash
sudo apt update
sudo apt install -y steghide

# On Kali, decompress rockyou.txt if it is still gzipped (auto-detected by --all)
if [ -f /usr/share/wordlists/rockyou.txt.gz ]; then
    sudo gunzip /usr/share/wordlists/rockyou.txt.gz
fi
```

#### Install `stegseek`

```bash
# Download the latest .deb release from https://github.com/RickdeJager/stegseek/releases
wget https://github.com/RickdeJager/stegseek/releases/latest/download/stegseek_0.6-1.deb
sudo apt install -y ./stegseek_0.6-1.deb
```

#### Build and Install `outguess` from Source

`outguess` was removed from newer Kali/Debian apt repositories and must be built from source. On modern Kali/GCC (C23 default), pass `--with-generic-jconfig` and `CFLAGS="-std=gnu17 -O2"`:

```bash
# 1. Install build tools
sudo apt update && sudo apt install -y git autoconf automake build-essential

# 2. Clone and generate configure script
git clone https://github.com/resurrecting-open-source-projects/outguess.git
cd outguess
./autogen.sh

# 3. Configure, compile, and install to /usr/local/bin/outguess
./configure --with-generic-jconfig CFLAGS="-std=gnu17 -O2"
make
sudo make install

# 4. Verify installation
which outguess
```

> **Note on `.jpeg` vs `.jpg`**: `outguess` natively rejects `.jpeg` filenames with `Unknown data type`. `stegtool.py` automatically stages a temporary `.jpg` copy when invoking `outguess`. If running `outguess` manually, copy the file to `.jpg` first.

#### Install `zsteg` (PNG / BMP)

```bash
sudo apt install -y ruby-full
sudo gem install zsteg
```

#### Optional Manual Forensics Toolkit (One-Line Install on Kali / Debian)

```bash
sudo apt install -y libimage-exiftool-perl binwalk foremost pngcheck
```

---

## Usage

```text
python stegtool.py <image_file> [--all] [--carve] [--prefix PREFIX] [--regex REGEX] [--steghide] [--outguess] [--wordlist FILE] [--zsteg] [--color | --no-color] [--no-anim]
python stegtool.py [-h | --help | -help | --man | man | -V | -v | --version | -version | --examples | --check-tools]
```

### CLI Options

| Option | Description |
| :--- | :--- |
| `image` | Path to the target image file (PNG, JPEG, BMP, GIF, WebP, etc.). |
| `--all` | Run deep checks: 1-3 bit LSB, `BGR`/`BGRA`, column-major scans, all 8 bit planes, XOR brute-force, `steghide`/`stegseek` (auto-detecting `rockyou.txt`), and `outguess` (on JPEG). |
| `--carve` | Auto-carve embedded/appended `ZIP`, `GZIP`, `PNG`, `PDF`, and `JPEG` payloads into a temporary directory, unpack archives (trying empty password + harvested hints), and recursively scan extracted files for flags. |
| `--prefix PREFIX` | Shortcut for competition flag prefixes (for example, `--prefix HTB` matches `HTB{...}`). |
| `--regex`, `--flag-regex REGEX` | Custom regular expression for matching flags. Shorthand like `HTB{}` is automatically expanded to `HTB{...}`. |
| `--steghide` | Run `steghide` extraction checks on JPEG/BMP files. |
| `--outguess` | Run `outguess` DCT extraction on JPEG files. |
| `--wordlist FILE` | Crack JPEG/BMP `steghide` passphrases using `stegseek` and the given wordlist (for example, `/usr/share/wordlists/rockyou.txt`). |
| `--zsteg` | Run `zsteg -a` if `zsteg` is installed on `PATH` (PNG/BMP). |
| `--color` | Force ANSI color highlighting even when stdout is redirected. |
| `--no-color` | Disable ANSI color highlighting (also respected when `NO_COLOR` env var is set). |
| `--no-anim` | Disable startup ASCII banner and appearing-text sleep animations. |
| `--no-pager` | Print `--man` output directly to stdout instead of opening a terminal pager. |
| `-h`, `--help`, `-help` | Show grouped usage help and quick examples, then exit (also `python stegtool.py help`). |
| `-V`, `-v`, `--version`, `-version` | Show `stegpwn`, Python, Pillow, NumPy, and OS version info, then exit (also `python stegtool.py version`). |
| `--man`, `-man` | Display the full built-in `STEGPWN(1)` manual page (also `python stegtool.py man`, or on Linux/WSL: `man ./man/stegpwn.1`). |
| `--examples` | Print a categorized cheat sheet of common CTF commands and exit (also `python stegtool.py examples`). |
| `--check-tools` | Check Python dependencies, `rockyou.txt`, and optional external stego tools on `PATH`, then exit. |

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

### Custom Flag Format (`--prefix` or `--regex`)

Match a competition-specific flag prefix such as `HTB{...}` or `picoCTF{...}`:

**Linux:**
```bash
python3 stegtool.py challenge.jpeg --all --prefix HTB
python3 stegtool.py challenge.jpeg --all --regex 'HTB{}'
```

**Windows (PowerShell):**
```powershell
python stegtool.py challenge.jpeg --all --prefix HTB
```

### JPEG Cracking with `steghide` / `stegseek` (Linux / Kali)

```bash
python3 stegtool.py challenge.jpeg --all --prefix HTB --wordlist /usr/share/wordlists/rockyou.txt
```

### Including `zsteg` (Linux / WSL)

```bash
python3 stegtool.py challenge.png --all --zsteg
```

### Auto-Carving & Recursive Scanning (`--carve`)

Automatically extract embedded or appended `ZIP`, `GZIP`, `PNG`, `PDF`, and `JPEG` payloads into a temporary directory, try empty + harvested passwords on encrypted ZIPs, decompress PDF FlateDecode streams, and recursively scan everything for flags:

**Linux:**
```bash
python3 stegtool.py challenge.png --carve
```

**Windows (PowerShell):**
```powershell
python stegtool.py challenge.png --carve
```

### Cropped PNG Auto-Recovery (Automatic)

When a PNG has tampered width/height (bad `IHDR` CRC32), `stegtool.py` automatically brute-forces the true `(width, height)`, writes `fixed.png` next to the input file, and runs all checks on the repaired image:

```bash
python3 stegtool.py cropped_challenge.png
```

### Saving Output Without ANSI Codes or Animations

**Linux:**
```bash
python3 stegtool.py challenge.png --all --no-color --no-anim > report.txt
```

**Windows (PowerShell):**
```powershell
python stegtool.py challenge.png --all --no-color --no-anim | Out-File report.txt
```

---

## Output Markers and Flag Highlighting

| Marker | Meaning |
| :--- | :--- |
| `[+++]` | Possible flag or flag fragment captured. The captured value is highlighted in high-contrast red (`bold white on red`) in interactive terminals and listed again in the final `Summary` with its exact source (for example, `LSB:BGR,b=2,col,little`, `PNG:stEg`, or `fragment:PNG.info:Comment`). |
| `[+]` | Notable finding (appended EOF data, embedded file header, XOR candidate, or interesting PNG metadata chunk). |
| `[!]` | Anomaly detected (bad PNG CRC32, non-standard PNG chunk, transparent pixels containing non-zero RGB data, or palette mode). |
| `[~]` | Printable string containing a keyword of interest. |
| `[ ]` | Check completed with no findings. |

ANSI highlighting is enabled automatically in interactive Windows (Windows Terminal, PowerShell, `cmd.exe`) and Linux terminals. To disable it globally, set the `NO_COLOR=1` environment variable or pass `--no-color`.

---

## Manual Investigation Guide (When No Flag Is Captured Automatically)

Automated tools catch common steganography techniques, but many CTF challenges use visual steganography, passphrases, cropped image dimensions, multi-part flags, or chained encodings. Use the checklist and tool walkthroughs below when `stegtool.py` does not capture the full flag.

### Manual Steganography Checklist

Work through these steps in order:

- [ ] **1. Inspect all metadata and comments** -- Look for hints, passphrases, author names, GPS coordinates, or partial flag fragments (for example, a second half of a flag in a PNG `Comment` chunk).
- [ ] **2. Verify image structure and dimensions** -- For PNGs, check for bad `IHDR` CRCs or cropped height/width hiding text below the visible bottom edge.
- [ ] **3. Check trailing and embedded files** -- Look for data after `IEND` (PNG) or `EOI` (JPEG), or embedded ZIP/PNG/PDF archives inside the image.
- [ ] **4. Perform visual bit-plane and color-map analysis** -- Hidden QR codes, text, or inverted pixels often only appear visually in specific bit planes (R0, G0, B0, Alpha, XOR, or random palette maps).
- [ ] **5. Inspect transparent pixels (RGBA)** -- If the image has an alpha channel, set alpha to `255` everywhere to reveal RGB pixels masked by `alpha = 0`.
- [ ] **6. Test passphrase-based steganography (JPEG/BMP/WAV)** -- Try `steghide` with an empty passphrase, clues from metadata/filenames, or a wordlist (`rockyou.txt`) via `stegseek`.
- [ ] **7. Inspect LSB permutations (PNG/BMP)** -- Run `zsteg -a` and examine non-empty text or file signatures across bit planes and channel orders.
- [ ] **8. Check multi-frame images (GIF/APNG)** -- Inspect individual frames, frame delays/durations (which can encode ASCII), and pixel differences between frames.
- [ ] **9. Decode extracted strings or fragments** -- Test Base64, Base32, Hex, Binary, Morse, ROT13/Caesar, Vigenere, XOR, and zlib/gzip decompression.

---

### Tool-by-Tool Walkthrough

#### 1. `exiftool` (Metadata, Comments, and Hidden Tags)

**Install:**
- Linux (Debian/Ubuntu/Kali): `sudo apt install libimage-exiftool-perl`
- Windows: Download from `exiftool.org` or `winget install OliverBetz.ExifTool`

**Commands:**
```bash
exiftool challenge.png
exiftool -a -u -g1 challenge.png   # Show duplicate, unknown, and grouped tags
```

**What to look for:** `Comment`, `Description`, `UserComment`, `Artist`, `Copyright`, `Software`, `GPS Position`, or custom XMP fields. Hints for passphrases or split flag fragments frequently appear here.

---

#### 2. `strings` and `xxd` (Raw Text, Headers, and Trailing Bytes)

**Install:** Pre-installed on Linux. On Windows, use Sysinternals `strings.exe` or Python.

**Commands:**
```bash
# Search printable strings (Linux)
strings -n 6 challenge.png | grep -iE 'flag|ctf|pass|key|part|frag'

# Inspect the first and last 128 bytes in hex (Linux)
xxd challenge.png | head -n 10
xxd challenge.png | tail -n 10
```

**Cross-platform Python hex tail check (Windows / Linux):**
```powershell
python -c "d=open('challenge.png','rb').read(); print(d[-128:])"
```

---

#### 3. `pngcheck` and Cropped PNG Height Recovery

**Install:**
- Linux (Debian/Ubuntu/Kali): `sudo apt install pngcheck`
- Windows: Download `pngcheck` binary or inspect chunks with `stegtool.py`

**Commands:**
```bash
pngcheck -vtp7f challenge.png
```

**What to look for:**
- `CRC error in chunk IHDR`: Almost always means the PNG width or height in bytes `16..24` was intentionally reduced to hide the bottom of the image (a classic CTF trick).
- Extra `IDAT` chunks or unknown custom chunks.
- To test whether a PNG was cropped vertically, increase the 4-byte big-endian height at file offset `20..24` (or brute-force height against the stored `IHDR` CRC32 at offset `29..33`).

---

#### 4. `zsteg` (Exhaustive PNG/BMP Bit-Plane and LSB Analysis)

**Install (Linux / Kali / WSL):**
```bash
sudo apt install ruby-full
gem install zsteg
```

**Commands:**
```bash
# Run all standard checks
zsteg -a challenge.png

# Extract a specific channel/bit-plane payload (example: b1,rgb,lsb,xy)
zsteg -E "b1,rgb,lsb,xy" challenge.png > extracted.bin
file extracted.bin
```

**What to look for:** Readable ASCII strings, Base64, or embedded file types (`zlib`, `ZIP`, `PNG`, `ELF`, `PCAP`).

---

#### 5. `stegsolve` and `Aperisolve` (Visual Bit-Plane Inspection)

Some hidden flags are drawn as images, text, or QR codes in a single bit plane and cannot be detected by text/regex scanners.

**Install `stegsolve` (Linux / Windows with Java):**
```bash
wget http://www.caesum.com/handbook/Stegsolve.jar -O stegsolve.jar
java -jar stegsolve.jar
```

**Walkthrough:**
1. Open the image in `stegsolve` and click through every plane (`Alpha`, `Red 0..7`, `Green 0..7`, `Blue 0..7`, `Random colour map`, `Gray bits`, `XOR`).
2. Use `Analyse -> Data Extract` to test custom bit-plane combinations and preview ASCII/hex output.
3. Use `Analyse -> Image Combiner` if the challenge provides two similar images (try `XOR`, `SUB`, and `ADD`).
4. Alternatively, upload the image to **Aperisolve** (web-based wrapper running `stegsolve`, `zsteg`, `steghide`, `exiftool`, `binwalk`, and `strings` with visual plane previews).

---

#### 6. `binwalk` and `foremost` (Carving Embedded Files)

**Install (Linux / Kali):**
```bash
sudo apt install binwalk foremost
```

**Commands:**
```bash
# Inspect embedded files and compressed streams
binwalk challenge.png

# Automatically extract embedded files
binwalk -e challenge.png

# Alternative carver
foremost -i challenge.png -o carved_out/
```

**Manual extraction from a known offset reported by `stegtool.py`:**

Linux (`dd`):
```bash
dd if=challenge.png bs=1 skip=12345 of=extracted.zip
```

Windows and Linux (Python one-liner):
```powershell
python -c "data=open('challenge.png','rb').read(); open('extracted.zip','wb').write(data[12345:])"
```

---

#### 7. `steghide` and `stegseek` (JPEG / BMP / WAV Passphrase Stego)

**Install (Linux / Kali):**
```bash
sudo apt install steghide
# stegseek releases are available from https://github.com/RickdeJager/stegseek/releases
```

**Commands:**
```bash
# Check embedded info (try empty passphrase first by pressing Enter)
steghide info challenge.jpg

# Extract with empty or known passphrase
steghide extract -sf challenge.jpg -p ""
steghide extract -sf challenge.jpg -p "passphrase_from_hint"

# Crack steghide passphrase rapidly using rockyou.txt
stegseek --crack challenge.jpg /usr/share/wordlists/rockyou.txt
```

---

#### 8. Revealing Hidden RGB Under Transparent Pixels (Python)

If `stegtool.py` warns that `alpha = 0` pixels contain non-zero RGB data, make every pixel opaque and inspect the resulting image:

```powershell
python -c "from PIL import Image; import numpy as np; a=np.array(Image.open('challenge.png').convert('RGBA')); a[:,:,3]=255; Image.fromarray(a).save('revealed.png')"
```

---

#### 9. Decoding Extracted Strings and Fragments

When you recover an encoded string or split flag fragments:
- Use **CyberChef** (`Magic` recipe, `From Base64`, `From Hex`, `XOR Brute Force`, `ROT13`, `Zlib Inflate`).
- Or decode quickly in Python:

```powershell
# Base64 decode
python -c "import base64; print(base64.b64decode('ZmxhZ3tleGFtcGxlfQ=='))"

# Hex decode
python -c "print(bytes.fromhex('666c61677b6578616d706c657d'))"
```

---

## Copyright

Copyright (c) 2026 OyanibTech-iii. All rights reserved.
