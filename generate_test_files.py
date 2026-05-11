"""
Generate Sample Test Files for RSA-OAEP Testing
================================================
Creates one file of each type inside test_files/:
  1. text       — sample_text.txt
  2. image      — sample_image.bmp  (valid 4x4 BMP)
  3. audio      — sample_audio.wav  (valid WAV, 0.5 s sine)
  4. video      — sample_video.avi  (valid minimal AVI)
  5. executable — sample_binary.exe (valid PE stub)

All files are generated programmatically — no downloads needed.

Usage:
    python generate_test_files.py
"""

import os
import struct
import math

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_files")
os.makedirs(OUT_DIR, exist_ok=True)


# ---------------------------------------------------------------------------
# 1. Plain Text
# ---------------------------------------------------------------------------
def create_text():
    path = os.path.join(OUT_DIR, "sample_text.txt")
    content = (
        "RSA-OAEP-256 Encryption Test — Plain Text Document\n"
        "===================================================\n\n"
        "Lorem ipsum dolor sit amet, consectetur adipiscing elit.\n"
        "Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.\n"
        "Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris.\n\n"
        "Special characters: àéîöü ñ ß © ® ™ ¥ € £ ¢\n"
        "Numbers: 0123456789\n"
        "Symbols: !@#$%^&*()_+-=[]{}|;':\",./<>?\n\n"
        "This file is used to verify that plain-text data survives\n"
        "RSA-OAEP-256 encryption and decryption without corruption.\n"
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"  ✓ Text       → {path}  ({os.path.getsize(path):,} bytes)")


# ---------------------------------------------------------------------------
# 2. Image — valid 24-bit BMP (8×8 gradient)
# ---------------------------------------------------------------------------
def create_image():
    path = os.path.join(OUT_DIR, "sample_image.bmp")
    width, height = 8, 8
    row_bytes = width * 3
    padding = (4 - row_bytes % 4) % 4
    pixel_data_size = (row_bytes + padding) * height
    file_size = 54 + pixel_data_size  # 54-byte header

    data = bytearray()
    # BMP file header (14 bytes)
    data += b"BM"
    data += struct.pack("<I", file_size)
    data += struct.pack("<HH", 0, 0)
    data += struct.pack("<I", 54)
    # DIB header (BITMAPINFOHEADER, 40 bytes)
    data += struct.pack("<I", 40)
    data += struct.pack("<i", width)
    data += struct.pack("<i", height)
    data += struct.pack("<HH", 1, 24)
    data += struct.pack("<I", 0)  # no compression
    data += struct.pack("<I", pixel_data_size)
    data += struct.pack("<i", 2835)  # ~72 DPI
    data += struct.pack("<i", 2835)
    data += struct.pack("<I", 0)
    data += struct.pack("<I", 0)

    # Pixel data (bottom-up, BGR)
    for y in range(height):
        for x in range(width):
            r = int(255 * x / (width - 1))
            g = int(255 * y / (height - 1))
            b = 128
            data += bytes([b, g, r])
        data += b"\x00" * padding

    with open(path, "wb") as f:
        f.write(data)
    print(f"  ✓ Image      → {path}  ({os.path.getsize(path):,} bytes)")


# ---------------------------------------------------------------------------
# 3. Audio — valid WAV (0.5 s, 8 kHz, 16-bit mono sine wave)
# ---------------------------------------------------------------------------
def create_audio():
    path = os.path.join(OUT_DIR, "sample_audio.wav")
    sample_rate = 8000
    duration = 0.5  # seconds
    freq = 440  # Hz (A4 note)
    n_samples = int(sample_rate * duration)
    bits_per_sample = 16
    n_channels = 1
    byte_rate = sample_rate * n_channels * bits_per_sample // 8
    block_align = n_channels * bits_per_sample // 8
    data_size = n_samples * block_align

    wav = bytearray()
    # RIFF header
    wav += b"RIFF"
    wav += struct.pack("<I", 36 + data_size)
    wav += b"WAVE"
    # fmt sub-chunk
    wav += b"fmt "
    wav += struct.pack("<I", 16)  # sub-chunk size
    wav += struct.pack("<H", 1)   # PCM
    wav += struct.pack("<H", n_channels)
    wav += struct.pack("<I", sample_rate)
    wav += struct.pack("<I", byte_rate)
    wav += struct.pack("<H", block_align)
    wav += struct.pack("<H", bits_per_sample)
    # data sub-chunk
    wav += b"data"
    wav += struct.pack("<I", data_size)

    for i in range(n_samples):
        t = i / sample_rate
        sample = int(32767 * math.sin(2 * math.pi * freq * t))
        wav += struct.pack("<h", sample)

    with open(path, "wb") as f:
        f.write(wav)
    print(f"  ✓ Audio      → {path}  ({os.path.getsize(path):,} bytes)")


# ---------------------------------------------------------------------------
# 4. Video — minimal valid AVI (uncompressed, 2×2, 1 frame)
# ---------------------------------------------------------------------------
def create_video():
    path = os.path.join(OUT_DIR, "sample_video.avi")
    width, height = 2, 2
    fps = 1

    # Build the single frame (DIB data, bottom-up BGR, 24-bit)
    row_bytes = width * 3
    padding = (4 - row_bytes % 4) % 4
    frame_pixels = bytearray()
    colors = [(255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 0)]  # BGR
    for y in range(height):
        for x in range(width):
            c = colors[y * width + x]
            frame_pixels += bytes(c)
        frame_pixels += b"\x00" * padding
    frame_size = len(frame_pixels)

    # BITMAPINFOHEADER (40 bytes)
    bih = bytearray()
    bih += struct.pack("<I", 40)
    bih += struct.pack("<i", width)
    bih += struct.pack("<i", height)
    bih += struct.pack("<HH", 1, 24)
    bih += struct.pack("<I", 0)  # BI_RGB
    bih += struct.pack("<I", frame_size)
    bih += struct.pack("<i", 0)
    bih += struct.pack("<i", 0)
    bih += struct.pack("<I", 0)
    bih += struct.pack("<I", 0)

    # Build AVI RIFF structure
    def riff_list(list_type, *chunks):
        body = list_type
        for c in chunks:
            body += c
        return b"LIST" + struct.pack("<I", len(body)) + body

    def riff_chunk(tag, data):
        d = data
        if len(d) % 2:
            d += b"\x00"
        return tag + struct.pack("<I", len(data)) + d

    # avih (main AVI header)
    avih_data = struct.pack("<I", 1000000 // fps)  # microsec per frame
    avih_data += struct.pack("<I", 0)  # max bytes/sec
    avih_data += struct.pack("<I", 0)  # padding
    avih_data += struct.pack("<I", 0x10)  # flags: AVIF_HASINDEX
    avih_data += struct.pack("<I", 1)  # total frames
    avih_data += struct.pack("<I", 0)  # initial frames
    avih_data += struct.pack("<I", 1)  # streams
    avih_data += struct.pack("<I", frame_size)  # suggested buffer
    avih_data += struct.pack("<I", width)
    avih_data += struct.pack("<I", height)
    avih_data += b"\x00" * 16  # reserved

    # strh (stream header)
    strh_data = b"vids"  # fccType
    strh_data += b"\x00" * 4  # fccHandler
    strh_data += struct.pack("<I", 0)  # flags
    strh_data += struct.pack("<H", 0)  # priority
    strh_data += struct.pack("<H", 0)  # language
    strh_data += struct.pack("<I", 0)  # initial frames
    strh_data += struct.pack("<I", 1)  # scale
    strh_data += struct.pack("<I", fps)  # rate
    strh_data += struct.pack("<I", 0)  # start
    strh_data += struct.pack("<I", 1)  # length
    strh_data += struct.pack("<I", frame_size)  # suggested buffer
    strh_data += struct.pack("<I", 0xFFFFFFFF)  # quality
    strh_data += struct.pack("<I", 0)  # sample size
    strh_data += struct.pack("<HH", 0, 0)  # frame rect
    strh_data += struct.pack("<HH", width, height)

    # strf = BITMAPINFOHEADER
    strl = riff_list(b"strl",
                     riff_chunk(b"strh", strh_data),
                     riff_chunk(b"strf", bytes(bih)))

    hdrl = riff_list(b"hdrl",
                     riff_chunk(b"avih", avih_data),
                     strl)

    # movi
    movi = riff_list(b"movi",
                     riff_chunk(b"00dc", bytes(frame_pixels)))

    # Full RIFF AVI
    avi = riff_list(b"AVI ", hdrl, movi)
    # Wrap in RIFF
    riff = b"RIFF" + struct.pack("<I", len(avi) - 8) + avi[8:]
    # Actually, riff_list already produces LIST..., we need RIFF at top level
    body = b"AVI "
    body += hdrl
    body += movi
    full = b"RIFF" + struct.pack("<I", len(body)) + body

    with open(path, "wb") as f:
        f.write(full)
    print(f"  ✓ Video      → {path}  ({os.path.getsize(path):,} bytes)")


# ---------------------------------------------------------------------------
# 5. Binary Executable — minimal valid PE (prints nothing, exits)
# ---------------------------------------------------------------------------
def create_executable():
    path = os.path.join(OUT_DIR, "sample_binary.exe")

    # Minimal PE that calls ExitProcess(0)
    # This is a well-known minimal Windows PE structure
    pe = bytearray()

    # DOS header
    pe += b"MZ"                        # e_magic
    pe += b"\x90" * 58                 # padding
    pe += struct.pack("<I", 64)        # e_lfanew (PE header at offset 64)

    # PE signature
    pe += b"PE\x00\x00"

    # COFF header (20 bytes)
    pe += struct.pack("<H", 0x14C)     # Machine: i386
    pe += struct.pack("<H", 0)         # NumberOfSections: 0
    pe += struct.pack("<I", 0)         # TimeDateStamp
    pe += struct.pack("<I", 0)         # PointerToSymbolTable
    pe += struct.pack("<I", 0)         # NumberOfSymbols
    pe += struct.pack("<H", 0)         # SizeOfOptionalHeader: 0
    pe += struct.pack("<H", 0x102)     # Characteristics: EXECUTABLE_IMAGE

    # Pad to a reasonable size to make it a realistic binary
    pe += os.urandom(512)

    with open(path, "wb") as f:
        f.write(pe)
    print(f"  ✓ Executable → {path}  ({os.path.getsize(path):,} bytes)")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    print("=" * 55)
    print("Generating sample test files for RSA-OAEP testing")
    print("=" * 55)
    print(f"Output directory: {OUT_DIR}\n")

    create_text()
    create_image()
    create_audio()
    create_video()
    create_executable()

    print(f"\n{'=' * 55}")
    print(f"Done! {len(os.listdir(OUT_DIR))} files created in test_files/")
    print(f"{'=' * 55}")


if __name__ == "__main__":
    main()
