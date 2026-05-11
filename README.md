# RSA-OAEP-256 Encryption & Decryption Tool

Implementasi software untuk skema enkripsi dan dekripsi **RSA-OAEP-256** dengan panjang kunci **2048 bit**, dibangun **from scratch** tanpa menggunakan library kriptografi eksternal.

> Hanya `hashlib` (SHA-256) dan `os.urandom` (CSPRNG) dari standard library Python yang digunakan.

---

## Daftar File

| File | Deskripsi |
|------|-----------|
| `rsa_oaep_crypto.py` | Modul kriptografi — seluruh primitif RSA-OAEP diimplementasikan sendiri |
| `main.py` | Aplikasi GUI (Tkinter) dengan dark theme |
| `test_rsa_oaep.py` | Test suite otomatis (11 test case) |

---

## Cara Menjalankan

### 1. Menjalankan GUI

```bash
python main.py
```

Tidak ada dependensi tambahan yang perlu diinstall — semua menggunakan standard library Python 3.

### 2. Menjalankan Test Otomatis

```bash
# Windows (jika ada error encoding Unicode)
$env:PYTHONIOENCODING="utf-8"; python test_rsa_oaep.py

# Linux / macOS
python test_rsa_oaep.py
```

### 3. Quick Self-Test (CLI)

```bash
python rsa_oaep_crypto.py
```

---

## Panduan Penggunaan GUI

Tampilan GUI terdiri dari **3 kartu utama** dan area **log** di bagian bawah:

### 🔑 Key Generation (Kartu Kiri)

Digunakan untuk membuat pasangan kunci RSA-2048 baru.

1. Klik tombol **"…"** di samping **Public Key File** → pilih lokasi dan nama file untuk menyimpan kunci publik (contoh: `mykey.pub`).
2. Klik tombol **"…"** di samping **Private Key File** → pilih lokasi dan nama file untuk menyimpan kunci privat (contoh: `mykey.key`).
3. Klik **"⚡ Generate Key Pair"**.
4. Tunggu beberapa detik — progress bar dan log akan menampilkan status. Setelah selesai, kedua file kunci akan tersimpan.

**Format file kunci** (teks hexadecimal):

```
# RSA-2048 Public Key
n=00AABBCCDD...
e=10001
```

```
# RSA-2048 Private Key
n=00AABBCCDD...
d=00112233FF...
```

---

### 🔒 Encrypt (Kartu Tengah)

Digunakan untuk mengenkripsi file apapun (text, image, video, audio, binary executable).

1. **Plaintext File** — klik **"…"** → pilih file yang ingin dienkripsi.
2. **Public Key File** — klik **"…"** → pilih file kunci publik (`.pub`) yang sudah di-generate.
3. **Output (Ciphertext)** — klik **"…"** → pilih lokasi dan nama file output (contoh: `dokumen.enc`).
4. Klik **"🔒 Encrypt File"**.
5. Progress bar menunjukkan kemajuan. Log menampilkan ukuran file, waktu proses, dan hash SHA-256 dari file asli.

---

### 🔓 Decrypt (Kartu Kanan)

Digunakan untuk mendekripsi file yang sudah dienkripsi.

1. **Ciphertext File** — klik **"…"** → pilih file ciphertext (`.enc`) hasil enkripsi.
2. **Private Key File** — klik **"…"** → pilih file kunci privat (`.key`) yang sesuai.
3. **Output (Plaintext)** — klik **"…"** → pilih lokasi dan nama file output untuk hasil dekripsi.
4. Klik **"🔓 Decrypt File"**.
5. File hasil dekripsi akan identik (byte-per-byte) dengan file plaintext asli.

> **Verifikasi**: Bandingkan hash SHA-256 yang ditampilkan di log antara file asli (saat enkripsi) dan file hasil dekripsi — keduanya harus sama.

---

## Detail Teknis Implementasi

### RSA Key Generation

- **Primality test**: Miller-Rabin dengan 40 rounds (probabilitas error < 2⁻⁸⁰)
- Dua prime 1024-bit `p` dan `q` → `n = p × q` (2048 bit)
- Public exponent `e = 65537`
- Private exponent `d = e⁻¹ mod φ(n)` via Extended Euclidean Algorithm

### OAEP Padding (RFC 8017 / PKCS#1 v2.2)

- Hash function: **SHA-256** (`hLen = 32 bytes`)
- Mask Generation Function: **MGF1** berbasis SHA-256
- Ukuran maksimum plaintext per blok: `256 - 2×32 - 2 = 190 bytes`
- Random seed 32 bytes via `os.urandom()` untuk setiap blok

### Penanganan File Besar (Chunking)

Karena RSA-OAEP hanya bisa mengenkripsi maksimal **190 bytes** per blok, file besar ditangani dengan cara:

1. Plaintext dipecah menjadi blok-blok **190 bytes**.
2. Setiap blok di-encode dengan OAEP lalu di-encrypt dengan RSA → menghasilkan **256 bytes** ciphertext.
3. File ciphertext diawali **4 bytes header** berisi jumlah blok (big-endian uint32).

```
Format ciphertext:
┌──────────────────────┬──────────────┬──────────────┬─────┐
│ Block count (4 byte) │ Block 1      │ Block 2      │ ... │
│ big-endian uint32    │ (256 bytes)  │ (256 bytes)  │     │
└──────────────────────┴──────────────┴──────────────┴─────┘
```

### Operasi RSA

- **Enkripsi**: `c = m^e mod n`
- **Dekripsi**: `m = c^d mod n`
- Menggunakan built-in `pow(base, exp, mod)` Python untuk modular exponentiation yang efisien.

---

## Hasil Testing

Test suite mencakup **11 test case** yang semuanya lulus:

| # | Kategori | Test | Status |
|---|----------|------|--------|
| 1 | MGF1 | Deterministic output, different seeds → different masks | ✅ |
| 2 | OAEP | Round-trip encode/decode (0–190 bytes) | ✅ |
| 3 | OAEP | Reject message > 190 bytes | ✅ |
| 4 | Key Gen | 2048-bit key, basic encrypt/decrypt integer | ✅ |
| 5 | RSA-OAEP | Single-block round-trip (0, 1, 50, 190 bytes) | ✅ |
| 6 | Chunked | Multi-block round-trip (0–4096 bytes, 10 sizes) | ✅ |
| 7 | Key I/O | Save/load public & private key in hex format | ✅ |
| 8 | File I/O | Round-trip 7 file types (text, binary, empty, edge cases) | ✅ |
| 9 | Error | Corrupted ciphertext → rejected | ✅ |
| 10 | Error | Wrong key → rejected | ✅ |
| 11 | Error | Truncated ciphertext → rejected | ✅ |

---

## Requirements

- **Python 3.8+** (hanya standard library, tidak ada `pip install` yang diperlukan)
- OS: Windows / Linux / macOS
