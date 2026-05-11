"""
RSA-OAEP-256 Cryptographic Module — From-Scratch Implementation
================================================================
Implements RSA key generation (2048-bit), OAEP padding (SHA-256),
and chunked encrypt/decrypt for arbitrary-size files.

Only standard library modules are used:
  - hashlib  : SHA-256 hash function
  - os       : os.urandom for CSPRNG
  - struct   : packing/unpacking integers
  - math     : gcd (Python 3.5+)

No external cryptography libraries are used.
"""

import hashlib
import os
import struct
import math
import secrets


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

RSA_KEY_BITS = 2048                       # Key size in bits
RSA_KEY_BYTES = RSA_KEY_BITS // 8         # 256 bytes
HASH_LEN = 32                            # SHA-256 output length in bytes
MAX_PLAIN_BLOCK = RSA_KEY_BYTES - 2 * HASH_LEN - 2   # 190 bytes
PUBLIC_EXPONENT = 65537


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def _sha256(data: bytes) -> bytes:
    """Return SHA-256 digest of *data*."""
    return hashlib.sha256(data).digest()


def _i2osp(x: int, x_len: int) -> bytes:
    """Integer-to-Octet-String Primitive (RFC 8017 §4.1)."""
    return x.to_bytes(x_len, byteorder='big')


def _os2ip(x_bytes: bytes) -> int:
    """Octet-String-to-Integer Primitive (RFC 8017 §4.2)."""
    return int.from_bytes(x_bytes, byteorder='big')


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two equal-length byte strings."""
    return bytes(x ^ y for x, y in zip(a, b))


# ---------------------------------------------------------------------------
# MGF1 — Mask Generation Function 1 (RFC 8017 §B.2.1)
# ---------------------------------------------------------------------------

def mgf1(seed: bytes, mask_len: int) -> bytes:
    """
    MGF1 using SHA-256.

    Parameters
    ----------
    seed : bytes
        The seed from which the mask is generated.
    mask_len : int
        Intended length in octets of the mask (at most 2^32 * hLen).

    Returns
    -------
    bytes
        Mask of length *mask_len*.
    """
    if mask_len > (2 ** 32) * HASH_LEN:
        raise ValueError("mask too long")

    t = b""
    counter = 0
    while len(t) < mask_len:
        c = _i2osp(counter, 4)
        t += _sha256(seed + c)
        counter += 1
    return t[:mask_len]


# ---------------------------------------------------------------------------
# OAEP Encoding / Decoding (RFC 8017 §7.1)
# ---------------------------------------------------------------------------

def oaep_encode(message: bytes, k: int = RSA_KEY_BYTES,
                label: bytes = b"") -> bytes:
    """
    EME-OAEP encoding.

    Parameters
    ----------
    message : bytes
        Message to encode.  len(message) ≤ k - 2*hLen - 2.
    k : int
        RSA modulus length in bytes.
    label : bytes
        Optional label (default empty).

    Returns
    -------
    bytes
        Encoded message EM of length *k*.
    """
    m_len = len(message)
    h_len = HASH_LEN
    max_m_len = k - 2 * h_len - 2

    if m_len > max_m_len:
        raise ValueError(
            f"message too long ({m_len} bytes, max {max_m_len})")

    l_hash = _sha256(label)
    ps_len = max_m_len - m_len           # padding string length (may be 0)
    ps = b"\x00" * ps_len

    # DB = lHash || PS || 0x01 || M
    db = l_hash + ps + b"\x01" + message
    assert len(db) == k - h_len - 1

    # Random seed
    seed = os.urandom(h_len)

    # dbMask = MGF1(seed, k - hLen - 1)
    db_mask = mgf1(seed, k - h_len - 1)
    masked_db = _xor_bytes(db, db_mask)

    # seedMask = MGF1(maskedDB, hLen)
    seed_mask = mgf1(masked_db, h_len)
    masked_seed = _xor_bytes(seed, seed_mask)

    # EM = 0x00 || maskedSeed || maskedDB
    em = b"\x00" + masked_seed + masked_db
    assert len(em) == k
    return em


def oaep_decode(em: bytes, k: int = RSA_KEY_BYTES,
                label: bytes = b"") -> bytes:
    """
    EME-OAEP decoding.

    Parameters
    ----------
    em : bytes
        Encoded message of length *k*.
    k : int
        RSA modulus length in bytes.
    label : bytes
        Optional label (must match encoding label).

    Returns
    -------
    bytes
        Recovered message M.

    Raises
    ------
    ValueError
        If the encoded message is invalid (decryption error).
    """
    h_len = HASH_LEN

    if len(em) != k:
        raise ValueError("decryption error: invalid EM length")

    # Split EM
    y = em[0]
    masked_seed = em[1: 1 + h_len]
    masked_db = em[1 + h_len:]

    if y != 0:
        raise ValueError("decryption error: Y != 0x00")

    # Recover seed
    seed_mask = mgf1(masked_db, h_len)
    seed = _xor_bytes(masked_seed, seed_mask)

    # Recover DB
    db_mask = mgf1(seed, k - h_len - 1)
    db = _xor_bytes(masked_db, db_mask)

    # Split DB = lHash' || PS || 0x01 || M
    l_hash = _sha256(label)
    l_hash_prime = db[:h_len]

    if l_hash_prime != l_hash:
        raise ValueError("decryption error: label hash mismatch")

    # Find 0x01 separator after lHash'
    rest = db[h_len:]
    sep_index = None
    for i, byte in enumerate(rest):
        if byte == 0x01:
            sep_index = i
            break
        elif byte != 0x00:
            raise ValueError("decryption error: invalid padding")

    if sep_index is None:
        raise ValueError("decryption error: separator not found")

    message = rest[sep_index + 1:]
    return message


# ---------------------------------------------------------------------------
# Miller-Rabin Primality Test
# ---------------------------------------------------------------------------

def _is_probably_prime(n: int, rounds: int = 40) -> bool:
    """
    Miller-Rabin probabilistic primality test.

    Parameters
    ----------
    n : int
        Integer to test.
    rounds : int
        Number of witness rounds (40 gives error probability < 2^-80).

    Returns
    -------
    bool
        True if *n* is probably prime.
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Write n-1 as 2^r * d with d odd
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Witness loop
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2      # random a in [2, n-2]
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def _generate_prime(bits: int) -> int:
    """Generate a random probable prime of *bits* bits."""
    while True:
        # Generate random odd number with MSB set
        candidate = int.from_bytes(os.urandom(bits // 8), 'big')
        candidate |= (1 << (bits - 1)) | 1   # set MSB and LSB
        if _is_probably_prime(candidate):
            return candidate


# ---------------------------------------------------------------------------
# Extended Euclidean Algorithm & Modular Inverse
# ---------------------------------------------------------------------------

def _extended_gcd(a: int, b: int):
    """Return (gcd, x, y) such that a*x + b*y = gcd."""
    if a == 0:
        return b, 0, 1
    g, x, y = _extended_gcd(b % a, a)
    return g, y - (b // a) * x, x


def _mod_inverse(e: int, phi: int) -> int:
    """Compute modular inverse of e mod phi."""
    g, x, _ = _extended_gcd(e % phi, phi)
    if g != 1:
        raise ValueError("modular inverse does not exist")
    return x % phi


# ---------------------------------------------------------------------------
# RSA Key Generation
# ---------------------------------------------------------------------------

def generate_keypair(bits: int = RSA_KEY_BITS):
    """
    Generate an RSA key pair.

    Parameters
    ----------
    bits : int
        Key size in bits (default 2048).

    Returns
    -------
    tuple
        (n, e, d) where (n, e) is the public key and (n, d) is the private key.
    """
    half_bits = bits // 2

    while True:
        p = _generate_prime(half_bits)
        q = _generate_prime(half_bits)

        if p == q:
            continue

        n = p * q

        # Verify n has the correct bit length
        if n.bit_length() != bits:
            continue

        phi = (p - 1) * (q - 1)
        e = PUBLIC_EXPONENT

        if math.gcd(e, phi) != 1:
            continue

        d = _mod_inverse(e, phi)
        return (n, e, d)


# ---------------------------------------------------------------------------
# RSA Encrypt / Decrypt Primitives
# ---------------------------------------------------------------------------

def _rsaep(m: int, e: int, n: int) -> int:
    """RSA Encryption Primitive: c = m^e mod n."""
    if not (0 <= m < n):
        raise ValueError("message representative out of range")
    return pow(m, e, n)


def _rsadp(c: int, d: int, n: int) -> int:
    """RSA Decryption Primitive: m = c^d mod n."""
    if not (0 <= c < n):
        raise ValueError("ciphertext representative out of range")
    return pow(c, d, n)


# ---------------------------------------------------------------------------
# High-Level: RSA-OAEP Encrypt / Decrypt (single block)
# ---------------------------------------------------------------------------

def rsa_oaep_encrypt_block(message: bytes, n: int, e: int) -> bytes:
    """
    Encrypt a single message block (≤ 190 bytes) with RSA-OAEP.

    Returns
    -------
    bytes
        Ciphertext of exactly RSA_KEY_BYTES (256) bytes.
    """
    k = RSA_KEY_BYTES
    em = oaep_encode(message, k)
    m_int = _os2ip(em)
    c_int = _rsaep(m_int, e, n)
    return _i2osp(c_int, k)


def rsa_oaep_decrypt_block(ciphertext: bytes, n: int, d: int) -> bytes:
    """
    Decrypt a single ciphertext block (exactly 256 bytes) with RSA-OAEP.

    Returns
    -------
    bytes
        Recovered plaintext.
    """
    k = RSA_KEY_BYTES
    if len(ciphertext) != k:
        raise ValueError(f"ciphertext block must be {k} bytes")
    c_int = _os2ip(ciphertext)
    m_int = _rsadp(c_int, d, n)
    em = _i2osp(m_int, k)
    return oaep_decode(em, k)


# ---------------------------------------------------------------------------
# High-Level: Chunked Encrypt / Decrypt for arbitrary-size data
# ---------------------------------------------------------------------------

def encrypt_bytes(plaintext: bytes, n: int, e: int,
                  progress_callback=None) -> bytes:
    """
    Encrypt arbitrary-length plaintext using RSA-OAEP-256 with chunking.

    The output format is:
        [4 bytes — block count as big-endian uint32]
        [256 bytes — ciphertext block 1]
        [256 bytes — ciphertext block 2]
        ...

    Parameters
    ----------
    plaintext : bytes
        Data to encrypt.
    n, e : int
        RSA public key components.
    progress_callback : callable, optional
        Called with (current_block, total_blocks) for progress reporting.

    Returns
    -------
    bytes
        Ciphertext with header.
    """
    # Split plaintext into chunks of MAX_PLAIN_BLOCK bytes
    chunks = []
    offset = 0
    while offset < len(plaintext):
        end = min(offset + MAX_PLAIN_BLOCK, len(plaintext))
        chunks.append(plaintext[offset:end])
        offset = end

    # Handle empty plaintext
    if not chunks:
        chunks = [b""]

    num_blocks = len(chunks)
    parts = [struct.pack(">I", num_blocks)]

    for i, chunk in enumerate(chunks):
        ct_block = rsa_oaep_encrypt_block(chunk, n, e)
        parts.append(ct_block)
        if progress_callback:
            progress_callback(i + 1, num_blocks)

    return b"".join(parts)


def decrypt_bytes(ciphertext: bytes, n: int, d: int,
                  progress_callback=None) -> bytes:
    """
    Decrypt ciphertext produced by encrypt_bytes.

    Parameters
    ----------
    ciphertext : bytes
        Ciphertext with 4-byte header.
    n, d : int
        RSA private key components.
    progress_callback : callable, optional
        Called with (current_block, total_blocks) for progress reporting.

    Returns
    -------
    bytes
        Recovered plaintext.
    """
    if len(ciphertext) < 4:
        raise ValueError("ciphertext too short (missing header)")

    num_blocks = struct.unpack(">I", ciphertext[:4])[0]
    expected_len = 4 + num_blocks * RSA_KEY_BYTES

    if len(ciphertext) != expected_len:
        raise ValueError(
            f"ciphertext length mismatch: expected {expected_len}, "
            f"got {len(ciphertext)}")

    parts = []
    for i in range(num_blocks):
        start = 4 + i * RSA_KEY_BYTES
        end = start + RSA_KEY_BYTES
        block = ciphertext[start:end]
        pt_block = rsa_oaep_decrypt_block(block, n, d)
        parts.append(pt_block)
        if progress_callback:
            progress_callback(i + 1, num_blocks)

    return b"".join(parts)


# ---------------------------------------------------------------------------
# Key File I/O — Hexadecimal text format
# ---------------------------------------------------------------------------

def save_public_key(filepath: str, n: int, e: int) -> None:
    """
    Save RSA public key to a text file in hexadecimal format.

    Format:
        # RSA-2048 Public Key
        n=<hex>
        e=<hex>
    """
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("# RSA-2048 Public Key\n")
        f.write(f"n={n:0{RSA_KEY_BYTES * 2}X}\n")
        f.write(f"e={e:X}\n")


def save_private_key(filepath: str, n: int, d: int) -> None:
    """
    Save RSA private key to a text file in hexadecimal format.

    Format:
        # RSA-2048 Private Key
        n=<hex>
        d=<hex>
    """
    with open(filepath, "w", encoding="utf-8") as f:
        f.write("# RSA-2048 Private Key\n")
        f.write(f"n={n:0{RSA_KEY_BYTES * 2}X}\n")
        f.write(f"d={d:0{RSA_KEY_BYTES * 2}X}\n")


def load_key(filepath: str) -> dict:
    """
    Load an RSA key from a hex text file.

    Returns
    -------
    dict
        Dictionary with keys like 'n', 'e', 'd' (whichever are present).
    """
    key_data = {}
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, v = line.split("=", 1)
                key_data[k.strip().lower()] = int(v.strip(), 16)
    return key_data


def load_public_key(filepath: str):
    """
    Load RSA public key from file.

    Returns
    -------
    tuple
        (n, e)
    """
    data = load_key(filepath)
    if "n" not in data or "e" not in data:
        raise ValueError(
            "Public key file must contain 'n' and 'e' fields")
    return data["n"], data["e"]


def load_private_key(filepath: str):
    """
    Load RSA private key from file.

    Returns
    -------
    tuple
        (n, d)
    """
    data = load_key(filepath)
    if "n" not in data or "d" not in data:
        raise ValueError(
            "Private key file must contain 'n' and 'd' fields")
    return data["n"], data["d"]


# ---------------------------------------------------------------------------
# File-level encrypt / decrypt helpers
# ---------------------------------------------------------------------------

def encrypt_file(input_path: str, key_path: str, output_path: str,
                 progress_callback=None) -> None:
    """
    Encrypt a file using RSA-OAEP-256.

    Parameters
    ----------
    input_path : str
        Path to the plaintext file.
    key_path : str
        Path to the public key file (hex format).
    output_path : str
        Path where the ciphertext will be written.
    progress_callback : callable, optional
        Called with (current_block, total_blocks).
    """
    n, e = load_public_key(key_path)
    with open(input_path, "rb") as f:
        plaintext = f.read()
    ciphertext = encrypt_bytes(plaintext, n, e, progress_callback)
    with open(output_path, "wb") as f:
        f.write(ciphertext)


def decrypt_file(input_path: str, key_path: str, output_path: str,
                 progress_callback=None) -> None:
    """
    Decrypt a file using RSA-OAEP-256.

    Parameters
    ----------
    input_path : str
        Path to the ciphertext file.
    key_path : str
        Path to the private key file (hex format).
    output_path : str
        Path where the plaintext will be written.
    progress_callback : callable, optional
        Called with (current_block, total_blocks).
    """
    n, d = load_private_key(key_path)
    with open(input_path, "rb") as f:
        ciphertext = f.read()
    plaintext = decrypt_bytes(ciphertext, n, d, progress_callback)
    with open(output_path, "wb") as f:
        f.write(plaintext)


# ---------------------------------------------------------------------------
# CLI quick test (python rsa_oaep_crypto.py)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=== RSA-OAEP-256 Quick Self-Test ===")
    print("Generating 2048-bit RSA key pair...")
    n, e, d = generate_keypair()
    print(f"  n bit-length : {n.bit_length()}")
    print(f"  e            : {e}")
    print(f"  d bit-length : {d.bit_length()}")

    test_msg = b"Hello, RSA-OAEP-256!"
    print(f"\nPlaintext : {test_msg}")

    ct = rsa_oaep_encrypt_block(test_msg, n, e)
    print(f"Ciphertext: {ct[:32].hex()}... ({len(ct)} bytes)")

    pt = rsa_oaep_decrypt_block(ct, n, d)
    print(f"Decrypted : {pt}")
    assert pt == test_msg, "MISMATCH!"
    print("✓ Single-block round-trip OK")

    # Multi-block test
    big_msg = os.urandom(500)
    ct2 = encrypt_bytes(big_msg, n, e)
    pt2 = decrypt_bytes(ct2, n, d)
    assert pt2 == big_msg, "MISMATCH!"
    print(f"✓ Multi-block round-trip OK ({len(big_msg)} bytes → "
          f"{len(ct2)} bytes ciphertext)")

    print("\nAll self-tests passed!")
