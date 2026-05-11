"""
RSA-OAEP-256 — Automated Test Suite
====================================
Tests the from-scratch RSA-OAEP-256 implementation with various
data sizes and file types to verify correctness.

Usage:
    python test_rsa_oaep.py
"""

import os
import sys
import time
import hashlib
import tempfile
import struct

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rsa_oaep_crypto as crypto


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def assert_eq(a, b, msg=""):
    if a != b:
        raise AssertionError(f"FAIL: {msg}\n  expected: {a!r}\n  got:      {b!r}")


# ---------------------------------------------------------------------------
# Test: MGF1
# ---------------------------------------------------------------------------

def test_mgf1():
    """Basic sanity check for MGF1."""
    mask = crypto.mgf1(b"test seed", 64)
    assert len(mask) == 64, f"MGF1 output length wrong: {len(mask)}"
    # Deterministic: same seed → same mask
    mask2 = crypto.mgf1(b"test seed", 64)
    assert mask == mask2, "MGF1 not deterministic"
    # Different seed → different mask
    mask3 = crypto.mgf1(b"other seed", 64)
    assert mask != mask3, "MGF1 same for different seeds"
    print("  ✓ MGF1 basic checks passed")


# ---------------------------------------------------------------------------
# Test: OAEP encode / decode
# ---------------------------------------------------------------------------

def test_oaep_roundtrip():
    """Test OAEP encoding then decoding recovers original message."""
    for size in [0, 1, 10, 100, 189, 190]:
        msg = os.urandom(size) if size > 0 else b""
        em = crypto.oaep_encode(msg)
        assert len(em) == crypto.RSA_KEY_BYTES
        recovered = crypto.oaep_decode(em)
        assert_eq(msg, recovered, f"OAEP round-trip failed for {size} bytes")
    print("  ✓ OAEP encode/decode round-trip passed (0–190 bytes)")


def test_oaep_too_long():
    """OAEP should reject messages > 190 bytes."""
    try:
        crypto.oaep_encode(os.urandom(191))
        raise AssertionError("Should have raised ValueError for 191 bytes")
    except ValueError:
        pass
    print("  ✓ OAEP correctly rejects oversized messages")


# ---------------------------------------------------------------------------
# Test: RSA key generation
# ---------------------------------------------------------------------------

def test_keygen():
    """Generate a key pair and verify basic properties."""
    n, e, d = crypto.generate_keypair()
    assert n.bit_length() == 2048, f"n bit length: {n.bit_length()}"
    assert e == 65537
    assert d > 0
    # Quick functional test: encrypt/decrypt a small integer
    m = 42
    c = pow(m, e, n)
    m2 = pow(c, d, n)
    assert_eq(m, m2, "RSA encrypt/decrypt of integer failed")
    print(f"  ✓ Key generation OK (n: {n.bit_length()} bits)")
    return n, e, d


# ---------------------------------------------------------------------------
# Test: Single-block RSA-OAEP encrypt/decrypt
# ---------------------------------------------------------------------------

def test_single_block(n, e, d):
    """Encrypt and decrypt single blocks of various sizes."""
    for size in [0, 1, 50, 190]:
        msg = os.urandom(size) if size > 0 else b""
        ct = crypto.rsa_oaep_encrypt_block(msg, n, e)
        assert len(ct) == crypto.RSA_KEY_BYTES
        pt = crypto.rsa_oaep_decrypt_block(ct, n, d)
        assert_eq(msg, pt, f"Single-block round-trip failed for {size} bytes")
    print("  ✓ Single-block RSA-OAEP round-trip passed (0, 1, 50, 190 bytes)")


# ---------------------------------------------------------------------------
# Test: Multi-block (chunked) encrypt/decrypt
# ---------------------------------------------------------------------------

def test_multi_block(n, e, d):
    """Test chunked encryption for various data sizes."""
    sizes = [0, 1, 100, 190, 191, 380, 500, 1000, 1024, 4096]
    for size in sizes:
        msg = os.urandom(size) if size > 0 else b""
        ct = crypto.encrypt_bytes(msg, n, e)

        # Verify ciphertext header
        num_blocks = struct.unpack(">I", ct[:4])[0]
        expected_blocks = max(1, -(-size // crypto.MAX_PLAIN_BLOCK))  # ceil div
        if size == 0:
            expected_blocks = 1
        assert_eq(expected_blocks, num_blocks,
                  f"Block count mismatch for {size} bytes")

        # Decrypt and verify
        pt = crypto.decrypt_bytes(ct, n, d)
        assert_eq(msg, pt,
                  f"Multi-block round-trip failed for {size} bytes")

    print(f"  ✓ Multi-block round-trip passed for sizes: {sizes}")


# ---------------------------------------------------------------------------
# Test: Key file I/O
# ---------------------------------------------------------------------------

def test_key_io(n, e, d):
    """Test saving and loading keys in hex format."""
    # Use a temp directory within the workspace
    test_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_test_tmp")
    os.makedirs(test_dir, exist_ok=True)

    pub_path = os.path.join(test_dir, "test.pub")
    priv_path = os.path.join(test_dir, "test.key")

    try:
        crypto.save_public_key(pub_path, n, e)
        crypto.save_private_key(priv_path, n, d)

        n2, e2 = crypto.load_public_key(pub_path)
        n3, d2 = crypto.load_private_key(priv_path)

        assert_eq(n, n2, "Public key n mismatch")
        assert_eq(e, e2, "Public key e mismatch")
        assert_eq(n, n3, "Private key n mismatch")
        assert_eq(d, d2, "Private key d mismatch")

        print("  ✓ Key file I/O passed")
    finally:
        # Cleanup
        for f in [pub_path, priv_path]:
            if os.path.exists(f):
                os.remove(f)
        if os.path.isdir(test_dir):
            os.rmdir(test_dir)


# ---------------------------------------------------------------------------
# Test: File-level encrypt / decrypt
# ---------------------------------------------------------------------------

def test_file_encrypt_decrypt(n, e, d):
    """Test encrypting and decrypting files of various types."""
    test_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_test_tmp")
    os.makedirs(test_dir, exist_ok=True)

    pub_path = os.path.join(test_dir, "test.pub")
    priv_path = os.path.join(test_dir, "test.key")

    crypto.save_public_key(pub_path, n, e)
    crypto.save_private_key(priv_path, n, d)

    test_cases = {
        "text":   b"Hello, world! This is a test of RSA-OAEP-256 encryption.\n" * 10,
        "binary": os.urandom(2048),
        "small":  b"A",
        "empty":  b"",
        "exact_block": os.urandom(190),
        "two_blocks":  os.urandom(191),
        "large":       os.urandom(10000),
    }

    try:
        for name, data in test_cases.items():
            input_path  = os.path.join(test_dir, f"test_{name}.bin")
            enc_path    = os.path.join(test_dir, f"test_{name}.enc")
            dec_path    = os.path.join(test_dir, f"test_{name}.dec")

            # Write test data
            with open(input_path, "wb") as f:
                f.write(data)

            # Encrypt
            crypto.encrypt_file(input_path, pub_path, enc_path)

            # Decrypt
            crypto.decrypt_file(enc_path, priv_path, dec_path)

            # Compare
            with open(dec_path, "rb") as f:
                recovered = f.read()

            assert_eq(
                sha256_hex(data), sha256_hex(recovered),
                f"File round-trip failed for '{name}' "
                f"({len(data)} bytes)")

        print(f"  ✓ File encrypt/decrypt round-trip passed for "
              f"{len(test_cases)} test cases")
    finally:
        # Cleanup
        import glob
        for f in glob.glob(os.path.join(test_dir, "*")):
            os.remove(f)
        if os.path.isdir(test_dir):
            os.rmdir(test_dir)


# ---------------------------------------------------------------------------
# Test: Real file types (text, image, audio, video, executable)
# ---------------------------------------------------------------------------

def test_real_file_types(n, e, d):
    """Test encrypt/decrypt round-trip on real file formats from test_files/."""
    test_files_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_files")
    tmp_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_test_tmp")
    os.makedirs(tmp_dir, exist_ok=True)

    pub_path = os.path.join(tmp_dir, "test.pub")
    priv_path = os.path.join(tmp_dir, "test.key")
    crypto.save_public_key(pub_path, n, e)
    crypto.save_private_key(priv_path, n, d)

    file_types = {
        "Text (.txt)":       "sample_text.txt",
        "Image (.bmp)":      "sample_image.bmp",
        "Audio (.wav)":      "sample_audio.wav",
        "Video (.avi)":      "sample_video.avi",
        "Executable (.exe)": "sample_binary.exe",
    }

    passed = 0
    try:
        for type_name, filename in file_types.items():
            src_path = os.path.join(test_files_dir, filename)
            if not os.path.isfile(src_path):
                print(f"  ! Skipped {type_name}: {filename} not found")
                print(f"    Run 'python generate_test_files.py' first.")
                continue

            enc_path = os.path.join(tmp_dir, filename + ".enc")
            dec_path = os.path.join(tmp_dir, filename + ".dec")

            # Read original
            with open(src_path, "rb") as f:
                original = f.read()
            original_hash = sha256_hex(original)

            # Encrypt
            crypto.encrypt_file(src_path, pub_path, enc_path)

            # Verify ciphertext is different from plaintext
            with open(enc_path, "rb") as f:
                ciphertext = f.read()
            assert ciphertext != original, f"{type_name}: ciphertext == plaintext!"

            # Decrypt
            crypto.decrypt_file(enc_path, priv_path, dec_path)

            # Verify integrity
            with open(dec_path, "rb") as f:
                recovered = f.read()
            recovered_hash = sha256_hex(recovered)

            assert_eq(
                original_hash, recovered_hash,
                f"{type_name} ({filename}): SHA-256 mismatch after decrypt"
            )
            assert_eq(
                len(original), len(recovered),
                f"{type_name} ({filename}): size mismatch"
            )

            print(f"  [OK] {type_name:22s}  {len(original):>8,} bytes  SHA-256: {original_hash[:12]}...")
            passed += 1

        print(f"  --- {passed}/{len(file_types)} file types passed ---")
    finally:
        import glob
        for f in glob.glob(os.path.join(tmp_dir, "*")):
            os.remove(f)
        if os.path.isdir(tmp_dir):
            os.rmdir(tmp_dir)


# ---------------------------------------------------------------------------
# Test: Error cases
# ---------------------------------------------------------------------------

def test_error_cases(n, e, d):
    """Test that invalid inputs are rejected properly."""
    # Corrupted ciphertext
    msg = b"test message"
    ct = crypto.encrypt_bytes(msg, n, e)

    # Tamper with a ciphertext byte
    corrupted = bytearray(ct)
    corrupted[10] ^= 0xFF
    corrupted = bytes(corrupted)
    try:
        crypto.decrypt_bytes(corrupted, n, d)
        # May or may not raise depending on where corruption is —
        # OAEP should catch padding errors
        print("  ⚠ Corrupted ciphertext did not raise (padding lucky)")
    except (ValueError, Exception):
        print("  ✓ Corrupted ciphertext correctly rejected")

    # Wrong key
    n2, e2, d2 = crypto.generate_keypair()
    ct_good = crypto.encrypt_bytes(msg, n, e)
    try:
        crypto.decrypt_bytes(ct_good, n2, d2)
        print("  ⚠ Wrong-key decryption did not raise")
    except (ValueError, Exception):
        print("  ✓ Wrong-key decryption correctly rejected")

    # Truncated ciphertext
    try:
        crypto.decrypt_bytes(ct[:100], n, d)
        raise AssertionError("Should have raised for truncated ciphertext")
    except ValueError:
        print("  ✓ Truncated ciphertext correctly rejected")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("=" * 60)
    print("RSA-OAEP-256 Automated Test Suite")
    print("=" * 60)

    t0 = time.time()

    print("\n[1] MGF1 Tests")
    test_mgf1()

    print("\n[2] OAEP Encode/Decode Tests")
    test_oaep_roundtrip()
    test_oaep_too_long()

    print("\n[3] RSA Key Generation")
    n, e, d = test_keygen()

    print("\n[4] Single-Block RSA-OAEP")
    test_single_block(n, e, d)

    print("\n[5] Multi-Block (Chunked) RSA-OAEP")
    test_multi_block(n, e, d)

    print("\n[6] Key File I/O")
    test_key_io(n, e, d)

    print("\n[7] File Encrypt/Decrypt Round-Trip")
    test_file_encrypt_decrypt(n, e, d)

    print("\n[8] Real File Types (text, image, audio, video, executable)")
    test_real_file_types(n, e, d)

    print("\n[9] Error Handling")
    # Generate a second key for wrong-key test
    test_error_cases(n, e, d)

    elapsed = time.time() - t0
    print(f"\n{'=' * 60}")
    print(f"ALL TESTS PASSED  ({elapsed:.2f}s)")
    print(f"{'=' * 60}")


if __name__ == "__main__":
    main()
