#!/usr/bin/env python3
"""Comprehensive test suite for Crypto Tool v3.0 modules and Flask API endpoints."""
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from algorithms import hashing, signatures, pqc, modes_and_ciphers
from identification import analyzer
from utils import steganography, key_manager, benchmarks, envelope, ctf_lab
from app import app


def test_hashing_kdf_encodings():
    all_h = hashing.compute_all_hashes(b"hello")
    assert len(all_h["sha256"]["hex"]) == 64
    assert len(all_h["blake2b"]["hex"]) == 128

    mac = hashing.compute_hmac(b"msg", b"secret", "sha256")
    assert hashing.verify_hmac(b"msg", b"secret", mac["hex"], "sha256")
    assert not hashing.verify_hmac(b"msg", b"wrong", mac["hex"], "sha256")

    for kdf_name in ("argon2id", "pbkdf2", "scrypt", "hkdf"):
        res = hashing.derive_key("password123", kdf=kdf_name, length=32)
        assert len(res["derived_hex"]) == 64

    for fmt in ("base64", "base32", "base58", "hex", "binary", "url", "morse"):
        sample = b"HELLO 123" if fmt == "morse" else b"CryptoTool!"
        enc = hashing.encode_data(sample, fmt)
        dec = hashing.decode_data(enc, fmt)
        assert dec == sample, f"Encoding roundtrip failed for {fmt}: {dec} != {sample}"
    print("✅ Hashing, HMAC, KDF, and Encodings passed")


def test_signatures_kex_jwt_x509():
    for algo in ("ed25519", "ecdsa", "rsa-pss"):
        kp = signatures.generate_signing_keypair(algo)
        sig = signatures.sign_message(b"verify me", kp["private_key_pem"], algo)
        assert signatures.verify_signature(b"verify me", sig["signature_base64"], kp["public_key_pem"], algo)
        assert not signatures.verify_signature(b"tampered", sig["signature_base64"], kp["public_key_pem"], algo)

    for proto in ("x25519", "ecdh"):
        kex = signatures.simulate_key_exchange(proto)
        assert kex["secrets_match"]

    tok = signatures.jwt_create({"sub": "user1", "admin": True}, "topsecret")
    info = signatures.jwt_inspect(tok, "topsecret")
    assert info["signature_verified"] is True
    assert info["payload"]["sub"] == "user1"

    pem = signatures.generate_self_signed_cert("test.local")
    cert_info = signatures.inspect_x509_pem(pem)
    assert "test.local" in cert_info["subject"]
    print("✅ Signatures, Key Exchange, JWT, and X.509 passed")


def test_pqc():
    kem = pqc.simulate_ml_kem("ML-KEM-768")
    assert kem["decapsulation_success"] is True
    dsa = pqc.simulate_ml_dsa(b"Quantum message", "ML-DSA-65")
    assert dsa["signature_valid"] is True
    print("✅ Post-Quantum (ML-KEM & ML-DSA) passed")


def test_modes_and_extra_classical():
    pt = b"Structured block test 1234567890"
    key = os.urandom(32)
    for m in ("ECB", "CBC", "CTR", "GCM"):
        enc = modes_and_ciphers.encrypt_aes_mode(pt, key, m)
        dec = modes_and_ciphers.decrypt_aes_mode(enc["ciphertext"], key, m, enc["iv"], enc.get("tag", b""))
        assert dec == pt

    cc = modes_and_ciphers.encrypt_chacha20_poly1305(pt)
    assert modes_and_ciphers.decrypt_chacha20_poly1305(cc["ciphertext"], cc["key"], cc["nonce"]) == pt

    cam = modes_and_ciphers.encrypt_camellia(pt)
    assert modes_and_ciphers.decrypt_camellia(cam["ciphertext"], cam["key"], cam["iv"]) == pt

    rc = modes_and_ciphers.rc4_crypt(pt, b"rc4secretkey1234")
    assert modes_and_ciphers.rc4_crypt(rc, b"rc4secretkey1234") == pt

    vis = modes_and_ciphers.compare_block_modes_visual()
    assert vis["modes"]["ECB"]["pattern_leaked"] is True
    assert vis["modes"]["CBC"]["pattern_leaked"] is False

    assert modes_and_ciphers.caesar_cipher(modes_and_ciphers.caesar_cipher("HELLO", 5), 5, decrypt=True) == "HELLO"
    assert modes_and_ciphers.atbash_cipher(modes_and_ciphers.atbash_cipher("HELLO")) == "HELLO"
    assert modes_and_ciphers.affine_cipher(modes_and_ciphers.affine_cipher("HELLO", 5, 8), 5, 8, decrypt=True) == "HELLO"
    assert modes_and_ciphers.beaufort_cipher(modes_and_ciphers.beaufort_cipher("HELLO", "KEY"), "KEY") == "HELLO"
    assert modes_and_ciphers.autokey_cipher(modes_and_ciphers.autokey_cipher("HELLO", "KEY"), "KEY", decrypt=True) == "HELLO"
    enigma_ct = modes_and_ciphers.enigma_cipher("HELLOWORLD", (1, 2, 3), "AB CD")
    assert modes_and_ciphers.enigma_cipher(enigma_ct, (1, 2, 3), "AB CD") == "HELLOWORLD"
    print("✅ Extra Ciphers & Mode Visualizer passed")


def test_identification_and_crackers():
    sample = "THIS IS A SECRET MESSAGE THAT DEMONSTRATES FREQUENCY ANALYSIS AND INDEX OF COINCIDENCE IN ENGLISH TEXT"
    caesar_ct = modes_and_ciphers.caesar_cipher(sample, 7)
    cracked = analyzer.crack_caesar(caesar_ct)
    assert cracked[0]["plaintext"] == sample

    id_res = analyzer.identify_ciphertext(caesar_ct)
    assert id_res["index_of_coincidence"] > 0.04
    assert analyzer.identify_hash("a" * 64)[0]["type"] == "SHA-256"
    print("✅ Identification & Crackers passed")


def test_stego_keys_bench_envelope_ctf():
    # Text & PNG Stego
    stego_txt = steganography.hide_in_text("Cover text", "hidden!")
    assert steganography.extract_from_text(stego_txt) == "hidden!"
    png = steganography.create_sample_png()
    stego_png = steganography.hide_in_png(png, b"secret png bytes")
    assert steganography.extract_from_png(stego_png) == b"secret png bytes"

    # Key Manager & Hybrid
    pw = key_manager.analyze_password_strength("Tr0ub4dor&3!2026")
    assert pw["entropy_bits"] > 50
    kp = signatures.generate_signing_keypair("rsa-pss")
    hyb = key_manager.hybrid_encrypt(b"hybrid secret", kp["public_key_pem"])
    assert key_manager.hybrid_decrypt(hyb["wrapped_key_b64"], hyb["nonce_hex"], hyb["ciphertext_b64"], hyb["tag_hex"], kp["private_key_pem"]) == b"hybrid secret"

    # Avalanche & Benchmarks
    ava = benchmarks.avalanche_analysis("AES-GCM", b"Avalanche test!", flip_target="key")
    assert 20.0 <= ava["flip_percentage"] <= 80.0
    ava_des = benchmarks.avalanche_analysis("DES", b"12345678", flip_target="plaintext")
    assert 20.0 <= ava_des["flip_percentage"] <= 80.0
    bench = benchmarks.benchmark_algorithms(1024, iterations=3)
    assert len(bench) >= 5

    # Envelope & Batch ZIP
    packed = envelope.pack_envelope(b"envelope data", "AES-GCM")
    pt, algo = envelope.unpack_envelope(packed["envelope"], packed["key_hex"])
    assert pt == b"envelope data" and algo == "AES-GCM"

    zbytes, zkey = envelope.encrypt_batch_files([("a.txt", b"alpha"), ("b.txt", b"beta")])
    unpacked_files = envelope.decrypt_batch_zip(zbytes, zkey)
    assert dict(unpacked_files) == {"a.txt": b"alpha", "b.txt": b"beta"}

    # CTF
    assert len(ctf_lab.list_challenges()) >= 4
    assert ctf_lab.check_challenge_answer("ctf-ecb-leak", "ecb")["correct"] is True
    print("✅ Stego, Key Manager, Benchmarks, Envelope, and CTF passed")


def test_flask_endpoints():
    client = app.test_client()
    assert client.get("/health").status_code == 200
    assert client.get("/docs").status_code == 200
    spec = client.get("/api/openapi.json").get_json()
    assert "/api/toolkit/hash" in spec["paths"]

    r = client.post("/api/toolkit/hash", json={"text": "abc", "algorithm": "sha256"})
    assert r.status_code == 200 and r.get_json()["success"] is True

    r2 = client.post("/api/toolkit/pqc/kem", json={"variant": "ML-KEM-768"})
    assert r2.status_code == 200 and r2.get_json()["decapsulation_success"] is True

    r3 = client.post("/api/toolkit/mode-visualizer")
    assert r3.status_code == 200 and r3.get_json()["modes"]["ECB"]["pattern_leaked"] is True
    print("✅ Flask API & OpenAPI endpoints passed")


if __name__ == "__main__":
    test_hashing_kdf_encodings()
    test_signatures_kex_jwt_x509()
    test_pqc()
    test_modes_and_extra_classical()
    test_identification_and_crackers()
    test_stego_keys_bench_envelope_ctf()
    test_flask_endpoints()
    print("\n🎉 ALL CRYPTO TOOL v3.0 TESTS PASSED! 🎉")
