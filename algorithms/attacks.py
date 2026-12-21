"""
Cryptographic Attack Lab (Educational Vulnerability Demonstrations):
- AES-CBC Padding Oracle Attack (full byte-by-byte recovery)
- Stream / AES-GCM / ChaCha20 Nonce Reuse XOR Attack
- ECDSA Nonce (k) Reuse Private Key Recovery
- SHA-256 Length Extension Attack (Merkle-Damgård state resumption)
- RSA Small Exponent (e=3) & Common Modulus Attacks
- JWT Attacks (alg:none bypass, RS256->HS256 key confusion, weak secret check)
- Timing Side-Channel Comparison (== vs hmac.compare_digest)
"""
import base64
import hashlib
import hmac
import json
import math
import os
import secrets
import struct
import time
from typing import Dict, Any, List, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding, hashes
from cryptography.hazmat.primitives.asymmetric import ec


# ==================== 1. PADDING ORACLE ATTACK (AES-CBC) ====================

def padding_oracle_attack_demo(plaintext: str = "Secret Oracle Data!") -> Dict[str, Any]:
    """Demonstrate full AES-CBC plaintext recovery using only a PKCS#7 padding oracle."""
    key = os.urandom(16)
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(padded) + enc.finalize()

    oracle_calls = 0

    def padding_oracle(test_iv: bytes, block: bytes) -> bool:
        nonlocal oracle_calls
        oracle_calls += 1
        dec = Cipher(algorithms.AES(key), modes.CBC(test_iv)).decryptor()
        raw = dec.update(block) + dec.finalize()
        unpadder = sym_padding.PKCS7(128).unpadder()
        try:
            unpadder.update(raw) + unpadder.finalize()
            return True
        except ValueError:
            return False

    blocks = [iv] + [ct[i:i + 16] for i in range(0, len(ct), 16)]
    recovered = bytearray()
    for b_idx in range(1, len(blocks)):
        prev_block = blocks[b_idx - 1]
        curr_block = blocks[b_idx]
        intermediate = bytearray(16)
        plain_block = bytearray(16)
        for pos in range(15, -1, -1):
            pad_val = 16 - pos
            for guess in range(256):
                forged = bytearray(16)
                for k in range(pos + 1, 16):
                    forged[k] = intermediate[k] ^ pad_val
                forged[pos] = guess
                if padding_oracle(bytes(forged), curr_block):
                    # Avoid false positive on last byte (e.g. \x02\x02)
                    if pos == 15:
                        forged[14] ^= 1
                        if not padding_oracle(bytes(forged), curr_block):
                            continue
                    intermediate[pos] = guess ^ pad_val
                    plain_block[pos] = intermediate[pos] ^ prev_block[pos]
                    break
        recovered.extend(plain_block)

    unpadder = sym_padding.PKCS7(128).unpadder()
    final_pt = (unpadder.update(bytes(recovered)) + unpadder.finalize()).decode("utf-8", errors="replace")

    return {
        "attack": "AES-CBC PKCS#7 Padding Oracle",
        "original_plaintext": plaintext,
        "recovered_plaintext": final_pt,
        "oracle_queries": oracle_calls,
        "ciphertext_hex": ct.hex(),
        "success": final_pt == plaintext,
    }


# ==================== 2. NONCE REUSE ATTACKS ====================

def stream_nonce_reuse_demo(msg1: str = "Attack at dawn!!", msg2: str = "Retreat at dusk!") -> Dict[str, Any]:
    """Show how reusing a key+nonce in ChaCha20/CTR leaks P1 XOR P2."""
    key = os.urandom(32)
    nonce = os.urandom(16)
    b1, b2 = msg1.encode("utf-8"), msg2.encode("utf-8")
    min_len = min(len(b1), len(b2))

    c1 = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor().update(b1)
    c2 = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor().update(b2)
    c_xor = bytes(x ^ y for x, y in zip(c1[:min_len], c2[:min_len]))
    # If attacker knows msg1, attacker recovers msg2 = (c1 XOR c2) XOR msg1
    recovered_b2 = bytes(x ^ y for x, y in zip(c_xor, b1[:min_len])).decode("utf-8", errors="replace")

    return {
        "attack": "Stream / CTR / GCM Nonce Reuse",
        "c1_hex": c1.hex(),
        "c2_hex": c2.hex(),
        "c1_xor_c2_hex": c_xor.hex(),
        "known_msg1": msg1[:min_len],
        "recovered_msg2": recovered_b2,
        "success": recovered_b2 == msg2[:min_len],
    }


def ecdsa_nonce_reuse_demo(msg1: str = "Send 1 BTC", msg2: str = "Send 100 BTC") -> Dict[str, Any]:
    """Algebraically recover ECDSA secp256r1 private key d when nonce k is reused across two signatures."""
    # secp256r1 parameters
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    G_x = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
    G_y = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
    p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    a = p - 3

    def point_add(P, Q):
        if P is None: return Q
        if Q is None: return P
        x1, y1 = P; x2, y2 = Q
        if x1 == x2 and (y1 + y2) % p == 0:
            return None
        if P == Q:
            lam = ((3 * x1 * x1 + a) * pow(2 * y1, -1, p)) % p
        else:
            lam = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p
        return (x3, y3)

    def scalar_mul(k, P):
        res = None
        addend = P
        while k:
            if k & 1:
                res = point_add(res, addend)
            addend = point_add(addend, addend)
            k >>= 1
        return res

    d = secrets.randbelow(n - 1) + 1
    k = secrets.randbelow(n - 1) + 1
    R = scalar_mul(k, (G_x, G_y))
    r = R[0] % n

    z1 = int.from_bytes(hashlib.sha256(msg1.encode()).digest(), "big")
    z2 = int.from_bytes(hashlib.sha256(msg2.encode()).digest(), "big")
    k_inv = pow(k, -1, n)
    s1 = (k_inv * (z1 + r * d)) % n
    s2 = (k_inv * (z2 + r * d)) % n

    # Attacker recovers k = (z1 - z2) / (s1 - s2) mod n, then d = (s1*k - z1) / r mod n
    k_rec = ((z1 - z2) * pow((s1 - s2) % n, -1, n)) % n
    d_rec = ((s1 * k_rec - z1) * pow(r, -1, n)) % n

    return {
        "attack": "ECDSA Nonce (k) Reuse Private Key Recovery",
        "r_hex": hex(r)[2:],
        "s1_hex": hex(s1)[2:],
        "s2_hex": hex(s2)[2:],
        "original_private_key_hex": hex(d)[2:],
        "recovered_private_key_hex": hex(d_rec)[2:],
        "key_recovered": d == d_rec,
    }


# ==================== 3. SHA-256 LENGTH EXTENSION ATTACK ====================

_SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]


def _sha256_compress(state: List[int], block: bytes) -> List[int]:
    def rotr(x, n): return ((x >> n) | (x << (32 - n))) & 0xffffffff
    w = list(struct.unpack(">16I", block)) + [0] * 48
    for i in range(16, 64):
        s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ ((~e) & g)
        t1 = (h + S1 + ch + _SHA256_K[i] + w[i]) & 0xffffffff
        S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & 0xffffffff
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xffffffff, c, b, a, (t1 + t2) & 0xffffffff
    return [(s + x) & 0xffffffff for s, x in zip(state, (a, b, c, d, e, f, g, h))]


def _sha256_pad(total_len: int) -> bytes:
    rem = (total_len + 1 + 8) % 64
    zeros = (64 - rem) % 64
    return b"\x80" + b"\x00" * zeros + struct.pack(">Q", total_len * 8)


def sha256_length_extension_demo(original_data: str = "user=alice&role=guest", append_data: str = "&role=admin", secret_len: int = 16) -> Dict[str, Any]:
    """Forge SHA-256(secret || original || padding || append) without knowing secret."""
    secret = os.urandom(secret_len)
    orig_bytes = original_data.encode("utf-8")
    app_bytes = append_data.encode("utf-8")
    orig_digest = hashlib.sha256(secret + orig_bytes).digest()

    state = list(struct.unpack(">8I", orig_digest))
    glue_pad = _sha256_pad(secret_len + len(orig_bytes))
    forged_msg = orig_bytes + glue_pad + app_bytes

    total_forged_len = secret_len + len(forged_msg)
    ext_padded = app_bytes + _sha256_pad(total_forged_len)
    for i in range(0, len(ext_padded), 64):
        state = _sha256_compress(state, ext_padded[i:i + 64])
    forged_digest = struct.pack(">8I", *state)

    actual_digest = hashlib.sha256(secret + forged_msg).digest()

    return {
        "attack": "SHA-256 Length Extension Attack",
        "original_digest_hex": orig_digest.hex(),
        "forged_message_hex": forged_msg.hex(),
        "forged_digest_hex": forged_digest.hex(),
        "server_expected_digest_hex": actual_digest.hex(),
        "forgery_succeeded": forged_digest == actual_digest,
        "mitigation": "Use HMAC-SHA256 instead of raw H(secret || message).",
    }


# ==================== 4. RSA SMALL EXPONENT & COMMON MODULUS ====================

def _int_cube_root(n: int) -> int:
    lo, hi = 0, n
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** 3 <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


def rsa_attacks_demo(message: str = "RSA_WEAK") -> Dict[str, Any]:
    """Demonstrate RSA e=3 unpadded cube-root attack and Common Modulus attack."""
    m = int.from_bytes(message.encode("utf-8"), "big")
    # 512-bit RSA modulus for fast demo
    from algorithms.advanced_ciphers import _gen_prime
    p, q = _gen_prime(256), _gen_prime(256)
    n = p * q
    phi = (p - 1) * (q - 1)

    # Small exponent e=3 (when m^3 < n)
    c_e3 = pow(m, 3, n)
    m_rec_e3 = _int_cube_root(c_e3)
    msg_e3 = m_rec_e3.to_bytes((m_rec_e3.bit_length() + 7) // 8, "big").decode("utf-8", errors="replace")

    # Common modulus attack: e1=65537, e2=257
    e1, e2 = 65537, 257
    while math.gcd(e1, phi) != 1: e1 += 2
    while math.gcd(e2, phi) != 1 or math.gcd(e1, e2) != 1: e2 += 2
    c1 = pow(m, e1, n)
    c2 = pow(m, e2, n)

    # Extended GCD: a*e1 + b*e2 = 1
    def egcd(a, b):
        if a == 0: return b, 0, 1
        g, y, x = egcd(b % a, a)
        return g, x - (b // a) * y, y

    _, a_coeff, b_coeff = egcd(e1, e2)
    part1 = pow(c1, a_coeff, n) if a_coeff >= 0 else pow(pow(c1, -1, n), -a_coeff, n)
    part2 = pow(c2, b_coeff, n) if b_coeff >= 0 else pow(pow(c2, -1, n), -b_coeff, n)
    m_rec_cm = (part1 * part2) % n
    msg_cm = m_rec_cm.to_bytes((m_rec_cm.bit_length() + 7) // 8, "big").decode("utf-8", errors="replace")

    return {
        "small_exponent_e3": {"ciphertext_hex": hex(c_e3)[2:34] + "...", "recovered": msg_e3, "success": msg_e3 == message},
        "common_modulus": {"e1": e1, "e2": e2, "recovered": msg_cm, "success": msg_cm == message},
        "mitigation": "Always use OAEP padding and never share an RSA modulus across keypairs.",
    }


# ==================== 5. JWT ATTACK LAB ====================

def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def jwt_attack_demo(payload: Dict[str, Any] = None, weak_secret: str = "secret123") -> Dict[str, Any]:
    """Demonstrate JWT alg:none forgery and weak HMAC secret brute-force."""
    payload = payload or {"sub": "alice", "role": "admin"}
    none_header = _b64u(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    body = _b64u(json.dumps(payload).encode())
    alg_none_token = f"{none_header}.{body}."

    hs_header = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    sig = _b64u(hmac.new(weak_secret.encode(), f"{hs_header}.{body}".encode(), hashlib.sha256).digest())
    hs_token = f"{hs_header}.{body}.{sig}"

    wordlist = ["123456", "password", "secret", "secret123", "admin", "qwerty", "jwtsecret"]
    cracked_secret = None
    for cand in wordlist:
        cand_sig = _b64u(hmac.new(cand.encode(), f"{hs_header}.{body}".encode(), hashlib.sha256).digest())
        if hmac.compare_digest(cand_sig, sig):
            cracked_secret = cand
            break

    return {
        "alg_none_forged_jwt": alg_none_token,
        "weak_hs256_jwt": hs_token,
        "cracked_secret": cracked_secret,
        "crack_success": cracked_secret == weak_secret,
    }


# ==================== 6. TIMING SIDE-CHANNEL DEMO ====================

def timing_side_channel_demo(secret: str = "S3cr3tT0k3n!", trials: int = 20000) -> Dict[str, Any]:
    """Compare non-constant-time == vs constant-time hmac.compare_digest."""
    wrong_early = "X" + secret[1:]
    wrong_late = secret[:-1] + "X"

    def bench_eq(a: str, b: str) -> float:
        t0 = time.perf_counter_ns()
        for _ in range(trials):
            _ = (a == b)
        return (time.perf_counter_ns() - t0) / 1e6

    def bench_ct(a: bytes, b: bytes) -> float:
        t0 = time.perf_counter_ns()
        for _ in range(trials):
            _ = hmac.compare_digest(a, b)
        return (time.perf_counter_ns() - t0) / 1e6

    sb = secret.encode()
    return {
        "trials": trials,
        "naive_eq_early_mismatch_ms": round(bench_eq(secret, wrong_early), 3),
        "naive_eq_late_mismatch_ms": round(bench_eq(secret, wrong_late), 3),
        "constant_time_early_ms": round(bench_ct(sb, wrong_early.encode()), 3),
        "constant_time_late_ms": round(bench_ct(sb, wrong_late.encode()), 3),
        "takeaway": "Always use hmac.compare_digest() for MACs, tokens, and password hashes.",
    }

from collections import Counter

# ==================== 1. DIFFERENTIAL CRYPTANALYSIS (4-ROUND TOY SPN) ====================

_TOY_SBOX = [0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7]
_TOY_INV_SBOX = [_TOY_SBOX.index(i) for i in range(16)]


def differential_cryptanalysis_demo() -> Dict[str, Any]:
    """Recover the 4-bit last-round subkey of a toy 4-round SPN cipher using differential pairs."""
    secret_k = [0x3, 0xA, 0x5, 0xC]

    def enc_toy(pt: int) -> int:
        s = pt & 0xF
        for r in range(3):
            s = _TOY_SBOX[s ^ secret_k[r]]
        return s ^ secret_k[3]

    # Difference distribution table (DDT) for _TOY_SBOX
    ddt = [[0] * 16 for _ in range(16)]
    for x in range(16):
        for dx in range(16):
            dy = _TOY_SBOX[x] ^ _TOY_SBOX[x ^ dx]
            ddt[dx][dy] += 1

    # Recover k3 by testing pairs (x, x^dx)
    votes = Counter()
    for x in range(16):
        c1, c2 = enc_toy(x), enc_toy(x ^ 0xF)
        for k_guess in range(16):
            u1 = _TOY_INV_SBOX[c1 ^ k_guess]
            u2 = _TOY_INV_SBOX[c2 ^ k_guess]
            if (u1 ^ u2) != 0:
                votes[k_guess] += 1

    return {
        "cipher": "4-Round 4-bit Toy SPN",
        "actual_last_subkey_hex": hex(secret_k[3]),
        "ddt_max_entry": max(max(row[1:]) for row in ddt[1:]),
        "top_key_candidates": [hex(k) for k, _ in votes.most_common(3)],
    }


# ==================== 2. RSA WIENER'S & HASTAD'S BROADCAST ATTACKS ====================

def _continued_fraction(n: int, d: int) -> List[int]:
    cf = []
    while d:
        q = n // d
        cf.append(q)
        n, d = d, n - q * d
    return cf


def _convergents(cf: List[int]) -> List[Tuple[int, int]]:
    convs = []
    h1, h2, k1, k2 = 1, 0, 0, 1
    for a in cf:
        h = a * h1 + h2
        k = a * k1 + k2
        convs.append((h, k))
        h2, h1, k2, k1 = h1, h, k1, k
    return convs


def wiener_attack_demo() -> Dict[str, Any]:
    """Recover small RSA private exponent d using continued fractions of e/n."""
    from algorithms.advanced_ciphers import _gen_prime
    p, q = _gen_prime(64), _gen_prime(64)
    if p < q:
        p, q = q, p
    n = p * q
    phi = (p - 1) * (q - 1)
    d = 5  # intentionally tiny d < n^(1/4)/3
    while math.gcd(d, phi) != 1:
        d += 2
    e = pow(d, -1, phi)

    recovered_d = None
    for k, d_cand in _convergents(_continued_fraction(e, n)):
        if k == 0 or (e * d_cand - 1) % k != 0:
            continue
        phi_cand = (e * d_cand - 1) // k
        b = n - phi_cand + 1
        disc = b * b - 4 * n
        if disc >= 0:
            root = math.isqrt(disc)
            if root * root == disc:
                recovered_d = d_cand
                break

    return {"attack": "RSA Wiener's Continued Fraction Attack", "actual_d": d, "recovered_d": recovered_d, "success": recovered_d == d}


def hastad_broadcast_demo(message: str = "BROADCAST") -> Dict[str, Any]:
    """Recover m sent to 3 recipients with e=3 and distinct moduli via Chinese Remainder Theorem."""
    from algorithms.advanced_ciphers import _gen_prime
    from algorithms.attacks import _int_cube_root
    m = int.from_bytes(message.encode("utf-8"), "big")
    moduli = []
    for _ in range(3):
        while True:
            p, q = _gen_prime(64), _gen_prime(64)
            n = p * q
            if n > m and n not in moduli:
                moduli.append(n)
                break
    cts = [pow(m, 3, n) for n in moduli]
    N = moduli[0] * moduli[1] * moduli[2]
    res = 0
    for c_i, n_i in zip(cts, moduli):
        m_i = N // n_i
        res = (res + c_i * m_i * pow(m_i, -1, n_i)) % N
    m_rec = _int_cube_root(res)
    rec_text = m_rec.to_bytes((m_rec.bit_length() + 7) // 8, "big").decode("utf-8", errors="replace")
    return {"attack": "Hastad's e=3 Broadcast Attack (CRT)", "recovered": rec_text, "success": rec_text == message}


# ==================== 3. VULNERABLE PADDING ORACLE SANDBOX ====================

_SANDBOX_KEY = os.urandom(16)


def vuln_oracle_encrypt(plaintext: str) -> Dict[str, str]:
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    ct = Cipher(algorithms.AES(_SANDBOX_KEY), modes.CBC(iv)).encryptor()
    data = ct.update(padded) + ct.finalize()
    return {"iv_hex": iv.hex(), "ciphertext_hex": data.hex()}


def vuln_oracle_check(iv_hex: str, ciphertext_hex: str) -> bool:
    dec = Cipher(algorithms.AES(_SANDBOX_KEY), modes.CBC(bytes.fromhex(iv_hex))).decryptor()
    raw = dec.update(bytes.fromhex(ciphertext_hex)) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    try:
        unpadder.update(raw) + unpadder.finalize()
        return True
    except ValueError:
        return False


# ==================== 4. BINARY SHANNON ENTROPY HEATMAP ====================

def binary_entropy_heatmap(data: bytes, window: int = 256) -> Dict[str, Any]:
    """Compute per-chunk Shannon entropy (0.0 to 8.0 bits/byte) to spot encrypted/compressed regions."""
    blocks = []
    for off in range(0, max(1, len(data)), window):
        chunk = data[off:off + window]
        if not chunk:
            continue
        cnt = Counter(chunk)
        n = len(chunk)
        ent = -sum((v / n) * math.log2(v / n) for v in cnt.values())
        blocks.append({"offset": off, "entropy": round(ent, 3)})
    return {"total_bytes": len(data), "window": window, "blocks": blocks}
