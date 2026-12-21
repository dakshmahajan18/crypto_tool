"""
Advanced & Specialized Ciphers:
- AEAD: AES-CCM, AES-SIV (nonce-misuse resistant), XChaCha20-Poly1305 (24-byte nonce)
- Stream / Lightweight: Salsa20, Ascon-128 (NIST SP 800-232)
- Format-Preserving Encryption (FPE Feistel over arbitrary character sets)
- Paillier Partial Homomorphic Encryption
- BIP-39 Mnemonic & HD Seed Derivation
- Extra Classical Ciphers: ADFGVX, Bifid, Four-Square, Scytale, Baconian, Homophonic
"""
import hashlib
import hmac
import math
import os
import secrets
import struct
from typing import Dict, Any, List, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESSIV, ChaCha20Poly1305


# ==================== AEAD: AES-CCM, AES-SIV, XChaCha20-Poly1305 ====================

def encrypt_aes_ccm(plaintext: bytes, key: bytes = None, nonce: bytes = None, aad: bytes = b"") -> Dict[str, Any]:
    key = key or os.urandom(32)
    nonce = nonce or os.urandom(11)  # 7..13 bytes
    ct = AESCCM(key).encrypt(nonce, plaintext, aad or None)
    return {"algorithm": "AES-256-CCM", "key_hex": key.hex(), "nonce_hex": nonce.hex(), "ciphertext_hex": ct.hex()}


def decrypt_aes_ccm(ciphertext: bytes, key: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
    return AESCCM(key).decrypt(nonce, ciphertext, aad or None)


def encrypt_aes_siv(plaintext: bytes, key: bytes = None, aad: bytes = b"") -> Dict[str, Any]:
    key = key or os.urandom(64)  # AES-256-SIV uses 512-bit key
    nonce = os.urandom(16)
    ct = AESSIV(key).encrypt(plaintext, [aad, nonce] if aad else [nonce])
    return {"algorithm": "AES-SIV (Nonce-Misuse Resistant)", "key_hex": key.hex(), "nonce_hex": nonce.hex(), "ciphertext_hex": ct.hex()}


def decrypt_aes_siv(ciphertext: bytes, key: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
    return AESSIV(key).decrypt(ciphertext, [aad, nonce] if aad else [nonce])


def _hchacha20(key: bytes, nonce16: bytes) -> bytes:
    def rotl(v, n):
        return ((v << n) & 0xffffffff) | (v >> (32 - n))

    def qr(s, a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = rotl(s[b] ^ s[c], 7)

    st = list(struct.unpack("<4I8I4I", b"expand 32-byte k" + key + nonce16))
    for _ in range(10):
        qr(st, 0, 4, 8, 12); qr(st, 1, 5, 9, 13); qr(st, 2, 6, 10, 14); qr(st, 3, 7, 11, 15)
        qr(st, 0, 5, 10, 15); qr(st, 1, 6, 11, 12); qr(st, 2, 7, 8, 13); qr(st, 3, 4, 9, 14)
    return struct.pack("<8I", *(st[0:4] + st[12:16]))


def encrypt_xchacha20_poly1305(plaintext: bytes, key: bytes = None, nonce24: bytes = None, aad: bytes = b"") -> Dict[str, Any]:
    key = key or os.urandom(32)
    nonce24 = nonce24 or os.urandom(24)
    subkey = _hchacha20(key, nonce24[:16])
    subnonce = b"\x00\x00\x00\x00" + nonce24[16:24]
    ct = ChaCha20Poly1305(subkey).encrypt(subnonce, plaintext, aad or None)
    return {"algorithm": "XChaCha20-Poly1305", "key_hex": key.hex(), "nonce_hex": nonce24.hex(), "ciphertext_hex": ct.hex()}


def decrypt_xchacha20_poly1305(ciphertext: bytes, key: bytes, nonce24: bytes, aad: bytes = b"") -> bytes:
    subkey = _hchacha20(key, nonce24[:16])
    subnonce = b"\x00\x00\x00\x00" + nonce24[16:24]
    return ChaCha20Poly1305(subkey).decrypt(subnonce, ciphertext, aad or None)


# ==================== SALSA20 & ASCON-128 ====================

def salsa20_crypt(data: bytes, key: bytes, nonce8: bytes) -> bytes:
    """Pure-Python Salsa20 stream cipher (32-byte key, 8-byte nonce)."""
    if len(key) != 32 or len(nonce8) != 8:
        raise ValueError("Salsa20 requires 32-byte key and 8-byte nonce")

    def rotl(v, n):
        return ((v << n) & 0xffffffff) | (v >> (32 - n))

    def block(counter: int) -> bytes:
        k = struct.unpack("<8I", key)
        n = struct.unpack("<2I", nonce8)
        c0, c1, c2, c3 = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
        x = [
            c0, k[0], k[1], k[2],
            k[3], c1, n[0], n[1],
            counter & 0xffffffff, (counter >> 32) & 0xffffffff, c2, k[4],
            k[5], k[6], k[7], c3,
        ]
        s = list(x)
        for _ in range(10):
            s[4] ^= rotl((s[0] + s[12]) & 0xffffffff, 7); s[8] ^= rotl((s[4] + s[0]) & 0xffffffff, 9)
            s[12] ^= rotl((s[8] + s[4]) & 0xffffffff, 13); s[0] ^= rotl((s[12] + s[8]) & 0xffffffff, 18)
            s[9] ^= rotl((s[5] + s[1]) & 0xffffffff, 7); s[13] ^= rotl((s[9] + s[5]) & 0xffffffff, 9)
            s[1] ^= rotl((s[13] + s[9]) & 0xffffffff, 13); s[5] ^= rotl((s[1] + s[13]) & 0xffffffff, 18)
            s[14] ^= rotl((s[10] + s[6]) & 0xffffffff, 7); s[2] ^= rotl((s[14] + s[10]) & 0xffffffff, 9)
            s[6] ^= rotl((s[2] + s[14]) & 0xffffffff, 13); s[10] ^= rotl((s[6] + s[2]) & 0xffffffff, 18)
            s[3] ^= rotl((s[15] + s[11]) & 0xffffffff, 7); s[7] ^= rotl((s[3] + s[15]) & 0xffffffff, 9)
            s[11] ^= rotl((s[7] + s[3]) & 0xffffffff, 13); s[15] ^= rotl((s[11] + s[7]) & 0xffffffff, 18)

            s[1] ^= rotl((s[0] + s[3]) & 0xffffffff, 7); s[2] ^= rotl((s[1] + s[0]) & 0xffffffff, 9)
            s[3] ^= rotl((s[2] + s[1]) & 0xffffffff, 13); s[0] ^= rotl((s[3] + s[2]) & 0xffffffff, 18)
            s[6] ^= rotl((s[5] + s[4]) & 0xffffffff, 7); s[7] ^= rotl((s[6] + s[5]) & 0xffffffff, 9)
            s[4] ^= rotl((s[7] + s[6]) & 0xffffffff, 13); s[5] ^= rotl((s[4] + s[7]) & 0xffffffff, 18)
            s[11] ^= rotl((s[10] + s[9]) & 0xffffffff, 7); s[8] ^= rotl((s[11] + s[10]) & 0xffffffff, 9)
            s[9] ^= rotl((s[8] + s[11]) & 0xffffffff, 13); s[10] ^= rotl((s[9] + s[8]) & 0xffffffff, 18)
            s[12] ^= rotl((s[15] + s[14]) & 0xffffffff, 7); s[13] ^= rotl((s[12] + s[15]) & 0xffffffff, 9)
            s[14] ^= rotl((s[13] + s[12]) & 0xffffffff, 13); s[15] ^= rotl((s[14] + s[13]) & 0xffffffff, 18)
        return struct.pack("<16I", *(((s[i] + x[i]) & 0xffffffff) for i in range(16)))

    out = bytearray()
    for idx in range(0, len(data), 64):
        ks = block(idx // 64)
        chunk = data[idx:idx + 64]
        out.extend(b ^ ks[i] for i, b in enumerate(chunk))
    return bytes(out)


def _ascon_perm(S: List[int], rounds: int = 12):
    def rotr(val, r):
        return ((val >> r) | (val << (64 - r))) & 0xffffffffffffffff

    for r in range(12 - rounds, 12):
        S[2] ^= (0xf0 - r * 0x10 + r * 0x1)
        S[0] ^= S[4]; S[4] ^= S[3]; S[2] ^= S[1]
        T = [(S[i] ^ 0xffffffffffffffff) & S[(i + 1) % 5] for i in range(5)]
        for i in range(5):
            S[i] ^= T[(i + 1) % 5]
        S[1] ^= S[0]; S[0] ^= S[4]; S[3] ^= S[2]; S[2] ^= 0xffffffffffffffff
        S[0] ^= rotr(S[0], 19) ^ rotr(S[0], 28)
        S[1] ^= rotr(S[1], 61) ^ rotr(S[1], 39)
        S[2] ^= rotr(S[2], 1) ^ rotr(S[2], 6)
        S[3] ^= rotr(S[3], 10) ^ rotr(S[3], 17)
        S[4] ^= rotr(S[4], 7) ^ rotr(S[4], 41)


def ascon128_encrypt(plaintext: bytes, key16: bytes = None, nonce16: bytes = None, aad: bytes = b"") -> Dict[str, Any]:
    key16 = key16 or os.urandom(16)
    nonce16 = nonce16 or os.urandom(16)
    iv = 0x80400c0600000000
    k0, k1 = struct.unpack(">2Q", key16)
    n0, n1 = struct.unpack(">2Q", nonce16)
    S = [iv, k0, k1, n0, n1]
    _ascon_perm(S, 12)
    S[3] ^= k0; S[4] ^= k1

    if aad:
        padded_aad = aad + b"\x80" + b"\x00" * ((8 - (len(aad) + 1) % 8) % 8)
        for i in range(0, len(padded_aad), 8):
            S[0] ^= struct.unpack(">Q", padded_aad[i:i + 8])[0]
            _ascon_perm(S, 6)
    S[4] ^= 1

    ct = bytearray()
    for i in range(0, len(plaintext), 8):
        block = plaintext[i:i + 8]
        if len(block) == 8:
            S[0] ^= struct.unpack(">Q", block)[0]
            ct.extend(struct.pack(">Q", S[0]))
            _ascon_perm(S, 6)
        else:
            pad = block + b"\x80" + b"\x00" * (7 - len(block))
            S[0] ^= struct.unpack(">Q", pad)[0]
            ct.extend(struct.pack(">Q", S[0])[:len(block)])
    if len(plaintext) % 8 == 0:
        S[0] ^= 0x8000000000000000

    S[1] ^= k0; S[2] ^= k1
    _ascon_perm(S, 12)
    S[3] ^= k0; S[4] ^= k1
    tag = struct.pack(">2Q", S[3], S[4])
    return {"algorithm": "Ascon-128", "key_hex": key16.hex(), "nonce_hex": nonce16.hex(), "ciphertext_hex": bytes(ct).hex(), "tag_hex": tag.hex()}


def ascon128_decrypt(ciphertext: bytes, key16: bytes, nonce16: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    iv = 0x80400c0600000000
    k0, k1 = struct.unpack(">2Q", key16)
    n0, n1 = struct.unpack(">2Q", nonce16)
    S = [iv, k0, k1, n0, n1]
    _ascon_perm(S, 12)
    S[3] ^= k0; S[4] ^= k1

    if aad:
        padded_aad = aad + b"\x80" + b"\x00" * ((8 - (len(aad) + 1) % 8) % 8)
        for i in range(0, len(padded_aad), 8):
            S[0] ^= struct.unpack(">Q", padded_aad[i:i + 8])[0]
            _ascon_perm(S, 6)
    S[4] ^= 1

    pt = bytearray()
    for i in range(0, len(ciphertext), 8):
        block = ciphertext[i:i + 8]
        if len(block) == 8:
            c_int = struct.unpack(">Q", block)[0]
            pt.extend(struct.pack(">Q", S[0] ^ c_int))
            S[0] = c_int
            _ascon_perm(S, 6)
        else:
            s_bytes = struct.pack(">Q", S[0])
            p_bytes = bytes(b ^ s_bytes[j] for j, b in enumerate(block))
            pt.extend(p_bytes)
            pad = p_bytes + b"\x80" + b"\x00" * (7 - len(block))
            S[0] ^= struct.unpack(">Q", pad)[0]
    if len(ciphertext) % 8 == 0:
        S[0] ^= 0x8000000000000000

    S[1] ^= k0; S[2] ^= k1
    _ascon_perm(S, 12)
    S[3] ^= k0; S[4] ^= k1
    expected_tag = struct.pack(">2Q", S[3], S[4])
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Ascon-128 authentication tag mismatch")
    return bytes(pt)


# ==================== FORMAT-PRESERVING ENCRYPTION (FPE) ====================

def fpe_feistel(text: str, key: bytes, alphabet: str = "0123456789", decrypt: bool = False, rounds: int = 8) -> str:
    """FF1-inspired balanced Feistel FPE preserving exact length and character set."""
    radix = len(alphabet)
    if radix < 2 or len(text) < 2:
        raise ValueError("FPE requires alphabet >= 2 and text length >= 2")
    idx_map = {c: i for i, c in enumerate(alphabet)}
    if any(c not in idx_map for c in text):
        raise ValueError(f"All characters must belong to alphabet: {alphabet}")

    nums = [idx_map[c] for c in text]
    mid = len(nums) // 2
    L, R = nums[:mid], nums[mid:]

    round_indices = range(rounds - 1, -1, -1) if decrypt else range(rounds)
    for r in round_indices:
        if decrypt:
            # Invert: prev_L = R - F(prev_R) where prev_R = L
            prev_R = L
            prf = hmac.new(key, f"FPE:{r}:{''.join(alphabet[x] for x in prev_R)}".encode(), hashlib.sha256).digest()
            shift = int.from_bytes(prf, "big")
            prev_L = [(R[i] - (shift >> (i * 8))) % radix for i in range(len(R))]
            L, R = prev_L, prev_R
        else:
            prf = hmac.new(key, f"FPE:{r}:{''.join(alphabet[x] for x in R)}".encode(), hashlib.sha256).digest()
            shift = int.from_bytes(prf, "big")
            new_R = [(L[i] + (shift >> (i * 8))) % radix for i in range(len(L))]
            L, R = R, new_R

    return "".join(alphabet[x] for x in (L + R))


# ==================== PAILLIER PARTIAL HOMOMORPHIC ENCRYPTION ====================

def _gen_prime(bits: int) -> int:
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(cand):
            return cand


def _is_probable_prime(n: int, k: int = 12) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def paillier_demo(m1: int = 42, m2: int = 58, bits: int = 128) -> Dict[str, Any]:
    """Paillier additive homomorphic encryption demo: E(m1) * E(m2) mod n^2 = E(m1 + m2)."""
    p = _gen_prime(bits // 2)
    q = _gen_prime(bits // 2)
    while p == q:
        q = _gen_prime(bits // 2)
    n = p * q
    n2 = n * n
    lam = math.lcm(p - 1, q - 1)
    g = n + 1
    mu = pow(lam, -1, n)

    def enc(m: int) -> int:
        r = secrets.randbelow(n - 1) + 1
        while math.gcd(r, n) != 1:
            r = secrets.randbelow(n - 1) + 1
        return (pow(g, m, n2) * pow(r, n, n2)) % n2

    def dec(c: int) -> int:
        u = pow(c, lam, n2)
        L = (u - 1) // n
        return (L * mu) % n

    c1 = enc(m1)
    c2 = enc(m2)
    c_sum = (c1 * c2) % n2
    decrypted_sum = dec(c_sum)

    return {
        "scheme": "Paillier Additive Homomorphic Encryption",
        "m1": m1,
        "m2": m2,
        "n_hex": hex(n)[2:26] + "...",
        "c1_hex": hex(c1)[2:26] + "...",
        "c2_hex": hex(c2)[2:26] + "...",
        "c_sum_hex": hex(c_sum)[2:26] + "...",
        "decrypted_sum": decrypted_sum,
        "homomorphic_match": decrypted_sum == (m1 + m2) % n,
    }


# ==================== BIP-39 MNEMONIC & HD WALLET DERIVATION ====================

_BIP39_MINI = [
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
    "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
    "acoustic", "acquire", "across", "act", "action", "actor", "actual", "adapt",
    "add", "addict", "address", "adjust", "admit", "adult", "advance", "advice",
    "aerobic", "affair", "afford", "afraid", "again", "age", "agent", "agree",
    "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol",
    "alert", "alien", "all", "alley", "allow", "almost", "alone", "alpha",
    "already", "also", "alter", "always", "amateur", "amazing", "among", "amount",
]


def bip39_generate_and_derive(words_count: int = 12, passphrase: str = "") -> Dict[str, Any]:
    """Generate a 12/24-word mnemonic with SHA-256 checksum & PBKDF2-HMAC-SHA512 HD seed."""
    entropy_bits = 128 if words_count == 12 else 256
    entropy = os.urandom(entropy_bits // 8)
    checksum_byte = hashlib.sha256(entropy).digest()[0]
    bits = "".join(f"{b:08b}" for b in entropy) + f"{checksum_byte:08b}"[:entropy_bits // 32]
    words = []
    for i in range(0, len(bits), 11):
        idx = int(bits[i:i + 11], 2) % len(_BIP39_MINI)
        words.append(_BIP39_MINI[idx])
    mnemonic = " ".join(words)
    seed = hashlib.pbkdf2_hmac("sha512", mnemonic.encode("utf-8"), ("mnemonic" + passphrase).encode("utf-8"), 2048, 64)
    master = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return {
        "entropy_hex": entropy.hex(),
        "mnemonic": mnemonic,
        "seed_hex": seed.hex(),
        "master_private_key_hex": master[:32].hex(),
        "master_chain_code_hex": master[32:].hex(),
    }


# ==================== EXTRA CLASSICAL CIPHERS ====================

def adfgvx_cipher(text: str, key: str = "SECRET", decrypt: bool = False) -> str:
    """WWI German ADFGVX cipher (6x6 Polybius square + columnar transposition)."""
    labels = "ADFGVX"
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    clean_key = "".join(dict.fromkeys(c for c in key.upper() if c.isalnum())) or "SECRET"
    if not decrypt:
        clean = "".join(c for c in text.upper() if c.isalnum())
        frac = "".join(labels[alpha.index(c) // 6] + labels[alpha.index(c) % 6] for c in clean)
        cols = len(clean_key)
        order = sorted(range(cols), key=lambda i: (clean_key[i], i))
        grid = [frac[i:i + cols] for i in range(0, len(frac), cols)]
        return "".join(row[c] for c in order for row in grid if c < len(row))
    else:
        clean = "".join(c for c in text.upper() if c in labels)
        cols = len(clean_key)
        rows = len(clean) // cols
        rem = len(clean) % cols
        order = sorted(range(cols), key=lambda i: (clean_key[i], i))
        col_lens = [rows + (1 if c < rem else 0) for c in range(cols)]
        col_data = {}
        pos = 0
        for c in order:
            col_data[c] = clean[pos:pos + col_lens[c]]
            pos += col_lens[c]
        frac = "".join(col_data[c][r] for r in range(rows + (1 if rem else 0)) for c in range(cols) if r < len(col_data[c]))
        return "".join(alpha[labels.index(frac[i]) * 6 + labels.index(frac[i + 1])] for i in range(0, len(frac) - 1, 2))


def bifid_cipher(text: str, key: str = "KEYWORD", decrypt: bool = False) -> str:
    """Bifid fractionating cipher using a 5x5 Polybius square (J merged into I)."""
    alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
    seen = []
    for c in (key.upper().replace("J", "I") + alpha):
        if c in alpha and c not in seen:
            seen.append(c)
    pos = {c: (i // 5, i % 5) for i, c in enumerate(seen)}
    clean = "".join(c for c in text.upper().replace("J", "I") if c in alpha)
    if not clean:
        return ""
    if not decrypt:
        rows = [pos[c][0] for c in clean]
        cols = [pos[c][1] for c in clean]
        combined = rows + cols
        return "".join(seen[combined[i] * 5 + combined[i + 1]] for i in range(0, len(combined), 2))
    else:
        coords = []
        for c in clean:
            r, col = pos[c]
            coords.extend([r, col])
        half = len(coords) // 2
        return "".join(seen[coords[i] * 5 + coords[half + i]] for i in range(half))


def four_square_cipher(text: str, key1: str = "EXAMPLE", key2: str = "KEYWORD", decrypt: bool = False) -> str:
    """Four-Square digraph cipher."""
    alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ"

    def make_sq(k: str) -> List[str]:
        seen = []
        for c in (k.upper().replace("J", "I") + alpha):
            if c in alpha and c not in seen:
                seen.append(c)
        return seen

    std = list(alpha)
    sq1, sq2 = make_sq(key1), make_sq(key2)
    clean = "".join(c for c in text.upper().replace("J", "I") if c in alpha)
    if len(clean) % 2 == 1:
        clean += "X"
    out = []
    for i in range(0, len(clean), 2):
        a, b = clean[i], clean[i + 1]
        if not decrypt:
            ra, ca = divmod(std.index(a), 5)
            rb, cb = divmod(std.index(b), 5)
            out.append(sq1[ra * 5 + cb] + sq2[rb * 5 + ca])
        else:
            ra, cb = divmod(sq1.index(a), 5)
            rb, ca = divmod(sq2.index(b), 5)
            out.append(std[ra * 5 + ca] + std[rb * 5 + cb])
    return "".join(out)


def scytale_cipher(text: str, diameter: int = 4, decrypt: bool = False) -> str:
    """Ancient Spartan Scytale transposition cipher."""
    if diameter < 2:
        raise ValueError("Diameter must be >= 2")
    if not decrypt:
        return "".join(text[i::diameter] for i in range(diameter))
    n = len(text)
    rows = math.ceil(n / diameter)
    full_cols = n % diameter or diameter
    grid = [""] * diameter
    pos = 0
    for c in range(diameter):
        length = rows if c < full_cols else rows - 1
        grid[c] = text[pos:pos + length]
        pos += length
    return "".join(grid[c][r] for r in range(rows) for c in range(diameter) if r < len(grid[c]))


def baconian_cipher(text: str, decrypt: bool = False) -> str:
    """Francis Bacon's 5-bit binary steganographic cipher (A/B encoding)."""
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if not decrypt:
        return " ".join("".join("B" if (alpha.index(c) >> (4 - b)) & 1 else "A" for b in range(5)) for c in text.upper() if c in alpha)
    tokens = text.upper().split()
    out = []
    for tok in tokens:
        if len(tok) == 5 and all(ch in "AB" for ch in tok):
            idx = sum((1 << (4 - b)) for b, ch in enumerate(tok) if ch == "B")
            if idx < len(alpha):
                out.append(alpha[idx])
    return "".join(out)


def homophonic_cipher(text: str, seed: int = 42, decrypt: bool = False) -> str:
    """Homophonic substitution cipher mapping frequent letters to multiple 2-digit codes."""
    import random
    rng = random.Random(seed)
    codes = [f"{i:02d}" for i in range(100)]
    rng.shuffle(codes)
    weights = {"E": 8, "T": 6, "A": 6, "O": 6, "I": 5, "N": 5, "S": 5, "R": 5, "H": 4}
    mapping: Dict[str, List[str]] = {}
    rev: Dict[str, str] = {}
    pos = 0
    for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        cnt = weights.get(c, 2)
        mapping[c] = codes[pos:pos + cnt]
        for code in mapping[c]:
            rev[code] = c
        pos += cnt
    if not decrypt:
        return " ".join(rng.choice(mapping[c]) for c in text.upper() if c in mapping)
    return "".join(rev.get(tok, "?") for tok in text.split())
