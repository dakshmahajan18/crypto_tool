"""
Educational Visualizers, Cipher Comparison Matrix & Code Snippet Generator:
- AES-128 Round-by-Round 4x4 State Matrix Inspector
- RSA Modular Exponentiation / Extended GCD & ECC Point Addition Visualizer
- Side-by-Side Cipher Comparison Matrix
- Multi-Language Code Snippet Generator (Python, Node.js, Go, curl)
"""
from typing import Dict, Any, List


_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1b) & 0xff if (a & 0x80) else (a << 1) & 0xff


def _fmt_state(s: List[List[int]]) -> List[List[str]]:
    return [[f"{s[r][c]:02x}" for c in range(4)] for r in range(4)]


def aes128_round_visualizer(block16: bytes = b"Hello AES State!", key16: bytes = b"Sixteen byte key") -> Dict[str, Any]:
    """Trace every AES-128 round and return 4x4 state matrices."""
    b = (block16 + b"\x00" * 16)[:16]
    k = (key16 + b"\x00" * 16)[:16]

    # Key expansion (11 round keys)
    w = [list(k[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[x] for x in (temp[1:] + temp[:1])]
            temp[0] ^= _RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])

    def round_key(r):
        cols = w[r * 4:(r + 1) * 4]
        return [[cols[c][row] for c in range(4)] for row in range(4)]

    state = [[b[c * 4 + r] for c in range(4)] for r in range(4)]
    rk0 = round_key(0)
    state = [[state[r][c] ^ rk0[r][c] for c in range(4)] for r in range(4)]

    rounds = [{"round": 0, "stage": "Initial AddRoundKey", "matrix": _fmt_state(state)}]
    for rnd in range(1, 11):
        # SubBytes
        state = [[_SBOX[state[r][c]] for c in range(4)] for r in range(4)]
        sub_m = _fmt_state(state)
        # ShiftRows
        state = [state[r][r:] + state[r][:r] for r in range(4)]
        shift_m = _fmt_state(state)
        # MixColumns (rounds 1..9)
        if rnd < 10:
            for c in range(4):
                a0, a1, a2, a3 = state[0][c], state[1][c], state[2][c], state[3][c]
                t = a0 ^ a1 ^ a2 ^ a3
                state[0][c] ^= t ^ _xtime(a0 ^ a1)
                state[1][c] ^= t ^ _xtime(a1 ^ a2)
                state[2][c] ^= t ^ _xtime(a2 ^ a3)
                state[3][c] ^= t ^ _xtime(a3 ^ a0)
        mix_m = _fmt_state(state)
        # AddRoundKey
        rk = round_key(rnd)
        state = [[state[r][c] ^ rk[r][c] for c in range(4)] for r in range(4)]
        rounds.append({
            "round": rnd,
            "SubBytes": sub_m,
            "ShiftRows": shift_m,
            "MixColumns": mix_m if rnd < 10 else "skipped",
            "AddRoundKey": _fmt_state(state),
        })

    ct = bytes(state[r][c] for c in range(4) for r in range(4))
    return {"block_hex": b.hex(), "key_hex": k.hex(), "ciphertext_hex": ct.hex(), "rounds": rounds}


def rsa_ecc_math_visualizer(base: int = 7, exp: int = 13, mod: int = 77, curve_p: int = 97, curve_a: int = 2, curve_b: int = 3) -> Dict[str, Any]:
    """Step-by-step square-and-multiply modular exponentiation + small elliptic curve point addition."""
    # Square-and-multiply trace
    steps = []
    res = 1
    b_cur = base % mod
    e_cur = exp
    while e_cur > 0:
        bit = e_cur & 1
        if bit:
            res = (res * b_cur) % mod
        steps.append({"bit": bit, "result_after_mul": res, "next_base": (b_cur * b_cur) % mod})
        b_cur = (b_cur * b_cur) % mod
        e_cur >>= 1

    # Small elliptic curve y^2 = x^3 + ax + b (mod p) points
    points = []
    for x in range(curve_p):
        rhs = (x ** 3 + curve_a * x + curve_b) % curve_p
        for y in range(curve_p):
            if (y * y) % curve_p == rhs:
                points.append((x, y))
    p_add_demo = None
    if len(points) >= 2:
        P, Q = points[0], points[1]
        if P[0] != Q[0]:
            lam = ((Q[1] - P[1]) * pow(Q[0] - P[0], -1, curve_p)) % curve_p
            rx = (lam * lam - P[0] - Q[0]) % curve_p
            ry = (lam * (P[0] - rx) - P[1]) % curve_p
            p_add_demo = {"P": P, "Q": Q, "R": (rx, ry), "slope_lambda": lam}

    return {
        "modular_exponentiation": {"expr": f"{base}^{exp} mod {mod}", "result": pow(base, exp, mod), "steps": steps},
        "elliptic_curve": {"equation": f"y^2 = x^3 + {curve_a}x + {curve_b} (mod {curve_p})", "total_points": len(points), "sample_points": points[:30], "point_addition": p_add_demo},
    }


def cipher_comparison_matrix() -> List[Dict[str, Any]]:
    return [
        {"algorithm": "AES-256-GCM", "type": "AEAD Symmetric", "key_bits": 256, "nonce_bits": 96, "quantum_safe": "Yes (Grover 128-bit)", "status": "Recommended"},
        {"algorithm": "ChaCha20-Poly1305", "type": "AEAD Stream", "key_bits": 256, "nonce_bits": 96, "quantum_safe": "Yes (Grover 128-bit)", "status": "Recommended"},
        {"algorithm": "XChaCha20-Poly1305", "type": "AEAD Stream", "key_bits": 256, "nonce_bits": 192, "quantum_safe": "Yes (Grover 128-bit)", "status": "Recommended (Safe random nonces)"},
        {"algorithm": "AES-256-SIV", "type": "AEAD (Misuse-Resistant)", "key_bits": 512, "nonce_bits": 128, "quantum_safe": "Yes", "status": "Recommended (Deterministic/SIV)"},
        {"algorithm": "Ascon-128", "type": "Lightweight AEAD", "key_bits": 128, "nonce_bits": 128, "quantum_safe": "Partial", "status": "NIST SP 800-232 Standard"},
        {"algorithm": "DES / 3DES / RC4", "type": "Legacy Symmetric", "key_bits": "56-168", "nonce_bits": "64 / 0", "quantum_safe": "No", "status": "Deprecated / Broken"},
        {"algorithm": "RSA-2048-OAEP", "type": "Asymmetric", "key_bits": 2048, "nonce_bits": "N/A", "quantum_safe": "No (Shor)", "status": "Recommended (Classical)"},
        {"algorithm": "Ed25519 / X25519", "type": "ECC Signature/KEX", "key_bits": 256, "nonce_bits": "N/A", "quantum_safe": "No (Shor)", "status": "Recommended (Classical)"},
        {"algorithm": "ML-KEM-768 / ML-DSA-65", "type": "Post-Quantum", "key_bits": "Lattice", "nonce_bits": "N/A", "quantum_safe": "Yes", "status": "NIST FIPS 203/204"},
    ]


def generate_code_snippets(operation: str = "aes_gcm", text: str = "Hello Crypto Tool!") -> Dict[str, str]:
    safe = text.replace('"', '\\"')
    return {
        "python": f'''from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
key = os.urandom(32)
nonce = os.urandom(12)
ct = AESGCM(key).encrypt(nonce, b"{safe}", None)
print(ct.hex())''',
        "nodejs": f'''const crypto = require("crypto");
const key = crypto.randomBytes(32);
const iv = crypto.randomBytes(12);
const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
const ct = Buffer.concat([cipher.update("{safe}", "utf8"), cipher.final()]);
console.log(ct.toString("hex"));''',
        "go": f'''// Go crypto/aes + crypto/cipher NewGCM example
key := make([]byte, 32)
// rand.Read(key); block, _ := aes.NewCipher(key); gcm, _ := cipher.NewGCM(block)
// ct := gcm.Seal(nil, nonce, []byte("{safe}"), nil)''',
        "curl": f'''curl -X POST http://localhost:5000/api/aes \\
  -H "Content-Type: application/json" \\
  -d '{{"text": "{safe}"}}' ''',
    }
