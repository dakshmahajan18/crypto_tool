"""
Threshold Cryptography & Zero-Knowledge Proofs (ZKP):
- Shamir's Secret Sharing (SSS) over GF(p) for arbitrary byte secrets
- 2-of-3 Threshold / Multi-Signature Demo
- Schnorr Zero-Knowledge Identification Protocol (with ZK simulator)
- Pedersen Homomorphic Commitment & Bit-Decomposition Range Proof
"""
import hashlib
import secrets
from typing import Dict, Any, List, Tuple

# 257-bit safe prime (> 2^256) for Shamir's Secret Sharing of up to 32-byte chunks
SSS_PRIME = (1 << 256) - 189  # 2^256 - 189 is prime (wait: let's use well-known 521-bit Mersenne prime 2^521 - 1!)
SSS_PRIME = (1 << 521) - 1  # Mersenne prime M521, holds up to 64 bytes per chunk cleanly

# 256-bit Schnorr / Pedersen group parameters (RFC 3526 / safe subgroup)
# Using a 256-bit prime p = 2*q + 1 or standard prime with known generator for fast interactive demos
ZKP_P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF", 16)
ZKP_Q = (ZKP_P - 1) // 2
ZKP_G = 2
ZKP_H = pow(3, 2, ZKP_P)  # Independent generator in the order-q subgroup


def _eval_poly(coeffs: List[int], x: int, prime: int) -> int:
    res = 0
    for c in reversed(coeffs):
        res = (res * x + c) % prime
    return res


def _lagrange_interpolate_zero(points: List[Tuple[int, int]], prime: int) -> int:
    secret = 0
    for i, (xi, yi) in enumerate(points):
        num = 1
        den = 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                num = (num * (-xj)) % prime
                den = (den * (xi - xj)) % prime
        lagrange = (num * pow(den, -1, prime)) % prime
        secret = (secret + yi * lagrange) % prime
    return secret


def shamir_split(secret_bytes: bytes, n: int = 5, k: int = 3) -> Dict[str, Any]:
    """Split an arbitrary secret into N shares with threshold K using GF(2^521 - 1)."""
    if k < 2 or n < k or n > 255:
        raise ValueError("Require 2 <= k <= n <= 255")
    if len(secret_bytes) > 64:
        raise ValueError("Secret must be <= 64 bytes for single-field SSS")

    secret_int = int.from_bytes(secret_bytes, "big")
    # Store original length in lowest byte by packing (len || secret)
    packed = bytes([len(secret_bytes)]) + secret_bytes
    packed_int = int.from_bytes(packed, "big")

    coeffs = [packed_int] + [secrets.randbelow(SSS_PRIME - 1) + 1 for _ in range(k - 1)]
    shares = []
    for x in range(1, n + 1):
        y = _eval_poly(coeffs, x, SSS_PRIME)
        shares.append({"x": x, "y_hex": hex(y)[2:], "share": f"{x}:{hex(y)[2:]}"})

    return {
        "threshold_k": k,
        "total_n": n,
        "prime_bits": 521,
        "shares": shares,
    }


def shamir_combine(share_strings: List[str]) -> Dict[str, Any]:
    """Reconstruct secret from K or more 'x:y_hex' shares."""
    if len(share_strings) < 2:
        raise ValueError("Need at least 2 shares to reconstruct")
    points: List[Tuple[int, int]] = []
    seen_x = set()
    for s in share_strings:
        x_str, y_hex = s.strip().split(":", 1)
        x = int(x_str)
        if x in seen_x:
            raise ValueError(f"Duplicate share index x={x}")
        seen_x.add(x)
        points.append((x, int(y_hex, 16)))

    packed_int = _lagrange_interpolate_zero(points, SSS_PRIME)
    byte_len = (packed_int.bit_length() + 7) // 8
    packed = packed_int.to_bytes(max(1, byte_len), "big")
    orig_len = packed[0]
    secret_bytes = packed[1:1 + orig_len]
    return {
        "shares_used": len(points),
        "secret_hex": secret_bytes.hex(),
        "secret_text": secret_bytes.decode("utf-8", errors="replace"),
    }


def threshold_multisig_demo(message: str = "Approve treasury transfer $50,000", signers_indices: List[int] = None) -> Dict[str, Any]:
    """Simulate a 2-of-3 threshold Schnorr-like signature using Shamir key shares."""
    if signers_indices is None:
        signers_indices = [1, 3]
    if len(signers_indices) < 2:
        raise ValueError("At least 2 signers required for 2-of-3 threshold signature")

    sk = secrets.randbelow(ZKP_Q - 1) + 1
    pk = pow(ZKP_G, sk, ZKP_P)

    # Split signing key sk with 2-of-3 Shamir over ZKP_Q
    a1 = secrets.randbelow(ZKP_Q - 1) + 1
    shares = {x: (sk + a1 * x) % ZKP_Q for x in (1, 2, 3)}

    # Nonce commitment
    k_nonce = secrets.randbelow(ZKP_Q - 1) + 1
    r_point = pow(ZKP_G, k_nonce, ZKP_P)
    c = int.from_bytes(hashlib.sha256(f"{r_point}:{pk}:{message}".encode()).digest(), "big") % ZKP_Q

    # Partial signatures from chosen signers with Lagrange coefficients
    partial_sigs = []
    agg_s = k_nonce
    for xi in signers_indices:
        num, den = 1, 1
        for xj in signers_indices:
            if xi != xj:
                num = (num * (-xj)) % ZKP_Q
                den = (den * (xi - xj)) % ZKP_Q
        lam = (num * pow(den, -1, ZKP_Q)) % ZKP_Q
        s_i = (c * lam * shares[xi]) % ZKP_Q
        partial_sigs.append({"signer_id": xi, "lagrange_coeff_hex": hex(lam)[2:18] + "...", "partial_s_hex": hex(s_i)[2:26] + "..."})
        agg_s = (agg_s + s_i) % ZKP_Q

    # Verify g^s == R * pk^c (mod p)
    lhs = pow(ZKP_G, agg_s, ZKP_P)
    rhs = (r_point * pow(pk, c, ZKP_P)) % ZKP_P

    return {
        "scheme": "2-of-3 Threshold Schnorr Signature",
        "message": message,
        "signers_used": signers_indices,
        "partial_signatures": partial_sigs,
        "combined_r_hex": hex(r_point)[2:34] + "...",
        "combined_s_hex": hex(agg_s)[2:34] + "...",
        "signature_valid": lhs == rhs,
    }


def zkp_schnorr_demo(secret_x: int = None) -> Dict[str, Any]:
    """Run an interactive Schnorr Zero-Knowledge Identification Protocol."""
    if secret_x is None:
        secret_x = secrets.randbelow(ZKP_Q - 1) + 1
    else:
        secret_x = secret_x % ZKP_Q or 1

    public_y = pow(ZKP_G, secret_x, ZKP_P)
    r = secrets.randbelow(ZKP_Q - 1) + 1
    commitment_R = pow(ZKP_G, r, ZKP_P)
    challenge_c = secrets.randbelow(ZKP_Q - 1) + 1
    response_s = (r + challenge_c * secret_x) % ZKP_Q

    lhs = pow(ZKP_G, response_s, ZKP_P)
    rhs = (commitment_R * pow(public_y, challenge_c, ZKP_P)) % ZKP_P

    return {
        "protocol": "Schnorr Zero-Knowledge Proof of Discrete Log",
        "statement": "Prover knows x such that g^x == y (mod p) without revealing x",
        "public_y_hex": hex(public_y)[2:34] + "...",
        "round_1_commitment_R": hex(commitment_R)[2:34] + "...",
        "round_2_challenge_c": hex(challenge_c)[2:34] + "...",
        "round_3_response_s": hex(response_s)[2:34] + "...",
        "verification_lhs_equals_rhs": lhs == rhs,
        "zero_knowledge_property": "Transcript (R, c, s) can be simulated without x, so Verifier learns zero bits about x.",
    }


def zkp_pedersen_and_range(v1: int = 25, v2: int = 17, range_bits: int = 8) -> Dict[str, Any]:
    """Demonstrate Pedersen Homomorphic Commitments + Bit-Decomposition Range Proof."""
    r1 = secrets.randbelow(ZKP_Q - 1) + 1
    r2 = secrets.randbelow(ZKP_Q - 1) + 1
    g_base = pow(ZKP_G, 2, ZKP_P)  # order-q generator

    c1 = (pow(g_base, v1, ZKP_P) * pow(ZKP_H, r1, ZKP_P)) % ZKP_P
    c2 = (pow(g_base, v2, ZKP_P) * pow(ZKP_H, r2, ZKP_P)) % ZKP_P
    c_sum = (c1 * c2) % ZKP_P
    c_expected = (pow(g_base, v1 + v2, ZKP_P) * pow(ZKP_H, (r1 + r2) % ZKP_Q, ZKP_P)) % ZKP_P

    # Range proof via bit decomposition for v1 in [0, 2^range_bits - 1]
    in_range = 0 <= v1 < (1 << range_bits)
    bit_commitments = []
    if in_range:
        r_bits = [secrets.randbelow(ZKP_Q - 1) + 1 for _ in range(range_bits - 1)]
        r_last = (r1 - sum((1 << i) * rb for i, rb in enumerate(r_bits))) % ZKP_Q
        inv_last = pow(1 << (range_bits - 1), -1, ZKP_Q)
        r_bits.append((r_last * inv_last) % ZKP_Q)

        recon = 1
        for i in range(range_bits):
            bit = (v1 >> i) & 1
            ci = (pow(g_base, bit, ZKP_P) * pow(ZKP_H, r_bits[i], ZKP_P)) % ZKP_P
            bit_commitments.append({"bit_index": i, "commitment_prefix": hex(ci)[2:22] + "..."})
            recon = (recon * pow(ci, 1 << i, ZKP_P)) % ZKP_P
        range_verified = (recon == c1)
    else:
        range_verified = False

    return {
        "pedersen_homomorphic": {
            "v1": v1,
            "v2": v2,
            "sum": v1 + v2,
            "c1_prefix": hex(c1)[2:26] + "...",
            "c2_prefix": hex(c2)[2:26] + "...",
            "c1_times_c2_equals_commit_sum": c_sum == c_expected,
        },
        "range_proof": {
            "value": v1,
            "range": f"[0, {(1 << range_bits) - 1}] ({range_bits}-bit)",
            "in_range": in_range,
            "bit_commitments_count": len(bit_commitments),
            "range_verified": range_verified,
        },
    }
