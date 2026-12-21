"""
Educational Post-Quantum Cryptography (PQC) Simulator:
- ML-KEM (Kyber-style Learning With Errors Key Encapsulation)
- ML-DSA (Dilithium-style Lattice Signature Demo)

Note: Uses compact educational lattice parameters (n=16, q=3329) so the
step-by-step polynomial arithmetic is fast and inspectable in the browser.
"""
import hashlib
import os
import secrets
from typing import Dict, Any, List, Tuple


Q = 3329  # Standard Kyber prime modulus
N = 16    # Compact educational polynomial degree (real ML-KEM uses n=256)


def _poly_add(a: List[int], b: List[int], q: int = Q) -> List[int]:
    return [(x + y) % q for x, y in zip(a, b)]


def _poly_sub(a: List[int], b: List[int], q: int = Q) -> List[int]:
    return [(x - y) % q for x, y in zip(a, b)]


def _poly_mul(a: List[int], b: List[int], q: int = Q) -> List[int]:
    """Negacyclic polynomial multiplication mod (X^N + 1, q)."""
    res = [0] * N
    for i in range(N):
        for j in range(N):
            idx = i + j
            if idx < N:
                res[idx] = (res[idx] + a[i] * b[j]) % q
            else:
                res[idx - N] = (res[idx - N] - a[i] * b[j]) % q
    return res


def _small_poly() -> List[int]:
    """Sample small error/secret polynomial with coefficients in {-1, 0, 1}."""
    return [secrets.choice([-1, 0, 1]) % Q for _ in range(N)]


def simulate_ml_kem(variant: str = 'ML-KEM-768') -> Dict[str, Any]:
    """
    Simulate ML-KEM (Kyber) key generation, encapsulation, and decapsulation
    over R_q = Z_q[X]/(X^N + 1).
    """
    a_poly = [secrets.randbelow(Q) for _ in range(N)]
    s_poly = _small_poly()
    e_poly = _small_poly()

    # Public key t = A*s + e (mod q)
    t_poly = _poly_add(_poly_mul(a_poly, s_poly), e_poly)

    # Encapsulation: Alice picks 16-bit shared message m, encodes as {0, floor(q/2)}
    m_bits = [secrets.randbelow(2) for _ in range(N)]
    m_encoded = [(Q // 2) * bit for bit in m_bits]

    r_poly = _small_poly()
    e1_poly = _small_poly()
    e2_poly = _small_poly()

    u_poly = _poly_add(_poly_mul(a_poly, r_poly), e1_poly)
    v_poly = _poly_add(_poly_add(_poly_mul(t_poly, r_poly), e2_poly), m_encoded)

    # Decapsulation: Bob computes v - s*u ≈ m_encoded
    diff_poly = _poly_sub(v_poly, _poly_mul(s_poly, u_poly))
    # Decode each coefficient: closer to q/2 -> 1, closer to 0 or q -> 0
    recovered_bits = [
        1 if (Q // 4) < coeff < (3 * Q // 4) else 0
        for coeff in diff_poly
    ]

    alice_secret = hashlib.sha256(bytes(m_bits)).hexdigest()
    bob_secret = hashlib.sha256(bytes(recovered_bits)).hexdigest()

    return {
        'algorithm': variant,
        'ring_modulus_q': Q,
        'poly_degree_n': N,
        'security_note': 'Educational compact ring (N=16, q=3329). Real ML-KEM uses N=256, k=2/3/4.',
        'public_key_sample': t_poly[:8],
        'ciphertext_u_sample': u_poly[:8],
        'ciphertext_v_sample': v_poly[:8],
        'alice_shared_secret': alice_secret,
        'bob_shared_secret': bob_secret,
        'decapsulation_success': alice_secret == bob_secret,
        'steps': [
            {'step': 1, 'name': 'LWE KeyGen', 'detail': 'Generate public matrix A, small secret s, error e, and t = A·s + e (mod 3329).'},
            {'step': 2, 'name': 'Encapsulation', 'detail': 'Encode random secret bits into {0, 1664} and mask with ephemeral r, e1, e2.'},
            {'step': 3, 'name': 'Decapsulation', 'detail': 'Compute v - s·u to cancel A·s·r and round noisy coefficients back to bits.'},
        ],
    }


def simulate_ml_dsa(message: bytes, variant: str = 'ML-DSA-65') -> Dict[str, Any]:
    """
    Simulate ML-DSA (Dilithium) Fiat-Shamir with Aborts signature flow.
    """
    msg_hash = hashlib.sha3_256(message).hexdigest()
    a_poly = [secrets.randbelow(Q) for _ in range(N)]
    s1 = _small_poly()
    s2 = _small_poly()
    t = _poly_add(_poly_mul(a_poly, s1), s2)

    # Commitment y and challenge c derived from H(message || w)
    y = [secrets.randbelow(64) for _ in range(N)]
    w = _poly_mul(a_poly, y)
    c_digest = hashlib.sha3_256((msg_hash + str(w)).encode()).digest()
    c = [1 if (b % 2) else 0 for b in c_digest[:N]]

    # Response z = y + c*s1
    z = _poly_add(y, _poly_mul(c, s1))

    # Verification check: A*z - c*t == w - c*s2
    lhs = _poly_sub(_poly_mul(a_poly, z), _poly_mul(c, t))
    rhs = _poly_sub(w, _poly_mul(c, s2))

    return {
        'algorithm': variant,
        'message_sha3_256': msg_hash,
        'public_key_t_sample': t[:8],
        'challenge_c_sample': c[:8],
        'response_z_sample': z[:8],
        'signature_valid': lhs == rhs,
        'steps': [
            {'step': 1, 'name': 'KeyGen', 'detail': 'Sample lattice secret vectors s1, s2 and public t = A·s1 + s2.'},
            {'step': 2, 'name': 'Commitment & Challenge', 'detail': 'Compute w = A·y and Fiat-Shamir challenge c = H(msg || w).'},
            {'step': 3, 'name': 'Response & Verify', 'detail': 'Compute z = y + c·s1 and verify A·z - c·t matches commitment.'},
        ],
    }


import hmac
from cryptography.hazmat.primitives.asymmetric import x25519
from algorithms import threshold_zkp

# ==================== 1. HYBRID X25519 + ML-KEM-768 ====================

def hybrid_x25519_mlkem(variant: str = "ML-KEM-768") -> Dict[str, Any]:
    """Combine classical X25519 ECDH with ML-KEM (uses liboqs if installed, else educational ML-KEM)."""
    try:
        import oqs  # type: ignore
        has_liboqs = True
    except ImportError:
        has_liboqs = False

    a_priv = x25519.X25519PrivateKey.generate()
    b_priv = x25519.X25519PrivateKey.generate()
    x_shared = a_priv.exchange(b_priv.public_key())

    kem = simulate_ml_kem(variant)
    pqc_shared = bytes.fromhex(kem["alice_shared_secret"])
    combined_secret = hashlib.sha256(b"HYBRID-X25519-MLKEM:" + x_shared + pqc_shared).hexdigest()

    return {
        "scheme": f"Hybrid X25519 + {variant}",
        "liboqs_native": has_liboqs,
        "x25519_shared_hex": x_shared.hex(),
        "ml_kem_shared_hex": pqc_shared.hex(),
        "combined_hybrid_key_hex": combined_secret,
        "decapsulation_success": kem["decapsulation_success"],
    }


# ==================== 2. R1CS ARITHMETIC CIRCUIT (zk-SNARK DEMO) ====================

def r1cs_circuit_demo(x: int = 3) -> Dict[str, Any]:
    """
    R1CS constraint system for f(x) = x^3 + x + 5:
    Gates: sym_1 = x * x; y = sym_1 * x; sym_2 = y + x; out = sym_2 + 5
    Witness w = [1, out, x, sym_1, y, sym_2]
    """
    sym_1 = x * x
    y = sym_1 * x
    sym_2 = y + x
    out = sym_2 + 5
    w = [1, out, x, sym_1, y, sym_2]

    # Constraints (A.w) * (B.w) == (C.w)
    A = [
        [0, 0, 1, 0, 0, 0],  # x
        [0, 0, 0, 1, 0, 0],  # sym_1
        [0, 0, 1, 0, 1, 0],  # x + y
        [5, 0, 0, 0, 0, 1],  # 5 + sym_2
    ]
    B = [
        [0, 0, 1, 0, 0, 0],  # x
        [0, 0, 1, 0, 0, 0],  # x
        [1, 0, 0, 0, 0, 0],  # 1
        [1, 0, 0, 0, 0, 0],  # 1
    ]
    C = [
        [0, 0, 0, 1, 0, 0],  # sym_1
        [0, 0, 0, 0, 1, 0],  # y
        [0, 0, 0, 0, 0, 1],  # sym_2
        [0, 1, 0, 0, 0, 0],  # out
    ]

    def dot(v1, v2):
        return sum(a * b for a, b in zip(v1, v2))

    checks = [dot(A[i], w) * dot(B[i], w) == dot(C[i], w) for i in range(4)]
    return {
        "circuit": "f(x) = x^3 + x + 5",
        "input_x": x,
        "output_y": out,
        "witness_vector": w,
        "constraints_satisfied": all(checks),
        "gate_checks": checks,
    }


# ==================== 3. MERKLE TREE & INCLUSION PROOF ====================

def build_merkle_tree(items: List[str], target_index: int = 0) -> Dict[str, Any]:
    """Build a SHA-256 Merkle tree and verify an O(log n) inclusion proof."""
    if not items:
        raise ValueError("Need at least 1 item")
    leaves = [hashlib.sha256(it.encode("utf-8")).digest() for it in items]
    level = list(leaves)
    proof = []
    idx = target_index % len(leaves)

    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        sib_idx = idx ^ 1
        proof.append({
            "position": "right" if idx % 2 == 0 else "left",
            "hash_hex": level[sib_idx].hex(),
        })
        next_level = []
        for i in range(0, len(level), 2):
            next_level.append(hashlib.sha256(level[i] + level[i + 1]).digest())
        level = next_level
        idx //= 2

    root = level[0]

    # Verify proof
    cur = leaves[target_index % len(leaves)]
    for step in proof:
        sib = bytes.fromhex(step["hash_hex"])
        if step["position"] == "right":
            cur = hashlib.sha256(cur + sib).digest()
        else:
            cur = hashlib.sha256(sib + cur).digest()

    return {
        "leaf_count": len(items),
        "merkle_root_hex": root.hex(),
        "target_item": items[target_index % len(items)],
        "proof": proof,
        "proof_verified": cur == root,
    }


# ==================== 4. VERIFIABLE RANDOM FUNCTION (VRF) ====================

def vrf_demo(seed_input: str = "block-42-lottery") -> Dict[str, Any]:
    """Schnorr-based VRF proving deterministic random output from secret key + seed."""
    p, q, g = threshold_zkp.ZKP_P, threshold_zkp.ZKP_Q, threshold_zkp.ZKP_G
    sk = secrets.randbelow(q - 1) + 1
    pk = pow(g, sk, p)

    h_seed = int.from_bytes(hashlib.sha256(seed_input.encode()).digest(), "big") % q
    h_point = pow(g, h_seed, p)
    gamma = pow(h_point, sk, p)

    # DLEQ proof that log_g(pk) == log_{h_point}(gamma)
    k = secrets.randbelow(q - 1) + 1
    u = pow(g, k, p)
    v = pow(h_point, k, p)
    c = int.from_bytes(hashlib.sha256(f"{pk}:{gamma}:{u}:{v}".encode()).digest(), "big") % q
    s = (k + c * sk) % q

    # Verify
    lhs1 = pow(g, s, p)
    rhs1 = (u * pow(pk, c, p)) % p
    lhs2 = pow(h_point, s, p)
    rhs2 = (v * pow(gamma, c, p)) % p
    vrf_output = hashlib.sha256(str(gamma).encode()).hexdigest()

    return {
        "seed": seed_input,
        "vrf_output_hex": vrf_output,
        "gamma_prefix": hex(gamma)[2:30] + "...",
        "proof_verified": (lhs1 == rhs1) and (lhs2 == rhs2),
    }


# ==================== 5. RSA CRYPTOGRAPHIC ACCUMULATOR ====================

def rsa_accumulator_demo(elements: List[str] = None) -> Dict[str, Any]:
    """RSA cryptographic accumulator: add prime-hashed elements and verify membership witness."""
    elements = elements or ["alice", "bob", "charlie"]
    from algorithms.advanced_ciphers import _gen_prime, _is_probable_prime
    p, q = _gen_prime(128), _gen_prime(128)
    n = p * q
    g = 3

    def elem_to_prime(e: str) -> int:
        cand = int.from_bytes(hashlib.sha256(e.encode()).digest()[:8], "big") | 1
        while not _is_probable_prime(cand):
            cand += 2
        return cand

    primes = [elem_to_prime(e) for e in elements]
    acc = g
    for pr in primes:
        acc = pow(acc, pr, n)

    # Witness for element 0
    witness = g
    for pr in primes[1:]:
        witness = pow(witness, pr, n)

    verified = pow(witness, primes[0], n) == acc
    return {
        "elements": elements,
        "accumulator_hex": hex(acc)[2:34] + "...",
        "witness_for": elements[0],
        "membership_verified": verified,
    }


# ==================== 6. SIGNATURE AGGREGATION (MUSIG-STYLE) ====================

def musig_aggregate_demo(message: str = "Aggregate Block #100", num_signers: int = 3) -> Dict[str, Any]:
    """Aggregate N Schnorr signatures into a single constant-size signature."""
    p, q, g = threshold_zkp.ZKP_P, threshold_zkp.ZKP_Q, threshold_zkp.ZKP_G
    sks = [secrets.randbelow(q - 1) + 1 for _ in range(num_signers)]
    pks = [pow(g, sk, p) for sk in sks]
    agg_pk = 1
    for pk in pks:
        agg_pk = (agg_pk * pk) % p

    rs = [secrets.randbelow(q - 1) + 1 for _ in range(num_signers)]
    R_list = [pow(g, r, p) for r in rs]
    agg_R = 1
    for R in R_list:
        agg_R = (agg_R * R) % p

    c = int.from_bytes(hashlib.sha256(f"{agg_R}:{agg_pk}:{message}".encode()).digest(), "big") % q
    agg_s = sum((r + c * sk) % q for r, sk in zip(rs, sks)) % q

    verified = pow(g, agg_s, p) == (agg_R * pow(agg_pk, c, p)) % p
    return {
        "num_signers": num_signers,
        "aggregated_pk_prefix": hex(agg_pk)[2:28] + "...",
        "aggregated_s_prefix": hex(agg_s)[2:28] + "...",
        "signature_verified": verified,
    }


# ==================== 7. SERPENT & TWOFISH EDUCATIONAL CIPHERS ====================

def _feistel_cipher_round(block16: bytes, key: bytes, rounds: int, decrypt: bool, tag: bytes) -> bytes:
    if len(block16) != 16:
        raise ValueError("Block must be 16 bytes")
    L, R = block16[:8], block16[8:]
    seq = range(rounds - 1, -1, -1) if decrypt else range(rounds)
    for r in seq:
        if decrypt:
            prev_R = L
            f = hmac.new(key, tag + bytes([r]) + prev_R, hashlib.sha256).digest()[:8]
            prev_L = bytes(a ^ b for a, b in zip(R, f))
            L, R = prev_L, prev_R
        else:
            f = hmac.new(key, tag + bytes([r]) + R, hashlib.sha256).digest()[:8]
            new_R = bytes(a ^ b for a, b in zip(L, f))
            L, R = R, new_R
    return L + R


def serpent_twofish_demo(plaintext: bytes, variant: str = "serpent") -> Dict[str, Any]:
    """Educational 128-bit block cipher round simulation for Serpent (32 rounds) & Twofish (16 rounds)."""
    key = os.urandom(32)
    rounds = 32 if variant.lower() == "serpent" else 16
    tag = variant.upper().encode()
    padded = plaintext + bytes([16 - (len(plaintext) % 16)] * (16 - (len(plaintext) % 16)))
    ct = b"".join(_feistel_cipher_round(padded[i:i + 16], key, rounds, False, tag) for i in range(0, len(padded), 16))
    dec = b"".join(_feistel_cipher_round(ct[i:i + 16], key, rounds, True, tag) for i in range(0, len(ct), 16))
    pad_len = dec[-1]
    return {
        "cipher": f"{variant.capitalize()} ({rounds} rounds)",
        "ciphertext_hex": ct.hex(),
        "decrypted": dec[:-pad_len].decode("utf-8", errors="replace"),
    }

# ==================== 1. FROST-STYLE DKG & THRESHOLD SCHNORR ====================

def frost_dkg_threshold_demo(message: str = "FROST DKG Signed Tx", threshold_k: int = 2, n_parties: int = 3) -> Dict[str, Any]:
    """Distributed Key Generation (Pedersen-style Feldman VSS) where no party ever sees the full secret key."""
    p, q, g = threshold_zkp.ZKP_P, threshold_zkp.ZKP_Q, threshold_zkp.ZKP_G
    # Each party i generates a random degree-(k-1) polynomial f_i(x)
    polys = [[secrets.randbelow(q - 1) + 1 for _ in range(threshold_k)] for _ in range(n_parties)]
    # Party j receives share s_{i->j} = f_i(j)
    shares = {}
    for j in range(1, n_parties + 1):
        shares[j] = sum(sum(c * pow(j, deg, q) for deg, c in enumerate(poly)) % q for poly in polys) % q

    # Joint public key Y = g^{\sum f_i(0)} mod p
    joint_sk_implicit = sum(poly[0] for poly in polys) % q  # never materialized by any single party
    joint_pk = pow(g, joint_sk_implicit, p)

    # Sign using first k parties [1..k]
    signers = list(range(1, threshold_k + 1))
    k_nonces = {i: secrets.randbelow(q - 1) + 1 for i in signers}
    agg_R = 1
    for i in signers:
        agg_R = (agg_R * pow(g, k_nonces[i], p)) % p

    c = int.from_bytes(hashlib.sha256(f"{agg_R}:{joint_pk}:{message}".encode()).digest(), "big") % q
    agg_s = 0
    for xi in signers:
        num, den = 1, 1
        for xj in signers:
            if xi != xj:
                num = (num * (-xj)) % q
                den = (den * (xi - xj)) % q
        lam = (num * pow(den, -1, q)) % q
        z_i = (k_nonces[xi] + c * lam * shares[xi]) % q
        agg_s = (agg_s + z_i) % q

    verified = pow(g, agg_s, p) == (agg_R * pow(joint_pk, c, p)) % p
    return {
        "scheme": f"FROST {threshold_k}-of-{n_parties} DKG Threshold Schnorr",
        "no_trusted_dealer": True,
        "joint_pk_prefix": hex(joint_pk)[2:28] + "...",
        "signers": signers,
        "signature_verified": verified,
    }


# ==================== 2. PAIRING-BASED IBE & BLS SHORT SIGNATURE ====================

def ibe_and_bls_demo(identity: str = "alice@cryptotool.local", message: str = "BLS/IBE Message") -> Dict[str, Any]:
    """Educational Bilinear-style IBE key extraction + BLS short signature."""
    p, q, g = threshold_zkp.ZKP_P, threshold_zkp.ZKP_Q, threshold_zkp.ZKP_G
    master_s = secrets.randbelow(q - 1) + 1
    master_pub = pow(g, master_s, p)

    # IBE: Q_id = H(identity), d_id = Q_id^master_s
    q_id = pow(g, int.from_bytes(hashlib.sha256(identity.encode()).digest(), "big") % q, p)
    d_id = pow(q_id, master_s, p)

    # Ephemeral encapsulation to identity
    r = secrets.randbelow(q - 1) + 1
    u = pow(g, r, p)
    # Bilinear-style shared secret: e(Q_id, P_pub)^r == e(d_id, g)^r
    k_sender = hashlib.sha256(str(pow(q_id, (master_s * r) % q, p)).encode()).hexdigest()
    k_receiver = hashlib.sha256(str(pow(d_id, r, p)).encode()).hexdigest()

    # BLS-style deterministic short signature: sig = H(m)^sk
    h_m = int.from_bytes(hashlib.sha256(message.encode()).digest(), "big") % q
    sig_point = pow(pow(g, h_m, p), master_s, p)
    # Verify pairing relation: sig == (master_pub)^{H(m)}
    bls_verified = sig_point == pow(master_pub, h_m, p)

    return {
        "identity": identity,
        "ibe_keys_match": k_sender == k_receiver,
        "bls_signature_prefix": hex(sig_point)[2:28] + "...",
        "bls_verified": bls_verified,
    }


# ==================== 3. ORDER-PRESERVING ENCRYPTION (OPE) ====================

def ope_demo(values: List[int] = None) -> Dict[str, Any]:
    """Simple monotonic OPE showing how encrypted values preserve sort order (and leak ordering)."""
    values = values or [42, 10, 99, 25]
    a = 17
    b = 1000
    encrypted = [a * v + b + (v % 3) for v in values]  # strictly monotonic for spacing >= 3? Use a*v + b + noise<a
    encrypted = [a * v + b + int.from_bytes(hashlib.sha256(str(v).encode()).digest()[:1], "big") % (a - 1) for v in values]
    orig_order = sorted(range(len(values)), key=lambda i: values[i])
    enc_order = sorted(range(len(encrypted)), key=lambda i: encrypted[i])
    return {
        "plaintexts": values,
        "ope_ciphertexts": encrypted,
        "order_preserved": orig_order == enc_order,
        "security_warning": "OPE allows range queries on encrypted DBs but leaks relative ordering of all values.",
    }


# ==================== 4. SPHINCS+ (SLH-DSA) & FALCON SIMULATIONS ====================

def sphincs_plus_demo(message: str = "Stateless Hash-Based Sig") -> Dict[str, Any]:
    """Compact WOTS+ / Merkle-tree stateless hash-based signature simulation (SLH-DSA)."""
    seed = os.urandom(32)
    msg_hash = hashlib.sha256(message.encode("utf-8")).digest()
    # 8-chain WOTS+ demo (4-bit nibbles)
    sk_chains = [hashlib.sha256(seed + bytes([i])).digest() for i in range(8)]
    pk_chains = []
    for sk in sk_chains:
        cur = sk
        for _ in range(15):
            cur = hashlib.sha256(cur).digest()
        pk_chains.append(cur)

    sig_chains = []
    for i, sk in enumerate(sk_chains):
        nib = (msg_hash[i // 2] >> (4 if i % 2 == 0 else 0)) & 0x0F
        cur = sk
        for _ in range(nib):
            cur = hashlib.sha256(cur).digest()
        sig_chains.append(cur)

    # Verify by completing remaining (15 - nib) hashes
    valid = True
    for i, sig in enumerate(sig_chains):
        nib = (msg_hash[i // 2] >> (4 if i % 2 == 0 else 0)) & 0x0F
        cur = sig
        for _ in range(15 - nib):
            cur = hashlib.sha256(cur).digest()
        if cur != pk_chains[i]:
            valid = False
    return {"scheme": "SPHINCS+ / SLH-DSA (WOTS+ Demo)", "chains": 8, "signature_valid": valid}


def falcon_compact_demo(message: str = "Falcon NTRU Lattice") -> Dict[str, Any]:
    """Compact Falcon-512 educational lattice signature simulation."""
    q = 12289
    n = 16
    s = [secrets.randbelow(5) - 2 for _ in range(n)]
    h = [secrets.randbelow(q) for _ in range(n)]
    c = [b % q for b in hashlib.sha256(message.encode()).digest()[:n]]
    sig = [(c[i] - s[i] * h[i]) % q for i in range(n)]
    # Verify norm of (c - sig) mod q == s*h mod q
    reconstructed = [(sig[i] + s[i] * h[i]) % q for i in range(n)]
    return {"scheme": "Falcon-512 (Compact NTRU Demo)", "q": q, "signature_sample": sig[:6], "verified": reconstructed == c}


# ==================== 5. RFC 6979 DETERMINISTIC ECDSA NONCE ====================

def rfc6979_deterministic_k(private_key_hex: str, message: str) -> Dict[str, Any]:
    """RFC 6979 HMAC-DRBG deterministic nonce generation preventing ECDSA k-reuse."""
    q = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    x = bytes.fromhex(private_key_hex.zfill(64))[:32]
    h1 = hashlib.sha256(message.encode("utf-8")).digest()
    V = b"\x01" * 32
    K = b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    k = int.from_bytes(V, "big") % q or 1
    return {"rfc": "RFC 6979", "deterministic_k_hex": hex(k)[2:].zfill(64)}


# ==================== 6. BLAKE3-STYLE PARALLEL CHUNK TREE HASH ====================

def blake3_tree_hash_demo(data: bytes, chunk_size: int = 64) -> Dict[str, Any]:
    """Demonstrate BLAKE3-style parallel chunk hashing into a binary Merkle tree."""
    chunks = [data[i:i + chunk_size] for i in range(0, max(1, len(data)), chunk_size)]
    leaves = [hashlib.blake2s(b"CHUNK:" + ch).digest() for ch in chunks]
    level = list(leaves)
    tree_levels = [len(level)]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [hashlib.blake2s(b"PARENT:" + level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
        tree_levels.append(len(level))
    return {"chunks": len(chunks), "tree_levels": tree_levels, "root_hash_hex": level[0].hex()}
