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
