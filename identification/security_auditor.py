"""
Security Auditor & Advanced Cryptanalysis:
- Secret / Key-Policy Scanner (.env, JSON, config text)
- Bleichenbacher RSA PKCS#1 v1.5 Padding Oracle Demo
- 2D Gauss Lattice Basis Reduction Demo (short vector / biased nonce)
- Automated Enigma Rotor Search Cracker (Index of Coincidence)
- X.509 / TLS Certificate Policy Auditor
"""
import datetime
import math
import re
from collections import Counter
from typing import Dict, Any, List, Tuple

from cryptography import x509
from algorithms import modes_and_ciphers


# ==================== 1. SECRET & KEY-POLICY SCANNER ====================

_SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private Key PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("JWT Token", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*")),
    ("Generic Secret/Password Assignment", re.compile(r"(?i)(?:secret|password|api_key|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-!@#$%]{4,})['\"]?")),
    ("Hardcoded Hex Key (32+ chars)", re.compile(r"\b[0-9a-fA-F]{32,64}\b")),
]


def scan_text_for_secrets(content: str) -> Dict[str, Any]:
    findings = []
    for line_no, line in enumerate(content.splitlines(), 1):
        for label, pat in _SECRET_PATTERNS:
            for m in pat.finditer(line):
                snippet = m.group(0)
                findings.append({
                    "line": line_no,
                    "type": label,
                    "preview": snippet[:12] + "..." if len(snippet) > 12 else snippet,
                })
    return {
        "lines_scanned": len(content.splitlines()),
        "findings_count": len(findings),
        "findings": findings,
        "status": "ISSUES_FOUND" if findings else "CLEAN",
    }


# ==================== 2. BLEICHENBACHER RSA PKCS#1 v1.5 ORACLE DEMO ====================

def bleichenbacher_oracle_demo() -> Dict[str, Any]:
    """Educational simulation of Bleichenbacher's interval-narrowing PKCS#1 v1.5 attack."""
    from algorithms.advanced_ciphers import _gen_prime
    p, q = _gen_prime(64), _gen_prime(64)
    n = p * q
    e, d = 65537, pow(65537, -1, (p - 1) * (q - 1))
    # Simulate 0x00 0x02 ... conformant message interval [2B, 3B - 1]
    k_bytes = (n.bit_length() + 7) // 8
    B = 1 << (8 * (k_bytes - 2))
    m = 2 * B + 12345
    c = pow(m, e, n)

    queries = 0

    def oracle(c_test: int) -> bool:
        nonlocal queries
        queries += 1
        m_test = pow(c_test, d, n)
        return 2 * B <= m_test < 3 * B

    # Narrow interval with s multiplier search
    s = (n + 3 * B - 1) // (3 * B)
    while not oracle((c * pow(s, e, n)) % n) and queries < 5000:
        s += 1

    return {
        "attack": "Bleichenbacher PKCS#1 v1.5 Adaptive Chosen-Ciphertext",
        "modulus_bits": n.bit_length(),
        "initial_interval": f"[{2 * B}, {3 * B - 1}]",
        "first_conformant_s": s,
        "oracle_queries": queries,
        "mitigation": "Use RSA-OAEP instead of PKCS#1 v1.5 encryption padding.",
    }


# ==================== 3. 2D LATTICE REDUCTION (GAUSS REDUCTION) ====================

def gauss_lattice_reduction_demo(v1: Tuple[int, int] = (12041, 7441), v2: Tuple[int, int] = (19507, 12055)) -> Dict[str, Any]:
    """2D Gauss Lattice Basis Reduction finding a short vector in a lattice."""
    u = list(v1)
    v = list(v2)
    steps = 0
    while True:
        if (v[0] ** 2 + v[1] ** 2) < (u[0] ** 2 + u[1] ** 2):
            u, v = v, u
        norm_u = u[0] ** 2 + u[1] ** 2
        if norm_u == 0:
            break
        mu = round((u[0] * v[0] + u[1] * v[1]) / norm_u)
        if mu == 0:
            break
        v = [v[0] - mu * u[0], v[1] - mu * u[1]]
        steps += 1
    return {
        "initial_basis": [list(v1), list(v2)],
        "reduced_short_vector": u,
        "second_vector": v,
        "reduction_steps": steps,
        "short_vector_norm": round(math.sqrt(u[0] ** 2 + u[1] ** 2), 2),
    }


# ==================== 4. AUTOMATED ENIGMA ROTOR CRACKER ====================

def crack_enigma_rotors(ciphertext: str, max_pos: int = 6) -> Dict[str, Any]:
    """Search Enigma rotor starting positions (0..max_pos-1) maximizing Index of Coincidence."""
    best_ioc = -1.0
    best_pos = (0, 0, 0)
    best_pt = ""
    for r1 in range(max_pos):
        for r2 in range(max_pos):
            for r3 in range(max_pos):
                pt = modes_and_ciphers.enigma_cipher(ciphertext, (r1, r2, r3), "")
                clean = [c for c in pt if c.isalpha()]
                n = len(clean)
                if n < 2:
                    continue
                cnt = Counter(clean)
                ioc = sum(v * (v - 1) for v in cnt.values()) / (n * (n - 1))
                if ioc > best_ioc:
                    best_ioc = ioc
                    best_pos = (r1, r2, r3)
                    best_pt = pt
    return {"best_rotor_positions": list(best_pos), "ioc": round(best_ioc, 4), "candidate_plaintext": best_pt}


# ==================== 5. X.509 / TLS CERTIFICATE POLICY AUDITOR ====================

def audit_x509_policy(pem_data: str) -> Dict[str, Any]:
    cert = x509.load_pem_x509_certificate(pem_data.encode("utf-8"))
    pub = cert.public_key()
    key_size = getattr(pub, "key_size", 256)
    sig_alg = cert.signature_algorithm_oid._name
    now = datetime.datetime.now(datetime.timezone.utc)
    expired = cert.not_valid_after_utc < now
    warnings = []
    if expired:
        warnings.append("Certificate is expired")
    if "sha1" in sig_alg.lower() or "md5" in sig_alg.lower():
        warnings.append(f"Weak signature algorithm: {sig_alg}")
    if key_size < 2048 and "RSA" in type(pub).__name__:
        warnings.append(f"Weak RSA key size: {key_size} bits")
    return {
        "subject": cert.subject.rfc4514_string(),
        "signature_algorithm": sig_alg,
        "key_size": key_size,
        "expired": expired,
        "warnings": warnings,
        "policy_pass": len(warnings) == 0,
    }
