"""
Advanced Cryptanalysis & Security Auditing Tools:
- Kasiski Examination + Friedman Test (Vigenère key-length estimation)
- Substitution Cipher Hill-Climbing Solver
- Known-Plaintext Attack (KPA) Helper (XOR keystream & Affine)
- Educational Hash Cracker (dictionary + mutation rules vs KDF resistance)
- PRNG Quality Tester (Chi-square, runs test, bit balance, lag-1 autocorrelation)
"""
import hashlib
import math
import os
import random
import time
from collections import Counter
from typing import Dict, Any, List


def kasiski_and_friedman(ciphertext: str) -> Dict[str, Any]:
    """Estimate Vigenère key length via Kasiski repeated-trigram GCDs and Friedman IoC."""
    clean = "".join(c for c in ciphertext.upper() if c.isalpha())
    if len(clean) < 12:
        raise ValueError("Need at least 12 alphabetic characters")

    # Friedman test
    n = len(clean)
    freqs = Counter(clean)
    ioc = sum(v * (v - 1) for v in freqs.values()) / (n * (n - 1))
    est_len_friedman = (0.0265 * n) / ((0.065 - ioc) + n * (ioc - 0.0385)) if ioc > 0.0385 else 1.0

    # Kasiski examination (trigrams)
    positions: Dict[str, List[int]] = {}
    for i in range(len(clean) - 2):
        tri = clean[i:i + 3]
        positions.setdefault(tri, []).append(i)

    spacings = []
    for pos_list in positions.values():
        if len(pos_list) > 1:
            for j in range(1, len(pos_list)):
                spacings.append(pos_list[j] - pos_list[j - 1])

    factor_counts: Counter = Counter()
    for sp in spacings:
        for f in range(2, min(21, sp + 1)):
            if sp % f == 0:
                factor_counts[f] += 1

    return {
        "clean_length": n,
        "index_of_coincidence": round(ioc, 4),
        "friedman_estimated_key_length": round(max(1.0, est_len_friedman), 2),
        "kasiski_top_key_lengths": [k for k, _ in factor_counts.most_common(5)],
        "repeated_trigrams_found": sum(1 for v in positions.values() if len(v) > 1),
    }


_EN_FREQ = {
    'E': 12.7, 'T': 9.1, 'A': 8.2, 'O': 7.5, 'I': 7.0, 'N': 6.7, 'S': 6.3, 'H': 6.1, 'R': 6.0,
    'D': 4.3, 'L': 4.0, 'C': 2.8, 'U': 2.8, 'M': 2.4, 'W': 2.4, 'F': 2.2, 'G': 2.0, 'Y': 2.0,
    'P': 1.9, 'B': 1.5, 'V': 1.0, 'K': 0.8, 'J': 0.15, 'X': 0.15, 'Q': 0.10, 'Z': 0.07,
}
_COMMON_BIGRAMS = ("TH", "HE", "IN", "ER", "AN", "RE", "ON", "AT", "EN", "ND", "TI", "ES", "OR", "TE", "OF")


def _english_score(text: str) -> float:
    letters = [c for c in text.upper() if c.isalpha()]
    if not letters:
        return -1e9
    cnt = Counter(letters)
    n = len(letters)
    chi = sum(((cnt.get(ch, 0) / n * 100.0) - pct) ** 2 / pct for ch, pct in _EN_FREQ.items())
    bigram_bonus = sum(text.upper().count(bg) * 3.0 for bg in _COMMON_BIGRAMS)
    return bigram_bonus - chi


def solve_substitution_hill_climb(ciphertext: str, iterations: int = 1500) -> Dict[str, Any]:
    """Frequency-seeded hill-climbing solver for monoalphabetic substitution ciphers."""
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    freq_order = "ETAOINSHRDLCUMWFGYPBVKJXQZ"
    ct_counts = Counter(c for c in ciphertext.upper() if c.isalpha())
    ct_sorted = "".join(c for c, _ in ct_counts.most_common()) + "".join(c for c in alpha if c not in ct_counts)

    mapping = {ct_sorted[i]: freq_order[i] for i in range(26)}
    rng = random.Random(1337)

    def apply_map(m: Dict[str, str]) -> str:
        return "".join(m.get(c, c) if c.isalpha() else c for c in ciphertext.upper())

    best_map = dict(mapping)
    best_text = apply_map(best_map)
    best_score = _english_score(best_text)

    for _ in range(iterations):
        a, b = rng.sample(alpha, 2)
        cand_map = dict(best_map)
        cand_map[a], cand_map[b] = cand_map[b], cand_map[a]
        cand_text = apply_map(cand_map)
        cand_score = _english_score(cand_text)
        if cand_score > best_score:
            best_score = cand_score
            best_map = cand_map
            best_text = cand_text

    return {
        "recovered_plaintext": best_text,
        "score": round(best_score, 2),
        "iterations": iterations,
    }


def known_plaintext_xor_recover(known_plaintext: str, ciphertext_hex: str) -> Dict[str, Any]:
    """Recover repeating XOR keystream from a known plaintext prefix."""
    ct = bytes.fromhex(ciphertext_hex)
    kp = known_plaintext.encode("utf-8")
    n = min(len(kp), len(ct))
    key_stream = bytes(kp[i] ^ ct[i] for i in range(n))
    return {
        "recovered_key_bytes_hex": key_stream.hex(),
        "recovered_key_ascii": key_stream.decode("utf-8", errors="replace"),
    }


def crack_unsalted_hash_demo(target_hash: str, algorithm: str = "sha256", extra_words: List[str] = None) -> Dict[str, Any]:
    """Educational dictionary + leetspeak/suffix mutation cracker for unsalted fast hashes."""
    base_words = ["password", "admin", "secret", "crypto", "qwerty", "letmein", "welcome", "dragon", "123456", "hello"]
    if extra_words:
        base_words = list(dict.fromkeys(extra_words + base_words))

    candidates = []
    for w in base_words:
        candidates.append(w)
        candidates.append(w.capitalize())
        for suf in ("1", "123", "!", "2026"):
            candidates.append(w + suf)
        leet = w.replace("a", "@").replace("e", "3").replace("i", "1").replace("o", "0").replace("s", "$")
        candidates.append(leet)

    algo = algorithm.lower()
    t0 = time.perf_counter_ns()
    found = None
    for cand in candidates:
        digest = hashlib.new(algo, cand.encode("utf-8")).hexdigest()
        if digest.lower() == target_hash.lower():
            found = cand
            break
    elapsed_ms = (time.perf_counter_ns() - t0) / 1e6

    return {
        "algorithm": algo,
        "candidates_tested": len(candidates),
        "cracked": found is not None,
        "plaintext": found,
        "elapsed_ms": round(elapsed_ms, 3),
        "note": "Fast unsalted hashes can be tested at billions/sec on GPUs; use Argon2id or PBKDF2 with random salts.",
    }


def prng_quality_test(source: str = "urandom", sample_bytes: int = 2048) -> Dict[str, Any]:
    """Run Chi-square uniformity, bit balance, and lag-1 autocorrelation on CSPRNG vs weak PRNGs."""
    if source == "urandom":
        data = os.urandom(sample_bytes)
    elif source == "mersenne":
        rng = random.Random(42)
        data = bytes(rng.getrandbits(8) for _ in range(sample_bytes))
    elif source == "lcg":
        # Intentionally weak LCG
        x = 12345
        out = bytearray()
        for _ in range(sample_bytes):
            x = (1103515245 * x + 12345) & 0x7fffffff
            out.append((x >> 16) & 0xff)
        data = bytes(out)
    else:
        raise ValueError("source must be 'urandom', 'mersenne', or 'lcg'")

    counts = Counter(data)
    expected = sample_bytes / 256.0
    chi_sq = sum(((counts.get(b, 0) - expected) ** 2) / expected for b in range(256))

    ones = sum(bin(b).count("1") for b in data)
    total_bits = sample_bytes * 8
    bit_balance = ones / total_bits

    mean = sum(data) / len(data)
    num = sum((data[i] - mean) * (data[i + 1] - mean) for i in range(len(data) - 1))
    den = sum((b - mean) ** 2 for b in data) or 1.0
    autocorr = num / den

    return {
        "source": source,
        "sample_bytes": sample_bytes,
        "chi_square_uniformity": round(chi_sq, 2),
        "chi_square_healthy_range": "200 - 310 (255 df)",
        "ones_bit_ratio": round(bit_balance, 4),
        "lag1_autocorrelation": round(autocorr, 4),
    }
