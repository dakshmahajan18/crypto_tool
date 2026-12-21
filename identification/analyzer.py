"""
Cryptanalysis & Algorithm Identification Module:
- Shannon entropy & Index of Coincidence (IoC)
- Letter/digraph frequency analysis & English chi-squared scoring
- Hash & Ciphertext auto-identification
- Automated classical cipher crackers (Caesar, Vigenère, Rail Fence)
"""
import math
import re
from collections import Counter
from typing import Dict, Any, List


ENGLISH_FREQ = {
    'A': 8.167, 'B': 1.492, 'C': 2.782, 'D': 4.253, 'E': 12.702, 'F': 2.228,
    'G': 2.015, 'H': 6.094, 'I': 6.966, 'J': 0.153, 'K': 0.772, 'L': 4.025,
    'M': 2.406, 'N': 6.749, 'O': 7.507, 'P': 1.929, 'Q': 0.095, 'R': 5.987,
    'S': 6.327, 'T': 9.056, 'U': 2.758, 'V': 0.978, 'W': 2.360, 'X': 0.150,
    'Y': 1.974, 'Z': 0.074,
}


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def index_of_coincidence(text: str) -> float:
    """Compute Index of Coincidence for alphabetic characters (~0.0667 for English, ~0.0385 for random)."""
    letters = [c.upper() for c in text if c.isalpha()]
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    num = sum(c * (c - 1) for c in counts.values())
    return round(num / (n * (n - 1)), 5)


def _chi_squared_english(text: str) -> float:
    letters = [c.upper() for c in text if c.isalpha()]
    n = len(letters)
    if n == 0:
        return float('inf')
    counts = Counter(letters)
    chi2 = 0.0
    for letter, exp_pct in ENGLISH_FREQ.items():
        expected = n * (exp_pct / 100.0)
        observed = counts.get(letter, 0)
        chi2 += ((observed - expected) ** 2) / max(expected, 1e-6)
    return round(chi2, 2)


def frequency_analysis(text: str) -> Dict[str, Any]:
    """Perform letter and digraph frequency analysis on text."""
    letters = [c.upper() for c in text if c.isalpha()]
    total = len(letters)
    counts = Counter(letters)
    freqs = {
        ch: round((counts.get(ch, 0) / total) * 100, 2) if total else 0.0
        for ch in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    }
    digraphs = Counter(''.join(letters[i:i+2]) for i in range(max(0, total - 1)))
    return {
        'total_letters': total,
        'shannon_entropy': shannon_entropy(text.encode('utf-8', errors='replace')),
        'index_of_coincidence': index_of_coincidence(text),
        'chi_squared_english': _chi_squared_english(text) if total else None,
        'letter_percentages': freqs,
        'top_digraphs': digraphs.most_common(10),
    }


def identify_hash(hash_str: str) -> List[Dict[str, str]]:
    """Identify possible hash/token formats by length and pattern."""
    s = hash_str.strip()
    matches = []

    if re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', s):
        matches.append({'type': 'JWT (JSON Web Token)', 'confidence': 'High'})
    if s.startswith(('$2a$', '$2b$', '$2y$')) and len(s) == 60:
        matches.append({'type': 'bcrypt', 'confidence': 'High'})
    if s.startswith('$argon2'):
        matches.append({'type': 'Argon2 (id/i/d)', 'confidence': 'High'})

    if re.fullmatch(r'[0-9a-fA-F]+', s):
        length_map = {
            32: ['MD5', 'NTLM'],
            40: ['SHA-1', 'RIPEMD-160'],
            56: ['SHA-224', 'SHA3-224'],
            64: ['SHA-256', 'SHA3-256', 'BLAKE2s'],
            96: ['SHA-384', 'SHA3-384'],
            128: ['SHA-512', 'SHA3-512', 'BLAKE2b'],
        }
        for name in length_map.get(len(s), []):
            matches.append({'type': name, 'confidence': 'Medium (hex length match)'})

    if not matches:
        matches.append({'type': 'Unknown / Non-standard', 'confidence': 'Low'})
    return matches


def identify_ciphertext(data_str: str) -> Dict[str, Any]:
    """Heuristically identify encoding, classical cipher family, or modern block/stream cipher."""
    s = data_str.strip()
    raw = s.encode('utf-8', errors='replace')
    ent = shannon_entropy(raw)
    ioc = index_of_coincidence(s)
    candidates = []

    if re.fullmatch(r'([01]{8}\s*)+', s):
        candidates.append({'category': 'Encoding', 'guess': 'Binary (8-bit ASCII)', 'confidence': 'High'})
    if re.fullmatch(r'[.-]+(\s+[.-]+|\s+/\s+)*', s) and ('.' in s or '-' in s):
        candidates.append({'category': 'Encoding', 'guess': 'Morse Code', 'confidence': 'High'})
    if re.fullmatch(r'[0-9a-fA-F\s]+', s) and len(s.replace(' ', '')) % 2 == 0 and len(s.replace(' ', '')) >= 8:
        byte_len = len(s.replace(' ', '')) // 2
        note = ' (16-byte block aligned — AES/Camellia?)' if byte_len % 16 == 0 else (
            ' (8-byte block aligned — DES/3DES/Blowfish?)' if byte_len % 8 == 0 else ''
        )
        candidates.append({'category': 'Hex / Modern Cipher', 'guess': f'Hexadecimal ({byte_len} bytes){note}', 'confidence': 'High'})
    elif re.fullmatch(r'[A-Za-z0-9+/=]+', s) and len(s) % 4 == 0 and len(s) >= 8:
        candidates.append({'category': 'Encoding', 'guess': 'Base64 (possibly modern ciphertext)', 'confidence': 'Medium'})

    alpha_ratio = sum(c.isalpha() for c in s) / max(1, len(s))
    if alpha_ratio > 0.7 and not candidates:
        if ioc >= 0.058:
            candidates.append({'category': 'Classical Cipher', 'guess': 'Monoalphabetic / Caesar / Transposition (English-like IoC)', 'confidence': 'High'})
        else:
            candidates.append({'category': 'Classical Cipher', 'guess': 'Polyalphabetic (Vigenère / Beaufort / Autokey / Enigma)', 'confidence': 'Medium'})

    if not candidates:
        candidates.append({'category': 'Unknown', 'guess': 'High-entropy binary or custom format', 'confidence': 'Low'})

    return {
        'length': len(s),
        'shannon_entropy': ent,
        'index_of_coincidence': ioc,
        'candidates': candidates,
    }


def crack_caesar(ciphertext: str, top_n: int = 5) -> List[Dict[str, Any]]:
    """Brute-force all 26 Caesar shifts and rank by English letter frequency."""
    results = []
    for shift in range(26):
        plain = []
        for ch in ciphertext:
            if 'A' <= ch <= 'Z':
                plain.append(chr((ord(ch) - 65 - shift) % 26 + 65))
            elif 'a' <= ch <= 'z':
                plain.append(chr((ord(ch) - 97 - shift) % 26 + 97))
            else:
                plain.append(ch)
        candidate = ''.join(plain)
        results.append({'shift': shift, 'plaintext': candidate, 'chi_squared': _chi_squared_english(candidate)})
    results.sort(key=lambda x: x['chi_squared'])
    return results[:top_n]


def crack_vigenere(ciphertext: str, max_key_len: int = 12) -> Dict[str, Any]:
    """Estimate Vigenère key length via IoC and recover key via per-column chi-squared."""
    letters = [c.upper() for c in ciphertext if c.isalpha()]
    if len(letters) < 12:
        raise ValueError("Need at least 12 alphabetic characters to crack Vigenère")

    best_len = 1
    best_ioc_diff = float('inf')
    len_scores = []
    for klen in range(1, min(max_key_len, len(letters) // 2) + 1):
        cols = [''.join(letters[i::klen]) for i in range(klen)]
        avg_ioc = sum(index_of_coincidence(col) for col in cols) / klen
        diff = abs(avg_ioc - 0.0667)
        len_scores.append({'key_length': klen, 'avg_ioc': round(avg_ioc, 5)})
        if diff < best_ioc_diff:
            best_ioc_diff = diff
            best_len = klen

    key_chars = []
    for i in range(best_len):
        col_text = ''.join(letters[i::best_len])
        best_shift = crack_caesar(col_text, top_n=1)[0]['shift']
        key_chars.append(chr(65 + best_shift))

    recovered_key = ''.join(key_chars)
    # Decrypt using recovered key
    out = []
    idx = 0
    for ch in ciphertext:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            shift = ord(recovered_key[idx % best_len]) - 65
            out.append(chr((ord(ch) - base - shift) % 26 + base))
            idx += 1
        else:
            out.append(ch)

    return {
        'estimated_key': recovered_key,
        'key_length': best_len,
        'plaintext': ''.join(out),
        'ioc_candidates': sorted(len_scores, key=lambda x: abs(x['avg_ioc'] - 0.0667))[:5],
    }


def crack_railfence(ciphertext: str, max_rails: int = 8) -> List[Dict[str, Any]]:
    """Brute-force single-pass Rail Fence cipher for 2..max_rails."""
    n = len(ciphertext)
    results = []
    for rails in range(2, min(max_rails, max(3, n)) + 1):
        pattern = []
        r, step = 0, 1
        for _ in range(n):
            pattern.append(r)
            if r == 0:
                step = 1
            elif r == rails - 1:
                step = -1
            r += step
        counts = Counter(pattern)
        chunks = {}
        pos = 0
        for r_idx in range(rails):
            chunks[r_idx] = list(ciphertext[pos:pos + counts[r_idx]])
            pos += counts[r_idx]
        plain = ''.join(chunks[r_idx].pop(0) for r_idx in pattern)
        results.append({'rails': rails, 'plaintext': plain, 'chi_squared': _chi_squared_english(plain)})
    results.sort(key=lambda x: x['chi_squared'])
    return results
