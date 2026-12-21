"""
Avalanche Effect Visualizer, Live Benchmarks, and Side-by-Side Algorithm Comparison.
"""
import os
import time
from typing import Dict, Any, List

from algorithms import aes, symmetric, ecc


def _bit_diff_stats(b1: bytes, b2: bytes) -> Dict[str, Any]:
    min_len = min(len(b1), len(b2))
    total_bits = min_len * 8
    flipped = 0
    for x, y in zip(b1[:min_len], b2[:min_len]):
        flipped += (x ^ y).bit_count()
    pct = round((flipped / total_bits) * 100, 2) if total_bits else 0.0
    return {
        'total_bits_compared': total_bits,
        'flipped_bits': flipped,
        'flip_percentage': pct,
    }


def avalanche_analysis(algorithm: str = 'AES-GCM', plaintext: bytes = b'Hello Crypto Tool!', flip_target: str = 'plaintext') -> Dict[str, Any]:
    """
    Flip 1 bit in either the plaintext or key and measure how many bits flip in the ciphertext.
    Good cryptographic algorithms exhibit ~50% bit flip (strict avalanche criterion).
    """
    if not plaintext:
        plaintext = b'Hello Crypto Tool!'
    algo = algorithm.upper()

    if algo in ('AES', 'AES-GCM'):
        key = os.urandom(32)
        iv = os.urandom(12)
        ct1, _ = aes.encrypt_gcm(plaintext, key, iv)
        if flip_target == 'key':
            key2 = bytearray(key)
            key2[0] ^= 0x01
            ct2, _ = aes.encrypt_gcm(plaintext, bytes(key2), iv)
        else:
            pt2 = bytearray(plaintext)
            pt2[0] ^= 0x01
            ct2, _ = aes.encrypt_gcm(bytes(pt2), key, iv)
    elif algo == 'CHACHA20':
        key = symmetric.generate_chacha20_key()
        nonce = symmetric.generate_chacha20_nonce()
        ct1 = symmetric.encrypt_chacha20(plaintext, key, nonce)
        if flip_target == 'key':
            key2 = bytearray(key)
            key2[0] ^= 0x01
            ct2 = symmetric.encrypt_chacha20(plaintext, bytes(key2), nonce)
        else:
            pt2 = bytearray(plaintext)
            pt2[0] ^= 0x01
            ct2 = symmetric.encrypt_chacha20(bytes(pt2), key, nonce)
    elif algo == 'DES':
        key = symmetric.generate_des_key()
        iv = os.urandom(8)
        ct1 = symmetric.encrypt_des(plaintext, key, iv)
        if flip_target == 'key':
            key2 = bytearray(key)
            key2[0] ^= 0x02  # bit 1 (avoid parity bit 0 in DES)
            ct2 = symmetric.encrypt_des(plaintext, bytes(key2), iv)
        else:
            pt2 = bytearray(plaintext)
            pt2[0] ^= 0x01
            ct2 = symmetric.encrypt_des(bytes(pt2), key, iv)
    else:
        raise ValueError(f"Avalanche analysis supports AES-GCM, ChaCha20, DES (got {algorithm})")

    stats = _bit_diff_stats(ct1, ct2)
    return {
        'algorithm': algo,
        'flip_target': flip_target,
        'ciphertext_1_hex': ct1.hex()[:128],
        'ciphertext_2_hex': ct2.hex()[:128],
        **stats,
        'ideal_avalanche_pct': 50.0,
    }


def benchmark_algorithms(data_size: int = 4096, iterations: int = 10) -> List[Dict[str, Any]]:
    """Benchmark symmetric algorithms on throughput and ciphertext overhead."""
    data_size = max(64, min(data_size, 262144))
    iterations = max(1, min(iterations, 50))
    payload = os.urandom(data_size)
    results = []

    cases = [
        ('AES-256-GCM', lambda: aes.encrypt_gcm(payload, os.urandom(32), os.urandom(12))[0], 256, 'Modern AEAD'),
        ('AES-256-CBC', lambda: aes.encrypt(payload, os.urandom(32), os.urandom(16)), 256, 'Modern Block'),
        ('ChaCha20', lambda: symmetric.encrypt_chacha20(payload, os.urandom(32), os.urandom(16)), 256, 'Modern Stream'),
        ('Blowfish-CBC', lambda: symmetric.encrypt_blowfish(payload, os.urandom(16), os.urandom(8)), 128, 'Legacy Block'),
        ('3DES-CBC', lambda: symmetric.encrypt_3des(payload, os.urandom(24), os.urandom(8)), 168, 'Deprecated Block'),
        ('DES-CBC', lambda: symmetric.encrypt_des(payload, os.urandom(8), os.urandom(8)), 56, 'Broken/Legacy'),
    ]

    for name, fn, key_bits, category in cases:
        start = time.perf_counter()
        ct = b''
        for _ in range(iterations):
            ct = fn()
        elapsed = time.perf_counter() - start
        avg_ms = (elapsed / iterations) * 1000
        mb_s = (data_size * iterations / (1024 * 1024)) / max(elapsed, 1e-9)
        results.append({
            'algorithm': name,
            'category': category,
            'key_bits': key_bits,
            'input_bytes': data_size,
            'output_bytes': len(ct),
            'overhead_bytes': len(ct) - data_size,
            'avg_time_ms': round(avg_ms, 3),
            'throughput_mb_s': round(mb_s, 2),
        })

    return results
