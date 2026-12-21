"""
Cryptographic hashing, HMAC, Key Derivation Functions (KDF), and Encodings.
"""
import base64
import hashlib
import hmac as std_hmac
import os
import urllib.parse
from typing import Dict, Any, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


HASH_ALGORITHMS = {
    'md5': {'func': hashlib.md5, 'bits': 128, 'status': 'broken', 'note': 'Broken (collision attacks); legacy checksums only.'},
    'sha1': {'func': hashlib.sha1, 'bits': 160, 'status': 'deprecated', 'note': 'Deprecated (SHAttered collision); avoid for security.'},
    'sha256': {'func': hashlib.sha256, 'bits': 256, 'status': 'secure', 'note': 'Standard SHA-2 family 256-bit hash.'},
    'sha512': {'func': hashlib.sha512, 'bits': 512, 'status': 'secure', 'note': 'Standard SHA-2 family 512-bit hash.'},
    'sha3_256': {'func': hashlib.sha3_256, 'bits': 256, 'status': 'secure', 'note': 'Keccak sponge-based SHA-3 256-bit hash.'},
    'sha3_512': {'func': hashlib.sha3_512, 'bits': 512, 'status': 'secure', 'note': 'Keccak sponge-based SHA-3 512-bit hash.'},
    'blake2b': {'func': hashlib.blake2b, 'bits': 512, 'status': 'secure', 'note': 'High-speed modern cryptographic hash (BLAKE2b).'},
    'blake2s': {'func': hashlib.blake2s, 'bits': 256, 'status': 'secure', 'note': '32-bit optimized modern hash (BLAKE2s).'},
}


def compute_hash(data: bytes, algorithm: str = 'sha256') -> Dict[str, Any]:
    """Compute a cryptographic hash digest for the given bytes."""
    algo_key = algorithm.lower().replace('-', '_')
    if algo_key not in HASH_ALGORITHMS:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}. Choose from: {', '.join(HASH_ALGORITHMS)}")
    meta = HASH_ALGORITHMS[algo_key]
    digest = meta['func'](data).digest()
    return {
        'algorithm': algo_key.upper(),
        'hex': digest.hex(),
        'base64': base64.b64encode(digest).decode('ascii'),
        'bits': meta['bits'],
        'status': meta['status'],
        'note': meta['note'],
        'input_bytes': len(data),
    }


def compute_all_hashes(data: bytes) -> Dict[str, Any]:
    """Compute all supported hash digests for comparison."""
    return {name: compute_hash(data, name) for name in HASH_ALGORITHMS}


def compute_hmac(data: bytes, key: bytes, algorithm: str = 'sha256') -> Dict[str, Any]:
    """Compute an HMAC tag using the specified hash algorithm."""
    algo_key = algorithm.lower().replace('-', '_')
    if algo_key not in HASH_ALGORITHMS:
        raise ValueError(f"Unsupported HMAC hash: {algorithm}")
    mac = std_hmac.new(key, data, HASH_ALGORITHMS[algo_key]['func']).digest()
    return {
        'algorithm': f"HMAC-{algo_key.upper()}",
        'hex': mac.hex(),
        'base64': base64.b64encode(mac).decode('ascii'),
        'key_bytes': len(key),
    }


def verify_hmac(data: bytes, key: bytes, expected_hex: str, algorithm: str = 'sha256') -> bool:
    """Verify an HMAC tag in constant time."""
    computed = compute_hmac(data, key, algorithm)['hex']
    return std_hmac.compare_digest(computed.lower(), expected_hex.strip().lower())


def derive_key(
    password: str,
    kdf: str = 'argon2id',
    salt: Optional[bytes] = None,
    length: int = 32,
    iterations: int = 100_000,
    memory_cost: int = 65536,
    lanes: int = 4,
    time_cost: int = 2,
) -> Dict[str, Any]:
    """Derive a cryptographic key using Argon2id, PBKDF2-SHA256, scrypt, or HKDF."""
    if salt is None:
        salt = os.urandom(16)
    kdf_name = kdf.lower()
    pw_bytes = password.encode('utf-8')

    if kdf_name == 'argon2id':
        kdf_obj = Argon2id(
            salt=salt,
            length=length,
            iterations=max(1, min(time_cost, 10)),
            lanes=max(1, min(lanes, 8)),
            memory_cost=max(1024, min(memory_cost, 262144)),
        )
        derived = kdf_obj.derive(pw_bytes)
        params = {'iterations': time_cost, 'lanes': lanes, 'memory_cost_kib': memory_cost}
    elif kdf_name == 'pbkdf2':
        iters = max(1000, min(iterations, 2_000_000))
        kdf_obj = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            iterations=iters,
        )
        derived = kdf_obj.derive(pw_bytes)
        params = {'iterations': iters, 'hash': 'SHA-256'}
    elif kdf_name == 'scrypt':
        kdf_obj = Scrypt(salt=salt, length=length, n=2**14, r=8, p=1)
        derived = kdf_obj.derive(pw_bytes)
        params = {'n': 16384, 'r': 8, 'p': 1}
    elif kdf_name == 'hkdf':
        kdf_obj = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=b'crypto-tool-hkdf')
        derived = kdf_obj.derive(pw_bytes)
        params = {'hash': 'SHA-256', 'info': 'crypto-tool-hkdf'}
    else:
        raise ValueError(f"Unsupported KDF: {kdf}. Choose from: argon2id, pbkdf2, scrypt, hkdf")

    return {
        'kdf': kdf_name,
        'derived_hex': derived.hex(),
        'derived_base64': base64.b64encode(derived).decode('ascii'),
        'salt_hex': salt.hex(),
        'length_bytes': length,
        'params': params,
    }


_BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
_MORSE_MAP = {
    'A': '.-', 'B': '-...', 'C': '-.-.', 'D': '-..', 'E': '.', 'F': '..-.',
    'G': '--.', 'H': '....', 'I': '..', 'J': '.---', 'K': '-.-', 'L': '.-..',
    'M': '--', 'N': '-.', 'O': '---', 'P': '.--.', 'Q': '--.-', 'R': '.-.',
    'S': '...', 'T': '-', 'U': '..-', 'V': '...-', 'W': '.--', 'X': '-..-',
    'Y': '-.--', 'Z': '--..', '0': '-----', '1': '.----', '2': '..---',
    '3': '...--', '4': '....-', '5': '.....', '6': '-....', '7': '--...',
    '8': '---..', '9': '----.', ' ': '/',
}
_MORSE_REV = {v: k for k, v in _MORSE_MAP.items()}


def _base58_encode(data: bytes) -> str:
    num = int.from_bytes(data, 'big')
    chars = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_BASE58_ALPHABET[rem])
    for b in data:
        if b == 0:
            chars.append('1')
        else:
            break
    return ''.join(reversed(chars))


def _base58_decode(text: str) -> bytes:
    num = 0
    for ch in text:
        idx = _BASE58_ALPHABET.find(ch)
        if idx == -1:
            raise ValueError(f"Invalid Base58 character: {ch}")
        num = num * 58 + idx
    raw = num.to_bytes((num.bit_length() + 7) // 8, 'big') if num > 0 else b''
    leading_zeros = len(text) - len(text.lstrip('1'))
    return (b'\x00' * leading_zeros) + raw


def encode_data(data: bytes, fmt: str) -> str:
    """Encode bytes into base64, base32, base58, hex, binary, url, or morse."""
    f = fmt.lower()
    if f == 'base64':
        return base64.b64encode(data).decode('ascii')
    if f == 'base32':
        return base64.b32encode(data).decode('ascii')
    if f == 'base58':
        return _base58_encode(data)
    if f == 'hex':
        return data.hex()
    if f == 'binary':
        return ' '.join(f'{b:08b}' for b in data)
    if f == 'url':
        return urllib.parse.quote(data.decode('utf-8', errors='replace'))
    if f == 'morse':
        text = data.decode('utf-8', errors='replace').upper()
        return ' '.join(_MORSE_MAP.get(ch, '?') for ch in text)
    raise ValueError(f"Unsupported encoding format: {fmt}")


def decode_data(encoded: str, fmt: str) -> bytes:
    """Decode encoded string back to bytes."""
    f = fmt.lower()
    if f == 'base64':
        return base64.b64decode(encoded.strip())
    if f == 'base32':
        return base64.b32decode(encoded.strip().upper())
    if f == 'base58':
        return _base58_decode(encoded.strip())
    if f == 'hex':
        return bytes.fromhex(encoded.strip().replace(' ', ''))
    if f == 'binary':
        bits = encoded.strip().replace(' ', '')
        if len(bits) % 8 != 0:
            raise ValueError("Binary string length must be a multiple of 8")
        return bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))
    if f == 'url':
        return urllib.parse.unquote(encoded).encode('utf-8')
    if f == 'morse':
        tokens = encoded.strip().split()
        return ''.join(_MORSE_REV.get(t, '?') for t in tokens).encode('utf-8')
    raise ValueError(f"Unsupported decoding format: {fmt}")
