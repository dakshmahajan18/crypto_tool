"""
Key Management & Security Utilities:
- Password strength & entropy estimator
- CSPRNG playground (hex bytes, UUIDv4, passphrases, salts)
- Key fingerprinting & JWK/PEM export
- Hybrid encryption builder (AES-256-GCM + RSA-OAEP)
"""
import base64
import hashlib
import math
import os
import secrets
import uuid
from typing import Dict, Any, List

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_WORDLIST = [
    'amber', 'anchor', 'atlas', 'beacon', 'cipher', 'cobalt', 'cosmos', 'crystal',
    'delta', 'eclipse', 'emerald', 'enigma', 'falcon', 'forest', 'galaxy', 'glacier',
    'harbor', 'horizon', 'ivory', 'jasper', 'krypton', 'lantern', 'lattice', 'matrix',
    'meteor', 'nebula', 'nexus', 'obsidian', 'omega', 'oracle', 'orbit', 'phoenix',
    'photon', 'prism', 'pulsar', 'quantum', 'quasar', 'quartz', 'raven', 'reactor',
    'saffron', 'sentinel', 'shadow', 'signal', 'silver', 'solar', 'spectrum', 'sphinx',
    'spiral', 'summit', 'thunder', 'titanium', 'topaz', 'trident', 'umbra', 'vector',
    'velvet', 'vertex', 'vortex', 'whisper', 'zenith', 'zephyr', 'zircon', 'zodiac',
]


def analyze_password_strength(password: str) -> Dict[str, Any]:
    """Estimate character-pool entropy, crack time, and strength rating."""
    if not password:
        return {'score': 0, 'label': 'Empty', 'entropy_bits': 0.0, 'crack_time_estimate': 'Instant', 'suggestions': ['Enter a password']}

    pool = 0
    has_lower = any('a' <= c <= 'z' for c in password)
    has_upper = any('A' <= c <= 'Z' for c in password)
    has_digit = any('0' <= c <= '9' for c in password)
    has_sym = any(not c.isalnum() for c in password)

    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_sym:
        pool += 32

    entropy_bits = round(len(password) * math.log2(max(1, pool)), 2)
    # Assume 10^10 guesses/sec (offline GPU rig)
    seconds = (2 ** min(entropy_bits, 128)) / (2 * 1e10)

    if seconds < 1:
        crack_str = 'Instant (< 1 second)'
    elif seconds < 60:
        crack_str = f'{int(seconds)} seconds'
    elif seconds < 3600:
        crack_str = f'{int(seconds / 60)} minutes'
    elif seconds < 86400:
        crack_str = f'{int(seconds / 3600)} hours'
    elif seconds < 86400 * 365:
        crack_str = f'{int(seconds / 86400)} days'
    elif seconds < 86400 * 365 * 1000:
        crack_str = f'{int(seconds / (86400 * 365))} years'
    else:
        crack_str = 'Centuries+'

    if entropy_bits < 35:
        score, label = 1, 'Very Weak'
    elif entropy_bits < 55:
        score, label = 2, 'Weak'
    elif entropy_bits < 75:
        score, label = 3, 'Fair'
    elif entropy_bits < 100:
        score, label = 4, 'Strong'
    else:
        score, label = 5, 'Very Strong'

    suggestions = []
    if len(password) < 12:
        suggestions.append('Use at least 12 characters (16+ recommended).')
    if not (has_lower and has_upper):
        suggestions.append('Mix uppercase and lowercase letters.')
    if not has_digit:
        suggestions.append('Include numbers.')
    if not has_sym:
        suggestions.append('Include special symbols.')

    return {
        'score': score,
        'label': label,
        'length': len(password),
        'entropy_bits': entropy_bits,
        'crack_time_estimate': crack_str,
        'suggestions': suggestions,
    }


def generate_random_bundle(byte_length: int = 32, words: int = 6) -> Dict[str, Any]:
    """Generate cryptographically secure random values."""
    byte_length = max(8, min(byte_length, 128))
    words = max(3, min(words, 12))
    raw = os.urandom(byte_length)
    passphrase = '-'.join(secrets.choice(_WORDLIST) for _ in range(words))
    return {
        'random_hex': raw.hex(),
        'random_base64': base64.b64encode(raw).decode('ascii'),
        'uuid_v4': str(uuid.uuid4()),
        'passphrase': passphrase,
        'passphrase_entropy_bits': round(words * math.log2(len(_WORDLIST)), 2),
        'salt_16_hex': os.urandom(16).hex(),
    }


def key_fingerprint_and_jwk(pem_data: str) -> Dict[str, Any]:
    """Compute SHA-256 fingerprint and JWK representation of a PEM public/private key."""
    raw = pem_data.strip().encode('ascii')
    try:
        key = serialization.load_pem_public_key(raw)
    except Exception:
        priv = serialization.load_pem_private_key(raw, password=None)
        key = priv.public_key()

    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    fp = hashlib.sha256(der).hexdigest()
    fp_colon = ':'.join(fp[i:i + 2] for i in range(0, len(fp), 2))

    jwk: Dict[str, Any] = {'use': 'sig/enc'}
    if isinstance(key, rsa.RSAPublicKey):
        nums = key.public_numbers()
        n_b = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, 'big')
        e_b = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, 'big')
        jwk.update({
            'kty': 'RSA',
            'n': base64.urlsafe_b64encode(n_b).rstrip(b'=').decode('ascii'),
            'e': base64.urlsafe_b64encode(e_b).rstrip(b'=').decode('ascii'),
        })
    else:
        jwk.update({'kty': type(key).__name__})

    return {
        'fingerprint_sha256': fp,
        'fingerprint_colon': fp_colon,
        'jwk': jwk,
    }


def hybrid_encrypt(plaintext: bytes, rsa_public_pem: str) -> Dict[str, Any]:
    """Hybrid encryption: AES-256-GCM for payload + RSA-OAEP to wrap the AES key."""
    pub = serialization.load_pem_public_key(rsa_public_pem.encode('ascii'))
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ct_tag = AESGCM(dek).encrypt(nonce, plaintext, None)
    wrapped_dek = pub.encrypt(
        dek,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return {
        'wrapped_key_b64': base64.b64encode(wrapped_dek).decode('ascii'),
        'nonce_hex': nonce.hex(),
        'ciphertext_b64': base64.b64encode(ct_tag[:-16]).decode('ascii'),
        'tag_hex': ct_tag[-16:].hex(),
    }


def hybrid_decrypt(wrapped_key_b64: str, nonce_hex: str, ciphertext_b64: str, tag_hex: str, rsa_private_pem: str) -> bytes:
    """Decrypt a hybrid AES-256-GCM + RSA-OAEP payload."""
    priv = serialization.load_pem_private_key(rsa_private_pem.encode('ascii'), password=None)
    dek = priv.decrypt(
        base64.b64decode(wrapped_key_b64),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    nonce = bytes.fromhex(nonce_hex)
    ct = base64.b64decode(ciphertext_b64)
    tag = bytes.fromhex(tag_hex)
    return AESGCM(dek).decrypt(nonce, ct + tag, None)
