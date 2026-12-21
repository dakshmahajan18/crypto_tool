"""
Self-describing Encrypted Envelope (.ctool) & Batch ZIP Archive Encryption.
"""
import base64
import io
import json
import os
import zipfile
from typing import Dict, Any, List, Tuple

from algorithms import aes, symmetric


ENVELOPE_MAGIC = 'CRYPTO_TOOL_V1'


def pack_envelope(plaintext: bytes, algorithm: str = 'AES-GCM') -> Dict[str, Any]:
    """Encrypt plaintext and wrap it in a self-describing JSON envelope with key material."""
    algo = algorithm.upper()
    if algo == 'AES-GCM':
        key = os.urandom(32)
        iv = os.urandom(12)
        ct, tag = aes.encrypt_gcm(plaintext, key, iv)
        envelope = {
            'magic': ENVELOPE_MAGIC,
            'algorithm': 'AES-GCM',
            'iv': iv.hex(),
            'tag': tag.hex(),
            'ciphertext': base64.b64encode(ct).decode('ascii'),
        }
        key_hex = key.hex()
    elif algo == 'CHACHA20':
        key = symmetric.generate_chacha20_key()
        nonce = symmetric.generate_chacha20_nonce()
        ct = symmetric.encrypt_chacha20(plaintext, key, nonce)
        envelope = {
            'magic': ENVELOPE_MAGIC,
            'algorithm': 'CHACHA20',
            'nonce': nonce.hex(),
            'ciphertext': base64.b64encode(ct).decode('ascii'),
        }
        key_hex = key.hex()
    elif algo == 'AES-CBC':
        key = os.urandom(32)
        iv = os.urandom(16)
        ct = aes.encrypt(plaintext, key, iv)
        envelope = {
            'magic': ENVELOPE_MAGIC,
            'algorithm': 'AES-CBC',
            'iv': iv.hex(),
            'ciphertext': base64.b64encode(ct).decode('ascii'),
        }
        key_hex = key.hex()
    else:
        raise ValueError(f"Envelope supports AES-GCM, AES-CBC, CHACHA20 (got {algorithm})")

    return {'envelope': envelope, 'key_hex': key_hex}


def unpack_envelope(envelope: Dict[str, Any], key_hex: str) -> Tuple[bytes, str]:
    """Auto-detect algorithm from a .ctool envelope and decrypt it."""
    if envelope.get('magic') != ENVELOPE_MAGIC:
        raise ValueError("Invalid .ctool envelope magic header")
    algo = envelope.get('algorithm', '').upper()
    key = bytes.fromhex(key_hex.strip())
    ct = base64.b64decode(envelope['ciphertext'])

    if algo == 'AES-GCM':
        iv = bytes.fromhex(envelope['iv'])
        tag = bytes.fromhex(envelope['tag'])
        return aes.decrypt_gcm(ct, key, iv, tag), algo
    if algo == 'AES-CBC':
        iv = bytes.fromhex(envelope['iv'])
        return aes.decrypt(ct, key, iv), algo
    if algo == 'CHACHA20':
        nonce = bytes.fromhex(envelope['nonce'])
        return symmetric.decrypt_chacha20(ct, key, nonce), algo
    raise ValueError(f"Unsupported envelope algorithm: {algo}")


def encrypt_batch_files(files: List[Tuple[str, bytes]], algorithm: str = 'AES-GCM') -> Tuple[bytes, str]:
    """Encrypt multiple (filename, bytes) items into a single ZIP bundle with a manifest."""
    key = os.urandom(32)
    manifest = {'magic': ENVELOPE_MAGIC, 'algorithm': 'AES-GCM', 'files': []}
    buf = io.BytesIO()

    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
        for fname, content in files:
            iv = os.urandom(12)
            ct, tag = aes.encrypt_gcm(content, key, iv)
            enc_name = f"{fname}.enc"
            zf.writestr(enc_name, ct)
            manifest['files'].append({
                'original_name': fname,
                'encrypted_name': enc_name,
                'iv': iv.hex(),
                'tag': tag.hex(),
                'original_size': len(content),
            })
        zf.writestr('manifest.json', json.dumps(manifest, indent=2))

    return buf.getvalue(), key.hex()


def decrypt_batch_zip(zip_bytes: bytes, key_hex: str) -> List[Tuple[str, bytes]]:
    """Decrypt a batch encrypted ZIP bundle using its manifest.json."""
    key = bytes.fromhex(key_hex.strip())
    out = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes), 'r') as zf:
        manifest = json.loads(zf.read('manifest.json').decode('utf-8'))
        for entry in manifest['files']:
            ct = zf.read(entry['encrypted_name'])
            iv = bytes.fromhex(entry['iv'])
            tag = bytes.fromhex(entry['tag'])
            pt = aes.decrypt_gcm(ct, key, iv, tag)
            out.append((entry['original_name'], pt))
    return out
