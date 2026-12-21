"""
Additional Symmetric Ciphers (AES-ECB/CBC/CTR, ChaCha20-Poly1305, Camellia, RC4),
Additional Classical Ciphers (Caesar/ROT13, Affine, Atbash, Autokey, Beaufort, Enigma),
and Block Cipher Mode Visualizer (ECB vs CBC vs CTR vs GCM pattern leakage demo).
"""
import base64
import math
import os
import struct
import zlib
from typing import Dict, Any, Tuple, List

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305, AESGCM

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import (
        Camellia as _Camellia,
        ARC4 as _ARC4,
    )
except ImportError:  # pragma: no cover
    _Camellia = algorithms.Camellia
    _ARC4 = algorithms.ARC4


def _pkcs7_pad_16(data: bytes) -> bytes:
    pad = 16 - (len(data) % 16)
    return data + bytes([pad]) * pad


def _pkcs7_unpad_16(data: bytes) -> bytes:
    if not data:
        raise ValueError("Empty padded data")
    pad = data[-1]
    if pad < 1 or pad > 16 or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-pad]


# ==================== ADDITIONAL SYMMETRIC CIPHERS ====================

def encrypt_aes_mode(plaintext: bytes, key: bytes, mode_name: str = 'CTR', iv: bytes = None) -> Dict[str, Any]:
    """Encrypt with AES-256 in ECB (educational/insecure), CBC, CTR, or GCM mode."""
    m = mode_name.upper()
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")

    if m == 'ECB':
        cipher = Cipher(algorithms.AES(key), modes.ECB())
        enc = cipher.encryptor()
        ct = enc.update(_pkcs7_pad_16(plaintext)) + enc.finalize()
        return {'mode': 'ECB', 'ciphertext': ct, 'iv': b'', 'warning': 'ECB leaks identical plaintext blocks!'}
    elif m == 'CBC':
        iv = iv or os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        enc = cipher.encryptor()
        ct = enc.update(_pkcs7_pad_16(plaintext)) + enc.finalize()
        return {'mode': 'CBC', 'ciphertext': ct, 'iv': iv}
    elif m == 'CTR':
        iv = iv or os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CTR(iv))
        enc = cipher.encryptor()
        ct = enc.update(plaintext) + enc.finalize()
        return {'mode': 'CTR', 'ciphertext': ct, 'iv': iv}
    elif m == 'GCM':
        iv = iv or os.urandom(12)
        aesgcm = AESGCM(key)
        ct_tag = aesgcm.encrypt(iv, plaintext, None)
        return {'mode': 'GCM', 'ciphertext': ct_tag[:-16], 'tag': ct_tag[-16:], 'iv': iv}
    else:
        raise ValueError(f"Unsupported AES mode: {mode_name}")


def decrypt_aes_mode(ciphertext: bytes, key: bytes, mode_name: str, iv: bytes = b'', tag: bytes = b'') -> bytes:
    """Decrypt AES-256 in ECB, CBC, CTR, or GCM mode."""
    m = mode_name.upper()
    if m == 'ECB':
        dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return _pkcs7_unpad_16(dec.update(ciphertext) + dec.finalize())
    elif m == 'CBC':
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return _pkcs7_unpad_16(dec.update(ciphertext) + dec.finalize())
    elif m == 'CTR':
        dec = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
        return dec.update(ciphertext) + dec.finalize()
    elif m == 'GCM':
        return AESGCM(key).decrypt(iv, ciphertext + tag, None)
    raise ValueError(f"Unsupported AES mode: {mode_name}")


def encrypt_chacha20_poly1305(plaintext: bytes, key: bytes = None, nonce: bytes = None, aad: bytes = b'') -> Dict[str, Any]:
    """Authenticated encryption using ChaCha20-Poly1305 AEAD."""
    key = key or ChaCha20Poly1305.generate_key()
    nonce = nonce or os.urandom(12)
    aead = ChaCha20Poly1305(key)
    ct = aead.encrypt(nonce, plaintext, aad or None)
    return {'ciphertext': ct, 'key': key, 'nonce': nonce}


def decrypt_chacha20_poly1305(ciphertext: bytes, key: bytes, nonce: bytes, aad: bytes = b'') -> bytes:
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad or None)


def encrypt_camellia(plaintext: bytes, key: bytes = None, iv: bytes = None) -> Dict[str, Any]:
    """Encrypt using Camellia-256-CBC."""
    key = key or os.urandom(32)
    iv = iv or os.urandom(16)
    enc = Cipher(_Camellia(key), modes.CBC(iv)).encryptor()
    ct = enc.update(_pkcs7_pad_16(plaintext)) + enc.finalize()
    return {'ciphertext': ct, 'key': key, 'iv': iv}


def decrypt_camellia(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    dec = Cipher(_Camellia(key), modes.CBC(iv)).decryptor()
    return _pkcs7_unpad_16(dec.update(ciphertext) + dec.finalize())


def rc4_crypt(data: bytes, key: bytes) -> bytes:
    """RC4 stream cipher (symmetric encrypt/decrypt). Marked legacy/insecure."""
    valid_bytes = {5, 7, 8, 10, 16, 20, 24, 32}
    if len(key) not in valid_bytes:
        raise ValueError(f"RC4 key length must be one of {sorted(valid_bytes)} bytes")
    enc = Cipher(_ARC4(key), mode=None).encryptor()
    return enc.update(data) + enc.finalize()


# ==================== BLOCK CIPHER MODE VISUALIZER ====================

def _make_png(width: int, height: int, rgb_bytes: bytes) -> bytes:
    """Encode raw RGB24 bytes into a valid PNG image using only zlib + struct."""
    raw_rows = b''.join(
        b'\x00' + rgb_bytes[y * width * 3:(y + 1) * width * 3]
        for y in range(height)
    )
    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xffffffff
        return struct.pack('>I', len(payload)) + tag + payload + struct.pack('>I', crc)

    ihdr = struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)
    return (
        b'\x89PNG\r\n\x1a\n'
        + chunk(b'IHDR', ihdr)
        + chunk(b'IDAT', zlib.compress(raw_rows, 6))
        + chunk(b'IEND', b'')
    )


def compare_block_modes_visual(width: int = 64, height: int = 64) -> Dict[str, Any]:
    """
    Generate a structured checkerboard/stripe pattern and encrypt its raw pixels
    with AES-256 in ECB, CBC, CTR, and GCM modes to demonstrate ECB pattern leakage.
    """
    pixels = bytearray()
    for y in range(height):
        for x in range(width):
            in_box = (16 <= x < 48) and (16 <= y < 48)
            stripe = ((x // 8 + y // 8) % 2 == 0)
            if in_box:
                pixels.extend((30, 144, 255) if stripe else (255, 255, 255))
            else:
                pixels.extend((20, 24, 38))

    raw = bytes(pixels)
    key = os.urandom(32)
    results = {'original_png_b64': base64.b64encode(_make_png(width, height, raw)).decode('ascii'), 'modes': {}}

    for mode_name in ('ECB', 'CBC', 'CTR', 'GCM'):
        enc = encrypt_aes_mode(raw, key, mode_name)
        ct_vis = enc['ciphertext'][:len(raw)]
        # Count repeated 16-byte blocks to quantify pattern leakage
        blocks = [ct_vis[i:i + 16] for i in range(0, len(ct_vis) - 15, 16)]
        unique_ratio = len(set(blocks)) / max(1, len(blocks))
        results['modes'][mode_name] = {
            'png_b64': base64.b64encode(_make_png(width, height, ct_vis)).decode('ascii'),
            'unique_block_ratio': round(unique_ratio, 4),
            'total_blocks': len(blocks),
            'unique_blocks': len(set(blocks)),
            'pattern_leaked': unique_ratio < 0.9,
        }
    return results


# ==================== ADDITIONAL CLASSICAL CIPHERS ====================

def caesar_cipher(text: str, shift: int = 3, decrypt: bool = False) -> str:
    s = (-shift if decrypt else shift) % 26
    out = []
    for ch in text:
        if 'A' <= ch <= 'Z':
            out.append(chr((ord(ch) - 65 + s) % 26 + 65))
        elif 'a' <= ch <= 'z':
            out.append(chr((ord(ch) - 97 + s) % 26 + 97))
        else:
            out.append(ch)
    return ''.join(out)


def atbash_cipher(text: str) -> str:
    out = []
    for ch in text:
        if 'A' <= ch <= 'Z':
            out.append(chr(90 - (ord(ch) - 65)))
        elif 'a' <= ch <= 'z':
            out.append(chr(122 - (ord(ch) - 97)))
        else:
            out.append(ch)
    return ''.join(out)


def affine_cipher(text: str, a: int = 5, b: int = 8, decrypt: bool = False) -> str:
    if math.gcd(a, 26) != 1:
        raise ValueError("Parameter 'a' must be coprime with 26 (e.g., 1,3,5,7,9,11,15,17,19,21,23,25)")
    a_inv = pow(a, -1, 26)
    out = []
    for ch in text:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            x = ord(ch) - base
            y = (a_inv * (x - b)) % 26 if decrypt else (a * x + b) % 26
            out.append(chr(base + y))
        else:
            out.append(ch)
    return ''.join(out)


def beaufort_cipher(text: str, key: str) -> str:
    """Beaufort cipher is reciprocal (encrypt == decrypt)."""
    k = [ord(c.upper()) - 65 for c in key if c.isalpha()]
    if not k:
        raise ValueError("Key must contain at least one letter")
    out = []
    idx = 0
    for ch in text:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            c_val = (k[idx % len(k)] - (ord(ch) - base)) % 26
            out.append(chr(base + c_val))
            idx += 1
        else:
            out.append(ch)
    return ''.join(out)


def autokey_cipher(text: str, key: str, decrypt: bool = False) -> str:
    k_stream = [ord(c.upper()) - 65 for c in key if c.isalpha()]
    if not k_stream:
        raise ValueError("Key must contain at least one letter")
    out = []
    idx = 0
    for ch in text:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            x = ord(ch) - base
            k = k_stream[idx]
            if decrypt:
                p = (x - k) % 26
                out.append(chr(base + p))
                k_stream.append(p)
            else:
                c = (x + k) % 26
                out.append(chr(base + c))
                k_stream.append(x)
            idx += 1
        else:
            out.append(ch)
    return ''.join(out)


def enigma_cipher(text: str, rotor_positions: Tuple[int, int, int] = (0, 0, 0), plugboard_pairs: str = '') -> str:
    """
    3-Rotor Enigma I simulator (Rotors I, II, III + Reflector B + Plugboard).
    Reciprocal: running the same settings on ciphertext recovers plaintext.
    """
    rotors = [
        'EKMFLGDQVZNTOWYHXUSPAIBRCJ',  # Rotor I
        'AJDKSIRUXBLHWTMCQGZNPYFVOE',  # Rotor II
        'BDFHJLCPRTXVZNYEIWGAKMUSQO',  # Rotor III
    ]
    notches = [16, 4, 21]  # Q, E, V
    reflector = 'YRUHQSLDPXNGOKMIEBFZCWVJAT'  # Reflector B

    plug = {}
    for pair in plugboard_pairs.upper().split():
        if len(pair) == 2 and pair.isalpha() and pair[0] != pair[1]:
            plug[pair[0]] = pair[1]
            plug[pair[1]] = pair[0]

    pos = list(p % 26 for p in rotor_positions)
    out = []
    for ch in text.upper():
        if not ('A' <= ch <= 'Z'):
            out.append(ch)
            continue

        # Step rotors (with double-stepping)
        if pos[1] == notches[1]:
            pos[1] = (pos[1] + 1) % 26
            pos[0] = (pos[0] + 1) % 26
        elif pos[2] == notches[2]:
            pos[1] = (pos[1] + 1) % 26
        pos[2] = (pos[2] + 1) % 26

        c = plug.get(ch, ch)
        sig = ord(c) - 65

        # Forward through rotors 2 -> 1 -> 0
        for r_idx in (2, 1, 0):
            shifted = (sig + pos[r_idx]) % 26
            mapped = ord(rotors[r_idx][shifted]) - 65
            sig = (mapped - pos[r_idx]) % 26

        # Reflector
        sig = ord(reflector[sig]) - 65

        # Backward through rotors 0 -> 1 -> 2
        for r_idx in (0, 1, 2):
            shifted = (sig + pos[r_idx]) % 26
            mapped = rotors[r_idx].index(chr(shifted + 65))
            sig = (mapped - pos[r_idx]) % 26

        c_out = plug.get(chr(sig + 65), chr(sig + 65))
        out.append(c_out)

    return ''.join(out)
