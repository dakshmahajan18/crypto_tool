"""
CyberChef-style Visual Crypto Pipeline / Recipe Engine.
"""
import base64
import hashlib
import hmac
import os
import urllib.parse
import zlib
from typing import Dict, Any, List

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from algorithms import modes_and_ciphers


def run_pipeline(input_text: str, steps: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Execute a sequence of crypto/encoding operations, returning all intermediate outputs."""
    data: bytes = input_text.encode("utf-8")
    trace = []

    for idx, step in enumerate(steps):
        op = step.get("op", "").lower()
        params = step.get("params", {}) or {}

        if op == "base64_encode":
            data = base64.b64encode(data)
        elif op == "base64_decode":
            data = base64.b64decode(data.decode("ascii"))
        elif op == "hex_encode":
            data = data.hex().encode("ascii")
        elif op == "hex_decode":
            data = bytes.fromhex(data.decode("ascii").strip())
        elif op == "url_encode":
            data = urllib.parse.quote(data.decode("utf-8", errors="replace")).encode("ascii")
        elif op == "url_decode":
            data = urllib.parse.unquote(data.decode("ascii")).encode("utf-8")
        elif op == "xor":
            key_str = params.get("key", "K")
            kb = key_str.encode("utf-8") or b"\x00"
            data = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(data))
        elif op == "caesar":
            shift = int(params.get("shift", 3))
            decrypt = bool(params.get("decrypt", False))
            data = modes_and_ciphers.caesar_cipher(data.decode("utf-8", errors="replace"), shift, decrypt).encode("utf-8")
        elif op == "rot13":
            data = modes_and_ciphers.caesar_cipher(data.decode("utf-8", errors="replace"), 13).encode("utf-8")
        elif op == "atbash":
            data = modes_and_ciphers.atbash_cipher(data.decode("utf-8", errors="replace")).encode("utf-8")
        elif op == "hash":
            algo = params.get("algorithm", "sha256").lower()
            h = hashlib.new(algo, data).hexdigest()
            data = h.encode("ascii")
        elif op == "hmac":
            key = params.get("key", "secret").encode("utf-8")
            algo = params.get("algorithm", "sha256").lower()
            data = hmac.new(key, data, algo).hexdigest().encode("ascii")
        elif op == "aes_gcm_encrypt":
            key_hex = params.get("key_hex")
            key = bytes.fromhex(key_hex) if key_hex else os.urandom(32)
            nonce = os.urandom(12)
            ct = AESGCM(key).encrypt(nonce, data, None)
            data = (nonce + ct).hex().encode("ascii")
        elif op == "zlib_compress":
            data = zlib.compress(data)
        elif op == "zlib_decompress":
            data = zlib.decompress(data)
        elif op == "reverse":
            data = data[::-1]
        else:
            raise ValueError(f"Unknown pipeline operation: {op}")

        trace.append({
            "step": idx + 1,
            "op": op,
            "output_preview": data.decode("utf-8", errors="replace")[:200],
            "output_hex": data.hex()[:120],
            "byte_length": len(data),
        })

    return {
        "final_text": data.decode("utf-8", errors="replace"),
        "final_hex": data.hex(),
        "steps_executed": len(trace),
        "trace": trace,
    }
