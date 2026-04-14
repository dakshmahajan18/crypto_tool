import os
import base64
from typing import Optional

def generate_aes_key(key_size: int = 32) -> bytes:
    """Generate a random AES key of specified size in bytes."""
    return os.urandom(key_size)

def generate_iv(block_size: int = 16) -> bytes:
    """Generate a random initialization vector of specified size in bytes."""
    return os.urandom(block_size)

def to_base64(data: bytes) -> str:
    """Convert bytes to base64 encoded string."""
    return base64.b64encode(data).decode()
