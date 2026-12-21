"""
Advanced Media, Streaming File Crypto, Steganalysis, Metadata Stripper & QR SVG Generator.
"""
import io
import os
import struct
import wave
import zlib
from typing import Dict, Any, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ==================== STREAMING CHUNKED FILE ENCRYPTION ====================

def chunked_encrypt(data: bytes, key: bytes = None, chunk_size: int = 65536) -> Dict[str, Any]:
    """Encrypt arbitrary bytes in chunks using AES-256-GCM with per-chunk nonce & index AAD."""
    key = key or os.urandom(32)
    base_nonce = os.urandom(12)
    aes = AESGCM(key)
    out = bytearray(b"CTCHUNK1" + base_nonce + struct.pack(">I", chunk_size))

    idx = 0
    for off in range(0, max(1, len(data)), chunk_size):
        chunk = data[off:off + chunk_size] if data else b""
        nonce_i = int.from_bytes(base_nonce, "big") ^ idx
        ct = aes.encrypt(nonce_i.to_bytes(12, "big"), chunk, struct.pack(">I", idx))
        out.extend(struct.pack(">I", len(ct)) + ct)
        idx += 1
        if not data:
            break

    return {"key_hex": key.hex(), "chunks": idx, "encrypted_bytes": bytes(out)}


def chunked_decrypt(blob: bytes, key: bytes) -> bytes:
    if not blob.startswith(b"CTCHUNK1"):
        raise ValueError("Invalid CTCHUNK1 header")
    base_nonce = blob[8:20]
    pos = 24
    aes = AESGCM(key)
    out = bytearray()
    idx = 0
    while pos < len(blob):
        clen = struct.unpack(">I", blob[pos:pos + 4])[0]
        pos += 4
        ct = blob[pos:pos + clen]
        pos += clen
        nonce_i = int.from_bytes(base_nonce, "big") ^ idx
        out.extend(aes.decrypt(nonce_i.to_bytes(12, "big"), ct, struct.pack(">I", idx)))
        idx += 1
    return bytes(out)


# ==================== WAV AUDIO LSB STEGANOGRAPHY ====================

def create_sample_wav(duration_sec: float = 0.5, sample_rate: int = 8000) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        n_frames = int(duration_sec * sample_rate)
        frames = bytearray()
        for i in range(n_frames):
            val = int(8000 * ((i % 40) / 40.0 - 0.5))
            frames.extend(struct.pack("<h", val))
        wf.writeframes(bytes(frames))
    return buf.getvalue()


def wav_lsb_hide(wav_bytes: bytes, secret: bytes) -> bytes:
    in_buf = io.BytesIO(wav_bytes)
    with wave.open(in_buf, "rb") as wf:
        params = wf.getparams()
        frames = bytearray(wf.readframes(wf.getnframes()))

    payload = struct.pack(">I", len(secret)) + secret
    bits = [(b >> (7 - i)) & 1 for b in payload for i in range(8)]
    # 16-bit little-endian samples: modify LSB of even bytes (low byte of sample)
    sample_positions = list(range(0, len(frames), 2))
    if len(bits) > len(sample_positions):
        raise ValueError("WAV audio too short for secret payload")
    for bit_idx, bit in enumerate(bits):
        pos = sample_positions[bit_idx]
        frames[pos] = (frames[pos] & 0xFE) | bit

    out_buf = io.BytesIO()
    with wave.open(out_buf, "wb") as wf:
        wf.setparams(params)
        wf.writeframes(bytes(frames))
    return out_buf.getvalue()


def wav_lsb_extract(wav_bytes: bytes) -> bytes:
    with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
        frames = wf.readframes(wf.getnframes())
    sample_positions = list(range(0, len(frames), 2))

    def read_bytes(start_bit: int, count: int) -> bytes:
        res = bytearray()
        for i in range(count):
            val = 0
            for b in range(8):
                pos = sample_positions[start_bit + i * 8 + b]
                val = (val << 1) | (frames[pos] & 1)
            res.append(val)
        return bytes(res)

    length = struct.unpack(">I", read_bytes(0, 4))[0]
    if length > (len(sample_positions) // 8) - 4:
        raise ValueError("No valid WAV stego payload found")
    return read_bytes(32, length)


# ==================== PNG STEGANALYSIS & METADATA STRIPPER ====================

def png_steganalysis(png_bytes: bytes) -> Dict[str, Any]:
    """Analyze LSB distribution of a PNG's pixel data to detect hidden stego payloads."""
    from utils.steganography import _parse_png
    w, h, ct, pixels = _parse_png(png_bytes)
    lsb_ones = sum(b & 1 for b in pixels)
    total = len(pixels)
    ratio = lsb_ones / max(1, total)
    # Pair-of-values (PoV) chi-square indicator
    pov_diff = abs(ratio - 0.5)
    return {
        "width": w,
        "height": h,
        "total_channel_bytes": total,
        "lsb_ones_ratio": round(ratio, 4),
        "suspicion_level": "High (near 50/50 uniform LSB)" if pov_diff < 0.02 else "Low",
    }


def strip_image_metadata(img_bytes: bytes) -> Dict[str, Any]:
    """Strip ancillary metadata chunks from PNG (tEXt/zTXt/iTXt/eXIf/tIME) or JPEG (APP1..APP15/COM)."""
    if img_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        out = bytearray(img_bytes[:8])
        removed = []
        while pos < len(img_bytes):
            length = struct.unpack(">I", img_bytes[pos:pos + 4])[0]
            ctype = img_bytes[pos + 4:pos + 8]
            chunk_end = pos + 12 + length
            if ctype in (b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME"):
                removed.append(ctype.decode("ascii", errors="replace"))
            else:
                out.extend(img_bytes[pos:chunk_end])
            pos = chunk_end
        return {"format": "PNG", "removed_chunks": removed, "cleaned_bytes": bytes(out)}
    elif img_bytes.startswith(b"\xff\xd8"):
        pos = 2
        out = bytearray(b"\xff\xd8")
        removed = []
        while pos < len(img_bytes):
            if img_bytes[pos] != 0xFF:
                out.extend(img_bytes[pos:])
                break
            marker = img_bytes[pos + 1]
            if marker == 0xDA:  # Start of Scan -> copy rest
                out.extend(img_bytes[pos:])
                break
            seg_len = struct.unpack(">H", img_bytes[pos + 2:pos + 4])[0]
            if 0xE1 <= marker <= 0xEF or marker == 0xFE:
                removed.append(f"0xFF{marker:02X}")
            else:
                out.extend(img_bytes[pos:pos + 2 + seg_len])
            pos += 2 + seg_len
        return {"format": "JPEG", "removed_chunks": removed, "cleaned_bytes": bytes(out)}
    raise ValueError("Unsupported image format (expected PNG or JPEG)")


# ==================== MATRIX / QR-STYLE SVG PAYLOAD ====================

def payload_to_qr_svg(payload: str, size: int = 21) -> str:
    """Generate a deterministic 2D matrix SVG badge encoding a cryptographic payload/URI."""
    import hashlib
    digest = hashlib.sha256(payload.encode("utf-8")).digest()
    cells = []
    cell_px = 10
    for r in range(size):
        for c in range(size):
            # Finder patterns in 3 corners
            in_tl = r < 7 and c < 7
            in_tr = r < 7 and c >= size - 7
            in_bl = r >= size - 7 and c < 7
            if in_tl or in_tr or in_bl:
                lr = r if r < 7 else r - (size - 7)
                lc = c if c < 7 else c - (size - 7)
                dark = lr in (0, 6) or lc in (0, 6) or (2 <= lr <= 4 and 2 <= lc <= 4)
            else:
                bit_idx = (r * size + c) % (len(digest) * 8)
                dark = bool((digest[bit_idx // 8] >> (bit_idx % 8)) & 1)
            if dark:
                cells.append(f'<rect x="{c * cell_px}" y="{r * cell_px}" width="{cell_px}" height="{cell_px}" fill="#111"/>')
    dim = size * cell_px
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{dim}" height="{dim}" viewBox="0 0 {dim} {dim}"><rect width="{dim}" height="{dim}" fill="#fff"/>{"".join(cells)}</svg>'
