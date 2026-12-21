"""
Steganography utilities:
1. Pure-Python PNG LSB (Least Significant Bit) steganography (RGB24/RGBA32)
2. Zero-width Unicode text steganography
"""
import struct
import zlib
from typing import Tuple


_MAGIC = b'CTST'  # 4-byte steganography header


def _parse_png(png_bytes: bytes) -> Tuple[int, int, int, bytearray]:
    """Parse an uncompressed/zlib PNG (color type 2=RGB or 6=RGBA, bit depth 8) into raw pixels."""
    if png_bytes[:8] != b'\x89PNG\r\n\x1a\n':
        raise ValueError("Invalid PNG signature")
    pos = 8
    width = height = color_type = 0
    idat = bytearray()
    while pos < len(png_bytes):
        length = struct.unpack('>I', png_bytes[pos:pos + 4])[0]
        ctype = png_bytes[pos + 4:pos + 8]
        data = png_bytes[pos + 8:pos + 8 + length]
        pos += 12 + length
        if ctype == b'IHDR':
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack('>IIBBBBB', data)
            if bit_depth != 8 or color_type not in (2, 6) or interlace != 0:
                raise ValueError("Only 8-bit non-interlaced RGB/RGBA PNGs are supported")
        elif ctype == b'IDAT':
            idat.extend(data)
        elif ctype == b'IEND':
            break

    bpp = 3 if color_type == 2 else 4
    raw = zlib.decompress(bytes(idat))
    stride = width * bpp
    pixels = bytearray(width * height * bpp)

    # Reconstruct scanlines (handle PNG filter types 0..4)
    in_pos = 0
    for y in range(height):
        filt = raw[in_pos]
        in_pos += 1
        row_start = y * stride
        for x in range(stride):
            val = raw[in_pos + x]
            a = pixels[row_start + x - bpp] if x >= bpp else 0
            b = pixels[row_start - stride + x] if y > 0 else 0
            c = pixels[row_start - stride + x - bpp] if (y > 0 and x >= bpp) else 0
            if filt == 0:
                recon = val
            elif filt == 1:
                recon = (val + a) & 0xff
            elif filt == 2:
                recon = (val + b) & 0xff
            elif filt == 3:
                recon = (val + ((a + b) >> 1)) & 0xff
            elif filt == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                recon = (val + pr) & 0xff
            else:
                raise ValueError(f"Unsupported PNG filter: {filt}")
            pixels[row_start + x] = recon
        in_pos += stride
    return width, height, color_type, pixels


def _build_png(width: int, height: int, color_type: int, pixels: bytearray) -> bytes:
    bpp = 3 if color_type == 2 else 4
    stride = width * bpp
    raw_rows = b''.join(b'\x00' + bytes(pixels[y * stride:(y + 1) * stride]) for y in range(height))

    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xffffffff
        return struct.pack('>I', len(payload)) + tag + payload + struct.pack('>I', crc)

    ihdr = struct.pack('>IIBBBBB', width, height, 8, color_type, 0, 0, 0)
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', zlib.compress(raw_rows, 6)) + chunk(b'IEND', b'')


def create_sample_png(width: int = 96, height: int = 96) -> bytes:
    """Create a clean gradient PNG image for in-browser steganography testing."""
    pixels = bytearray()
    for y in range(height):
        for x in range(width):
            pixels.extend((int(255 * x / width), int(255 * y / height), 180))
    return _build_png(width, height, 2, pixels)


def hide_in_png(png_bytes: bytes, secret_data: bytes) -> bytes:
    """Embed secret bytes into the LSBs of a PNG image."""
    width, height, color_type, pixels = _parse_png(png_bytes)
    payload = _MAGIC + struct.pack('>I', len(secret_data)) + secret_data
    bits = []
    for byte in payload:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)

    if len(bits) > len(pixels):
        max_bytes = (len(pixels) // 8) - 8
        raise ValueError(f"Secret too large for this image (max {max_bytes} bytes)")

    for idx, bit in enumerate(bits):
        pixels[idx] = (pixels[idx] & 0xFE) | bit

    return _build_png(width, height, color_type, pixels)


def extract_from_png(png_bytes: bytes) -> bytes:
    """Extract hidden bytes from a PNG image's LSBs."""
    _, _, _, pixels = _parse_png(png_bytes)

    def read_bytes(start_bit: int, count: int) -> bytes:
        out = bytearray()
        for b_idx in range(count):
            val = 0
            for bit_i in range(8):
                val = (val << 1) | (pixels[start_bit + b_idx * 8 + bit_i] & 1)
            out.append(val)
        return bytes(out)

    header = read_bytes(0, 8)
    if header[:4] != _MAGIC:
        raise ValueError("No hidden Crypto Tool payload found in this PNG")
    length = struct.unpack('>I', header[4:8])[0]
    if length * 8 + 64 > len(pixels):
        raise ValueError("Corrupted steganography length header")
    return read_bytes(64, length)


# ==================== ZERO-WIDTH TEXT STEGANOGRAPHY ====================

_ZW_ZERO = '\u200b'  # Zero-width space
_ZW_ONE = '\u200c'   # Zero-width non-joiner
_ZW_SEP = '\u200d'   # Zero-width joiner


def hide_in_text(cover_text: str, secret: str) -> str:
    """Hide a secret string inside cover_text using zero-width Unicode characters."""
    if not cover_text:
        raise ValueError("Cover text cannot be empty")
    secret_bytes = secret.encode('utf-8')
    encoded_bits = ''.join(
        _ZW_ONE if ((b >> i) & 1) else _ZW_ZERO
        for b in secret_bytes
        for i in range(7, -1, -1)
    )
    return cover_text[0] + _ZW_SEP + encoded_bits + _ZW_SEP + cover_text[1:]


def extract_from_text(stego_text: str) -> str:
    """Extract a hidden secret string from zero-width Unicode characters."""
    parts = stego_text.split(_ZW_SEP)
    if len(parts) < 3:
        raise ValueError("No zero-width hidden message found")
    bits = [1 if ch == _ZW_ONE else 0 for ch in parts[1] if ch in (_ZW_ZERO, _ZW_ONE)]
    if len(bits) % 8 != 0:
        raise ValueError("Corrupted zero-width bit stream")
    raw = bytearray()
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i:i + 8]:
            val = (val << 1) | b
        raw.append(val)
    return raw.decode('utf-8')
