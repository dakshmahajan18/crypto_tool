"""Unified Platform Tools: CTF Scoreboard, Timestamping, Media Sanitizers, Course, Room Relay, Sync, PCAP & Dev Utils."""
import base64
import hashlib
import io
import json
import math
import os
import re
import socket
import sqlite3
import ssl
import struct
import tempfile
import time
import wave
import zipfile
from typing import Dict, Any, List

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from utils import ctf_lab


DB_PATH = os.path.join(tempfile.gettempdir(), ".ctool_scoreboard.db")


# ==================== 1. MULTI-USER CTF SCOREBOARD (SQLITE) ====================

def _init_db(db_path: str = DB_PATH):
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS scores (username TEXT, challenge_id TEXT, points INTEGER, ts REAL, PRIMARY KEY (username, challenge_id))"
        )


def submit_ctf_score(username: str, challenge_id: str, answer: str, db_path: str = DB_PATH) -> Dict[str, Any]:
    _init_db(db_path)
    res = ctf_lab.check_challenge_answer(challenge_id, answer)
    if res["correct"]:
        with sqlite3.connect(db_path) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO scores (username, challenge_id, points, ts) VALUES (?, ?, ?, ?)",
                (username, challenge_id, res["points"], time.time()),
            )
    return res


def get_leaderboard(db_path: str = DB_PATH) -> List[Dict[str, Any]]:
    _init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT username, SUM(points) as total, COUNT(*) as solved FROM scores GROUP BY username ORDER BY total DESC"
        ).fetchall()
    return [{"username": r[0], "total_points": r[1], "solved": r[2]} for r in rows]


# ==================== 2. RFC 3161 CRYPTOGRAPHIC TIMESTAMPING ====================

_TSA_PRIV = ed25519.Ed25519PrivateKey.generate()


def rfc3161_timestamp(data: bytes) -> Dict[str, Any]:
    imprint = hashlib.sha256(data).hexdigest()
    ts = int(time.time())
    tst_info = f"TSTv1|sha256:{imprint}|ts:{ts}".encode("utf-8")
    sig = _TSA_PRIV.sign(tst_info)
    _TSA_PRIV.public_key().verify(sig, tst_info)
    return {
        "imprint_sha256": imprint,
        "timestamp_utc": ts,
        "tst_info": tst_info.decode("utf-8"),
        "tsa_signature_b64": base64.b64encode(sig).decode("ascii"),
        "verified": True,
    }


# ==================== 3. GIF STEGO, PDF METADATA SANITIZER & SHREDDER ====================

def gif_comment_stego_hide(gif_bytes: bytes, secret: bytes) -> bytes:
    """Embed a secret payload inside a GIF89a Comment Extension block (0x21 0xFE)."""
    if not (gif_bytes.startswith(b"GIF87a") or gif_bytes.startswith(b"GIF89a")):
        raise ValueError("Invalid GIF header")
    if not gif_bytes.endswith(b"\x3b"):
        raise ValueError("Missing GIF trailer")
    chunks = [secret[i:i + 255] for i in range(0, len(secret), 255)]
    ext = bytearray(b"\x21\xfe")
    for ch in chunks:
        ext.append(len(ch))
        ext.extend(ch)
    ext.append(0x00)
    return gif_bytes[:-1] + bytes(ext) + b"\x3b"


def gif_comment_stego_extract(gif_bytes: bytes) -> bytes:
    idx = gif_bytes.find(b"\x21\xfe")
    if idx == -1:
        raise ValueError("No GIF comment stego block found")
    pos = idx + 2
    out = bytearray()
    while pos < len(gif_bytes):
        sz = gif_bytes[pos]
        pos += 1
        if sz == 0:
            break
        out.extend(gif_bytes[pos:pos + sz])
        pos += sz
    return bytes(out)


def sanitize_pdf_metadata(pdf_bytes: bytes) -> Dict[str, Any]:
    """Strip /Author, /Creator, /Producer, /Title metadata fields from PDF bytes."""
    text = pdf_bytes.decode("latin-1")
    removed = []
    for tag in ("Author", "Creator", "Producer", "Title", "Subject"):
        pat = re.compile(rf"/{tag}\s*\([^)]*\)")
        if pat.search(text):
            removed.append(tag)
            text = pat.sub(f"/{tag} ()", text)
    return {"removed_fields": removed, "sanitized_bytes": text.encode("latin-1")}


def secure_shred_file(path: str, passes: int = 3) -> Dict[str, Any]:
    """3-pass DoD 5220.22-M style file overwrite before unlinking."""
    size = os.path.getsize(path)
    with open(path, "r+b") as f:
        for p in range(passes):
            f.seek(0)
            if p == 0:
                f.write(b"\x00" * size)
            elif p == 1:
                f.write(b"\xff" * size)
            else:
                f.write(os.urandom(size))
            f.flush()
            os.fsync(f.fileno())
    os.unlink(path)
    return {"shredded": True, "bytes_wiped": size, "passes": passes}


# ==================== 4. "SPOT THE BUG" CODE REVIEW LAB ====================

BUG_CHALLENGES = [
    {
        "id": "bug-ecb",
        "title": "Deterministic Block Mode",
        "vulnerable_code": "cipher = Cipher(algorithms.AES(key), modes.ECB())",
        "question": "Why is this vulnerable and what mode should replace it?",
        "expected_keywords": ["GCM", "PATTERN"],
    },
    {
        "id": "bug-timing",
        "title": "Token Comparison Leak",
        "vulnerable_code": "if user_hmac == expected_hmac: grant_access()",
        "question": "What function should replace `==` to prevent timing attacks?",
        "expected_keywords": ["COMPARE_DIGEST"],
    },
    {
        "id": "bug-prng",
        "title": "Predictable Key Generation",
        "vulnerable_code": "key = bytes(random.randint(0, 255) for _ in range(32))",
        "question": "Which Python module/function should be used instead of `random`?",
        "expected_keywords": ["SECRETS", "URANDOM"],
    },
]


def check_bug_fix(bug_id: str, explanation_or_fix: str) -> Dict[str, Any]:
    for b in BUG_CHALLENGES:
        if b["id"] == bug_id:
            upper = explanation_or_fix.upper()
            matched = any(kw in upper for kw in b["expected_keywords"])
            return {"bug_id": bug_id, "passed": matched, "expected_hint": b["expected_keywords"][0]}
    raise ValueError(f"Unknown bug ID: {bug_id}")


# ==================== 1. INTERACTIVE CRYPTOGRAPHY COURSE ====================

COURSE_MODULES = [
    {
        "id": "mod-1-sym",
        "title": "1. Symmetric Encryption & AEAD",
        "lesson": "AES-256-GCM provides both confidentiality and integrity using a 96-bit nonce and 128-bit auth tag.",
        "quiz_question": "Which property is broken if you reuse an AES-GCM nonce with the same key?",
        "answer_keyword": "CONFIDENTIALITY",
    },
    {
        "id": "mod-2-asym",
        "title": "2. Asymmetric Keys & Signatures",
        "lesson": "Ed25519 and ECDSA sign hashes of messages; deterministic nonces (RFC 6979) prevent private key leakage.",
        "quiz_question": "Which RFC specifies deterministic ECDSA nonces?",
        "answer_keyword": "6979",
    },
    {
        "id": "mod-3-pqc",
        "title": "3. Post-Quantum & Zero-Knowledge",
        "lesson": "ML-KEM (Kyber) and ML-DSA (Dilithium) resist Shor's algorithm on quantum computers.",
        "quiz_question": "Which quantum algorithm breaks classical RSA and ECC?",
        "answer_keyword": "SHOR",
    },
]


def grade_course_quiz(module_id: str, answer: str) -> Dict[str, Any]:
    for m in COURSE_MODULES:
        if m["id"] == module_id:
            ok = m["answer_keyword"] in answer.upper()
            return {"module_id": module_id, "passed": ok, "badge": f"Badge:{module_id}" if ok else None}
    raise ValueError(f"Unknown module: {module_id}")


# ==================== 2. MULTI-PARTY ROOM RELAY ====================

_ROOMS: Dict[str, List[Dict[str, Any]]] = {}


def room_post(room_id: str, actor: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    msgs = _ROOMS.setdefault(room_id, [])
    entry = {"seq": len(msgs) + 1, "actor": actor, "payload": payload, "ts": time.time()}
    msgs.append(entry)
    return {"room_id": room_id, "messages": msgs[-50:]}


def room_get(room_id: str) -> Dict[str, Any]:
    return {"room_id": room_id, "messages": _ROOMS.get(room_id, [])[-50:]}


# ==================== 3. ENCRYPTED FOLDER SYNC ====================

def encrypt_folder_sync(src_dir: str, dst_dir: str, master_key: bytes = None) -> Dict[str, Any]:
    """Encrypt all files in src_dir into dst_dir with per-file random keys wrapped by master_key."""
    master_key = master_key or os.urandom(32)
    os.makedirs(dst_dir, exist_ok=True)
    manifest = []
    wrap_aes = AESGCM(master_key)

    for root, _, files in os.walk(src_dir):
        for fname in files:
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, src_dir)
            with open(full, "rb") as f:
                data = f.read()
            file_key = os.urandom(32)
            fn_nonce = os.urandom(12)
            ct = AESGCM(file_key).encrypt(fn_nonce, data, rel.encode("utf-8"))
            w_nonce = os.urandom(12)
            wrapped_key = wrap_aes.encrypt(w_nonce, file_key, None)
            blob_id = hashlib.sha256(ct).hexdigest()[:24] + ".ctsync"
            with open(os.path.join(dst_dir, blob_id), "wb") as out:
                out.write(fn_nonce + ct)
            manifest.append({
                "blob_id": blob_id,
                "enc_name_b64": base64.b64encode(wrap_aes.encrypt(b"\x00" * 12, rel.encode("utf-8"), None)).decode("ascii"),
                "w_nonce_hex": w_nonce.hex(),
                "wrapped_key_hex": wrapped_key.hex(),
            })

    with open(os.path.join(dst_dir, "manifest.json"), "w", encoding="utf-8") as mf:
        json.dump(manifest, mf, indent=2)
    return {"files_synced": len(manifest), "master_key_hex": master_key.hex(), "manifest_entries": len(manifest)}


def decrypt_folder_sync(src_dir: str, dst_dir: str, master_key: bytes) -> Dict[str, Any]:
    os.makedirs(dst_dir, exist_ok=True)
    wrap_aes = AESGCM(master_key)
    with open(os.path.join(src_dir, "manifest.json"), "r", encoding="utf-8") as mf:
        manifest = json.load(mf)
    restored = 0
    for item in manifest:
        rel = wrap_aes.decrypt(b"\x00" * 12, base64.b64decode(item["enc_name_b64"]), None).decode("utf-8")
        file_key = wrap_aes.decrypt(bytes.fromhex(item["w_nonce_hex"]), bytes.fromhex(item["wrapped_key_hex"]), None)
        with open(os.path.join(src_dir, item["blob_id"]), "rb") as bf:
            raw = bf.read()
        pt = AESGCM(file_key).decrypt(raw[:12], raw[12:], rel.encode("utf-8"))
        out_path = os.path.join(dst_dir, rel)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "wb") as out:
            out.write(pt)
        restored += 1
    return {"files_restored": restored}


# ==================== 4. PCAP PARSER & LIVE TLS INSPECTOR ====================

def parse_pcap_summary(pcap_bytes: bytes) -> Dict[str, Any]:
    """Parse libpcap global header (24 bytes) and count captured packets + TLS ClientHello markers."""
    if len(pcap_bytes) < 24:
        raise ValueError("File too small for PCAP header")
    magic = pcap_bytes[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        endian = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
    else:
        raise ValueError("Unsupported PCAP magic bytes")
    ver_maj, ver_min, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", pcap_bytes[4:24])
    pos = 24
    pkt_count = 0
    tls_handshakes = 0
    while pos + 16 <= len(pcap_bytes):
        _, _, incl_len, _ = struct.unpack(endian + "IIII", pcap_bytes[pos:pos + 16])
        pos += 16
        pkt_data = pcap_bytes[pos:pos + incl_len]
        if b"\x16\x03\x01" in pkt_data or b"\x16\x03\x03" in pkt_data:
            tls_handshakes += 1
        pos += incl_len
        pkt_count += 1
    return {"pcap_version": f"{ver_maj}.{ver_min}", "snaplen": snaplen, "linktype": linktype, "packets": pkt_count, "tls_handshake_packets": tls_handshakes}


def inspect_tls_host(host: str, port: int = 443, timeout: float = 3.0) -> Dict[str, Any]:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return {"host": host, "tls_version": ssock.version(), "cipher": ssock.cipher(), "cert_subject": ssock.getpeercert().get("subject")}


# ==================== 5. OFFICE SANITIZER, SPECTROGRAM STEGO, HOMOGLYPHS, SPLIT ARCHIVE ====================

def sanitize_docx_xml(docx_bytes: bytes) -> Dict[str, Any]:
    """Strip docProps/core.xml creator/lastModifiedBy metadata from a .docx/.xlsx/.pptx ZIP."""
    in_buf = io.BytesIO(docx_bytes)
    out_buf = io.BytesIO()
    sanitized = False
    with zipfile.ZipFile(in_buf, "r") as zin, zipfile.ZipFile(out_buf, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "docProps/core.xml":
                text = data.decode("utf-8", errors="replace")
                text = re.sub(r"<dc:creator>.*?</dc:creator>", "<dc:creator></dc:creator>", text)
                text = re.sub(r"<cp:lastModifiedBy>.*?</cp:lastModifiedBy>", "<cp:lastModifiedBy></cp:lastModifiedBy>", text)
                data = text.encode("utf-8")
                sanitized = True
            zout.writestr(item, data)
    return {"sanitized_core_xml": sanitized, "cleaned_docx_bytes": out_buf.getvalue()}


def spectrogram_encode_wav(text: str, sample_rate: int = 8000) -> bytes:
    """Encode ASCII text as distinct frequency tones per character in a WAV spectrogram."""
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1); wf.setsampwidth(2); wf.setframerate(sample_rate)
        frames = bytearray()
        dur_samples = int(0.05 * sample_rate)
        for ch in text:
            freq = 400 + (ord(ch) % 96) * 25
            for i in range(dur_samples):
                val = int(12000 * math.sin(2 * math.pi * freq * i / sample_rate))
                frames.extend(struct.pack("<h", val))
        wf.writeframes(bytes(frames))
    return buf.getvalue()


_CONFUSABLES = {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C"}


def detect_homoglyphs(text: str) -> Dict[str, Any]:
    hits = []
    for idx, ch in enumerate(text):
        if ch in _CONFUSABLES:
            hits.append({"index": idx, "char": ch, "codepoint": f"U+{ord(ch):04X}", "looks_like": _CONFUSABLES[ch]})
    return {"suspicious": len(hits) > 0, "homoglyphs_found": hits}


def split_archive(data: bytes, part_size: int = 1024) -> Dict[str, Any]:
    parts = [base64.b64encode(data[i:i + part_size]).decode("ascii") for i in range(0, max(1, len(data)), part_size)]
    return {"part_count": len(parts), "sha256": hashlib.sha256(data).hexdigest(), "parts_b64": parts}


def join_archive(parts_b64: List[str], expected_sha256: str) -> bytes:
    joined = b"".join(base64.b64decode(p) for p in parts_b64)
    if hashlib.sha256(joined).hexdigest() != expected_sha256:
        raise ValueError("Archive checksum mismatch")
    return joined


# ==================== 6. GF(2^8), BIT DIFF, RFC 9421, SHELL COMPLETION ====================

def gf256_calc(a: int, b: int) -> Dict[str, Any]:
    """Perform AES GF(2^8) addition, multiplication (mod x^8+x^4+x^3+x+1), and inverse of a."""
    a &= 0xFF; b &= 0xFF
    add_res = a ^ b

    def mul(x: int, y: int) -> int:
        p = 0
        for _ in range(8):
            if y & 1:
                p ^= x
            hi = x & 0x80
            x = (x << 1) & 0xFF
            if hi:
                x ^= 0x1B
            y >>= 1
        return p

    mul_res = mul(a, b)
    inv_a = 0
    if a != 0:
        for cand in range(1, 256):
            if mul(a, cand) == 1:
                inv_a = cand
                break
    return {"a_hex": f"0x{a:02x}", "b_hex": f"0x{b:02x}", "add_hex": f"0x{add_res:02x}", "mul_hex": f"0x{mul_res:02x}", "inv_a_hex": f"0x{inv_a:02x}"}


def bit_diff_viewer(hex1: str, hex2: str) -> Dict[str, Any]:
    b1, b2 = bytes.fromhex(hex1), bytes.fromhex(hex2)
    n = min(len(b1), len(b2))
    diff_bits = sum(bin(b1[i] ^ b2[i]).count("1") for i in range(n))
    total_bits = n * 8 or 1
    return {"bytes_compared": n, "differing_bits": diff_bits, "total_bits": total_bits, "percent_diff": round(diff_bits / total_bits * 100, 2)}


def rfc9421_sign_request(method: str = "POST", authority: str = "api.cryptotool.local", path: str = "/api/v6/sign") -> Dict[str, Any]:
    priv = ed25519.Ed25519PrivateKey.generate()
    sig_base = f'"@method": {method}\n"@authority": {authority}\n"@path": {path}\n"@signature-params": ("@method" "@authority" "@path");alg="ed25519"'
    sig = priv.sign(sig_base.encode("utf-8"))
    priv.public_key().verify(sig, sig_base.encode("utf-8"))
    return {
        "signature_input": 'sig1=("@method" "@authority" "@path");alg="ed25519"',
        "signature": f'sig1=:{base64.b64encode(sig).decode("ascii")}:',
        "signature_base": sig_base,
        "verified": True,
    }


def generate_shell_completion(shell: str = "bash") -> str:
    cmds = "hash encrypt decrypt keygen sign verify sss totp pipeline attack stego identify crack benchmark server sync completion"
    if shell == "zsh":
        return f"#compdef ctool\n_arguments '1: :({cmds})'\n"
    return f"complete -W \"{cmds}\" ctool\n"
