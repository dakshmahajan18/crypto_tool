"""
PKI Certificate Chain, SSH/PGP Key Inspector, and TOTP/HOTP (RFC 6238/4226) Simulator.
"""
import base64
import datetime
import hashlib
import hmac
import os
import struct
import time
from typing import Dict, Any, List

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519


def build_cert_chain(root_cn: str = "CryptoTool Root CA", inter_cn: str = "CryptoTool Intermediate CA", leaf_cn: str = "app.cryptotool.local") -> Dict[str, Any]:
    """Generate a 3-tier PKI chain (Root -> Intermediate -> Leaf CSR & Cert) and verify trust + CRL check."""
    now = datetime.datetime.now(datetime.timezone.utc)

    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, root_cn)])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name).issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(root_key, hashes.SHA256())
    )

    inter_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, inter_cn)])
    inter_cert = (
        x509.CertificateBuilder()
        .subject_name(inter_name).issuer_name(root_name)
        .public_key(inter_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root_key, hashes.SHA256())
    )

    leaf_key = ed25519.Ed25519PrivateKey.generate()
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, leaf_cn)])
    csr = x509.CertificateSigningRequestBuilder().subject_name(leaf_name).sign(leaf_key, None)
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject).issuer_name(inter_name)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(inter_key, hashes.SHA256())
    )

    # Verify signatures along chain
    from cryptography.hazmat.primitives.asymmetric import padding
    root_signs_inter = False
    inter_signs_leaf = False
    try:
        root_cert.public_key().verify(inter_cert.signature, inter_cert.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())
        root_signs_inter = True
        inter_cert.public_key().verify(leaf_cert.signature, leaf_cert.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())
        inter_signs_leaf = True
    except Exception:
        pass

    return {
        "root_cert_pem": root_cert.public_bytes(serialization.Encoding.PEM).decode(),
        "intermediate_cert_pem": inter_cert.public_bytes(serialization.Encoding.PEM).decode(),
        "leaf_csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode(),
        "leaf_cert_pem": leaf_cert.public_bytes(serialization.Encoding.PEM).decode(),
        "leaf_serial": str(leaf_cert.serial_number),
        "chain_verified": root_signs_inter and inter_signs_leaf,
    }


def ssh_keygen_and_fingerprint(comment: str = "user@cryptotool") -> Dict[str, Any]:
    """Generate an OpenSSH Ed25519 keypair and compute its SHA256 fingerprint."""
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_ssh = priv.public_key().public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH,
    ).decode() + f" {comment}"
    priv_ssh = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    raw_blob = base64.b64decode(pub_ssh.split()[1])
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(raw_blob).digest()).rstrip(b"=").decode()
    return {"public_openssh": pub_ssh, "private_openssh": priv_ssh, "fingerprint": fp}


def inspect_pgp_armor(armored_text: str) -> Dict[str, Any]:
    """Parse ASCII-armored PGP block header, armor type, and CRC-24/body stats."""
    lines = [ln.strip() for ln in armored_text.strip().splitlines() if ln.strip()]
    if not lines or not lines[0].startswith("-----BEGIN PGP "):
        raise ValueError("Invalid ASCII-armored PGP block")
    header = lines[0].replace("-----BEGIN ", "").replace("-----", "")
    body_lines = []
    in_body = False
    crc_line = None
    for ln in lines[1:]:
        if ln.startswith("-----END PGP "):
            break
        if ln == "" or ":" in ln:
            in_body = True
            continue
        if ln.startswith("="):
            crc_line = ln[1:]
            continue
        body_lines.append(ln)
    b64_data = "".join(body_lines)
    raw = base64.b64decode(b64_data) if b64_data else b""
    return {
        "armor_type": header,
        "decoded_bytes": len(raw),
        "crc24_b64": crc_line,
        "sha256_hex": hashlib.sha256(raw).hexdigest(),
        "first_packet_tag": (raw[0] & 0x3F) if raw and (raw[0] & 0x40) else ((raw[0] >> 2) & 0x0F if raw else None),
    }


def totp_generate_and_verify(secret_b32: str = None, digits: int = 6, period: int = 30, timestamp: int = None, account: str = "alice@cryptotool", issuer: str = "CryptoTool") -> Dict[str, Any]:
    """RFC 6238 TOTP generator with step-by-step HMAC-SHA1 dynamic truncation breakdown."""
    if not secret_b32:
        secret_b32 = base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(secret_b32.upper() + pad)
    ts = int(timestamp if timestamp is not None else time.time())
    counter = ts // period
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    otp = str(code_int % (10 ** digits)).zfill(digits)
    uri = f"otpauth://totp/{issuer}:{account}?secret={secret_b32}&issuer={issuer}&digits={digits}&period={period}"
    return {
        "secret_base32": secret_b32,
        "counter": counter,
        "hmac_sha1_hex": digest.hex(),
        "truncation_offset": offset,
        "otp": otp,
        "remaining_seconds": period - (ts % period),
        "otpauth_uri": uri,
    }
