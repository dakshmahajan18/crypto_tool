"""
Digital Signatures (Ed25519, ECDSA, RSA-PSS), Key Exchange (X25519, ECDH),
JWT signing/verification, and X.509 certificate inspection.
"""
import base64
import datetime
import hashlib
import hmac
import json
from typing import Dict, Any, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.x509.oid import NameOID


def generate_signing_keypair(algorithm: str = 'ed25519') -> Dict[str, str]:
    """Generate a public/private keypair for Ed25519, ECDSA (P-256), or RSA-PSS."""
    algo = algorithm.lower()
    if algo == 'ed25519':
        priv = ed25519.Ed25519PrivateKey.generate()
    elif algo == 'ecdsa':
        priv = ec.generate_private_key(ec.SECP256R1())
    elif algo in ('rsa', 'rsa-pss'):
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        raise ValueError(f"Unsupported signature algorithm: {algorithm}")

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode('ascii')
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode('ascii')

    return {'algorithm': algo, 'private_key_pem': priv_pem, 'public_key_pem': pub_pem}


def sign_message(message: bytes, private_key_pem: str, algorithm: str = 'ed25519') -> Dict[str, str]:
    """Sign a message using Ed25519, ECDSA, or RSA-PSS."""
    algo = algorithm.lower()
    priv = serialization.load_pem_private_key(private_key_pem.encode('ascii'), password=None)

    if algo == 'ed25519':
        sig = priv.sign(message)
    elif algo == 'ecdsa':
        sig = priv.sign(message, ec.ECDSA(hashes.SHA256()))
    elif algo in ('rsa', 'rsa-pss'):
        sig = priv.sign(
            message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
    else:
        raise ValueError(f"Unsupported signature algorithm: {algorithm}")

    return {
        'algorithm': algo,
        'signature_base64': base64.b64encode(sig).decode('ascii'),
        'signature_hex': sig.hex(),
    }


def verify_signature(message: bytes, signature_b64: str, public_key_pem: str, algorithm: str = 'ed25519') -> bool:
    """Verify a digital signature."""
    algo = algorithm.lower()
    pub = serialization.load_pem_public_key(public_key_pem.encode('ascii'))
    sig = base64.b64decode(signature_b64)
    try:
        if algo == 'ed25519':
            pub.verify(sig, message)
        elif algo == 'ecdsa':
            pub.verify(sig, message, ec.ECDSA(hashes.SHA256()))
        elif algo in ('rsa', 'rsa-pss'):
            pub.verify(
                sig,
                message,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
        else:
            raise ValueError(f"Unsupported signature algorithm: {algorithm}")
        return True
    except Exception:
        return False


def simulate_key_exchange(protocol: str = 'x25519') -> Dict[str, Any]:
    """Simulate an interactive Alice-Bob key exchange (X25519 or ECDH-P256)."""
    proto = protocol.lower()
    if proto == 'x25519':
        alice_priv = x25519.X25519PrivateKey.generate()
        bob_priv = x25519.X25519PrivateKey.generate()
        alice_pub = alice_priv.public_key()
        bob_pub = bob_priv.public_key()
        alice_shared = alice_priv.exchange(bob_pub)
        bob_shared = bob_priv.exchange(alice_pub)
        alice_pub_hex = alice_pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        bob_pub_hex = bob_pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    elif proto in ('ecdh', 'p256'):
        alice_priv = ec.generate_private_key(ec.SECP256R1())
        bob_priv = ec.generate_private_key(ec.SECP256R1())
        alice_pub = alice_priv.public_key()
        bob_pub = bob_priv.public_key()
        alice_shared = alice_priv.exchange(ec.ECDH(), bob_pub)
        bob_shared = bob_priv.exchange(ec.ECDH(), alice_pub)
        alice_pub_hex = alice_pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint).hex()
        bob_pub_hex = bob_pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint).hex()
    else:
        raise ValueError(f"Unsupported key exchange protocol: {protocol}")

    return {
        'protocol': proto.upper(),
        'alice_public_hex': alice_pub_hex,
        'bob_public_hex': bob_pub_hex,
        'alice_shared_secret_hex': alice_shared.hex(),
        'bob_shared_secret_hex': bob_shared.hex(),
        'secrets_match': alice_shared == bob_shared,
        'steps': [
            {'step': 1, 'title': 'Key Generation', 'detail': 'Alice and Bob independently generate ephemeral key pairs.'},
            {'step': 2, 'title': 'Public Key Exchange', 'detail': 'Alice sends her public key to Bob; Bob sends his public key to Alice.'},
            {'step': 3, 'title': 'Shared Secret Derivation', 'detail': 'Both compute the exact same shared secret without ever transmitting it.'},
        ],
    }


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _b64url_decode(text: str) -> bytes:
    pad = '=' * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def jwt_create(payload: Dict[str, Any], secret: str, algorithm: str = 'HS256') -> str:
    """Create a signed JWT (HS256)."""
    if algorithm.upper() != 'HS256':
        raise ValueError("Only HS256 is supported for JWT creation")
    header = {'alg': 'HS256', 'typ': 'JWT'}
    signing_input = f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode())}.{_b64url_encode(json.dumps(payload, separators=(',', ':')).encode())}"
    sig = hmac.new(secret.encode('utf-8'), signing_input.encode('ascii'), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(sig)}"


def jwt_inspect(token: str, secret: Optional[str] = None) -> Dict[str, Any]:
    """Decode a JWT and optionally verify its HS256 signature."""
    parts = token.strip().split('.')
    if len(parts) != 3:
        raise ValueError("Invalid JWT format (expected 3 dot-separated parts)")
    header = json.loads(_b64url_decode(parts[0]))
    payload = json.loads(_b64url_decode(parts[1]))
    verified = None
    if secret is not None and header.get('alg') == 'HS256':
        signing_input = f"{parts[0]}.{parts[1]}".encode('ascii')
        expected = hmac.new(secret.encode('utf-8'), signing_input, hashlib.sha256).digest()
        actual = _b64url_decode(parts[2])
        verified = hmac.compare_digest(expected, actual)
    return {'header': header, 'payload': payload, 'signature_verified': verified}


def generate_self_signed_cert(common_name: str = 'crypto-tool.local') -> str:
    """Generate a demo self-signed X.509 PEM certificate."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, 'US'),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Crypto Tool Edu'),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode('ascii')


def inspect_x509_pem(pem_data: str) -> Dict[str, Any]:
    """Parse and inspect an X.509 PEM certificate."""
    cert = x509.load_pem_x509_certificate(pem_data.encode('ascii'))
    return {
        'subject': cert.subject.rfc4514_string(),
        'issuer': cert.issuer.rfc4514_string(),
        'serial_number': hex(cert.serial_number),
        'not_valid_before': cert.not_valid_before_utc.isoformat(),
        'not_valid_after': cert.not_valid_after_utc.isoformat(),
        'signature_algorithm': cert.signature_algorithm_oid._name,
        'fingerprint_sha256': cert.fingerprint(hashes.SHA256()).hex(),
        'version': cert.version.name,
    }
