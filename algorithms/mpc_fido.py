"""
Secure MPC, WebAuthn/FIDO2 Inspector & Virtual HSM (PKCS#11 Simulator):
- 1-out-of-2 Oblivious Transfer (OT)
- Yao's Garbled Circuit (Millionaires' Comparison Demo)
- WebAuthn / FIDO2 AuthenticatorData & Assertion Verifier
- Virtual HSM / PKCS#11 Key Slot & PIN-Lockout Simulator
"""
import base64
import hashlib
import os
import secrets
import struct
from typing import Dict, Any

from cryptography.hazmat.primitives.asymmetric import ed25519
from algorithms import threshold_zkp


# ==================== 1. 1-OUT-OF-2 OBLIVIOUS TRANSFER & GARBLED CIRCUIT ====================

def oblivious_transfer_demo(m0: str = "Option_A", m1: str = "Option_B", choice_bit: int = 1) -> Dict[str, Any]:
    """Simplest OT (Chou-Orlandi style): Receiver learns m_{choice_bit}, Sender learns nothing about choice_bit."""
    p, q, g = threshold_zkp.ZKP_P, threshold_zkp.ZKP_Q, threshold_zkp.ZKP_G
    a = secrets.randbelow(q - 1) + 1
    A = pow(g, a, p)

    b = secrets.randbelow(q - 1) + 1
    B = pow(g, b, p) if choice_bit == 0 else (A * pow(g, b, p)) % p

    k0 = hashlib.sha256(str(pow(B, a, p)).encode()).digest()
    B_div_A = (B * pow(A, -1, p)) % p
    k1 = hashlib.sha256(str(pow(B_div_A, a, p)).encode()).digest()

    def xor_pad(msg: bytes, key: bytes) -> bytes:
        return bytes(x ^ key[i % len(key)] for i, x in enumerate(msg))

    c0 = xor_pad(m0.encode(), k0)
    c1 = xor_pad(m1.encode(), k1)

    kr = hashlib.sha256(str(pow(A, b, p)).encode()).digest()
    received = xor_pad(c0 if choice_bit == 0 else c1, kr).decode("utf-8", errors="replace")

    return {
        "protocol": "1-out-of-2 Oblivious Transfer",
        "choice_bit": choice_bit,
        "received_message": received,
        "matches_expected": received == (m0 if choice_bit == 0 else m1),
    }


def garbled_circuit_millionaires(alice_val: int = 7, bob_val: int = 5) -> Dict[str, Any]:
    """Simulate Yao's Garbled Circuit comparing two 4-bit secret integers (alice_val > bob_val)."""
    labels_a = [(os.urandom(16), os.urandom(16)) for _ in range(4)]
    labels_b = [(os.urandom(16), os.urandom(16)) for _ in range(4)]

    # Garbled truth table for (a > b) on 4-bit inputs (16x16 = 256 entries)
    table = {}
    for av in range(16):
        for bv in range(16):
            key_material = b"".join(labels_a[i][(av >> i) & 1] + labels_b[i][(bv >> i) & 1] for i in range(4))
            tag = hashlib.sha256(key_material).digest()
            table[tag] = int(av > bv)

    # Evaluate using only the selected wire labels (no raw values revealed)
    eval_material = b"".join(labels_a[i][(alice_val >> i) & 1] + labels_b[i][(bob_val >> i) & 1] for i in range(4))
    eval_tag = hashlib.sha256(eval_material).digest()
    result = bool(table[eval_tag])

    return {
        "protocol": "Yao's Garbled Circuit (4-bit Millionaires)",
        "alice_greater_than_bob": result,
        "garbled_table_entries": len(table),
        "verified": result == (alice_val > bob_val),
    }


# ==================== 2. WEBAUTHN / FIDO2 INSPECTOR ====================

def webauthn_inspect_and_verify(rp_id: str = "cryptotool.local") -> Dict[str, Any]:
    """Build and inspect a WebAuthn authData binary structure + Ed25519 assertion verification."""
    rp_id_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    flags = 0x05  # UP (User Present) | UV (User Verified)
    sign_count = 42
    auth_data = rp_id_hash + bytes([flags]) + struct.pack(">I", sign_count)

    client_data_json = b'{"type":"webauthn.get","challenge":"demoChallenge123","origin":"https://cryptotool.local"}'
    client_data_hash = hashlib.sha256(client_data_json).digest()

    priv = ed25519.Ed25519PrivateKey.generate()
    sig = priv.sign(auth_data + client_data_hash)

    # Parse authData
    parsed_rp_hash = auth_data[:32].hex()
    parsed_flags = auth_data[32]
    parsed_count = struct.unpack(">I", auth_data[33:37])[0]
    priv.public_key().verify(sig, auth_data + client_data_hash)

    return {
        "rp_id": rp_id,
        "rp_id_hash_hex": parsed_rp_hash,
        "flags": {
            "user_present": bool(parsed_flags & 0x01),
            "user_verified": bool(parsed_flags & 0x04),
            "attested_cred_data": bool(parsed_flags & 0x40),
        },
        "sign_count": parsed_count,
        "assertion_verified": True,
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    }


# ==================== 3. VIRTUAL HSM / PKCS#11 SIMULATOR ====================

class VirtualHSM:
    def __init__(self, pin: str = "1234"):
        self._pin_hash = hashlib.sha256(pin.encode()).digest()
        self.retries_left = 3
        self.locked = False
        self._slots: Dict[str, ed25519.Ed25519PrivateKey] = {}

    def generate_non_exportable_key(self, slot_id: str, pin: str) -> Dict[str, Any]:
        if self.locked:
            raise PermissionError("HSM is locked after 3 failed PIN attempts")
        if hashlib.sha256(pin.encode()).digest() != self._pin_hash:
            self.retries_left -= 1
            if self.retries_left <= 0:
                self.locked = True
            raise PermissionError(f"Invalid HSM PIN ({self.retries_left} retries left)")
        self.retries_left = 3
        priv = ed25519.Ed25519PrivateKey.generate()
        self._slots[slot_id] = priv
        pub_raw = priv.public_key().public_bytes_raw().hex()
        return {"slot_id": slot_id, "exportable": False, "public_key_hex": pub_raw}

    def pkcs11_sign(self, slot_id: str, pin: str, message: bytes) -> Dict[str, Any]:
        if self.locked:
            raise PermissionError("HSM is locked")
        if hashlib.sha256(pin.encode()).digest() != self._pin_hash:
            self.retries_left -= 1
            if self.retries_left <= 0:
                self.locked = True
            raise PermissionError("Invalid HSM PIN")
        if slot_id not in self._slots:
            raise KeyError(f"Slot '{slot_id}' not initialized")
        sig = self._slots[slot_id].sign(message)
        return {"slot_id": slot_id, "signature_b64": base64.b64encode(sig).decode("ascii")}


virtual_hsm = VirtualHSM()
