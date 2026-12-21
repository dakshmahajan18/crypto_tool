"""
Interactive Cryptographic Protocol & Handshake Simulators:
- TLS 1.3 Handshake Simulator (X25519 + HKDF-SHA256 + AES-256-GCM)
- Diffie-Hellman Man-in-the-Middle (MitM) Attack Simulator
- Signal Double Ratchet Simulator (Root & Chain Key Ratcheting)
- Noise Protocol (Noise_XX) Handshake Simulator
"""
import os
import hashlib
from typing import Dict, Any, List

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _hkdf_expand(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def _x25519_pair():
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, pub


def simulate_tls13_handshake(message: str = "GET /secret HTTP/1.1") -> Dict[str, Any]:
    """Simulate a TLS 1.3 1-RTT handshake with transcript hashing and eavesdropper view."""
    client_random = os.urandom(32)
    server_random = os.urandom(32)
    c_priv, c_pub = _x25519_pair()
    s_priv, s_pub = _x25519_pair()

    client_shared = c_priv.exchange(x25519.X25519PublicKey.from_public_bytes(s_pub))
    server_shared = s_priv.exchange(x25519.X25519PublicKey.from_public_bytes(c_pub))
    assert client_shared == server_shared

    transcript_1 = hashlib.sha256(client_random + c_pub + server_random + s_pub).digest()

    early_secret = _hkdf_expand(b"\x00" * 32, b"\x00" * 32, b"tls13 early")
    handshake_secret = _hkdf_expand(client_shared, early_secret, b"tls13 derived" + transcript_1)
    client_hs_traffic = _hkdf_expand(handshake_secret, transcript_1, b"c hs traffic")
    server_hs_traffic = _hkdf_expand(handshake_secret, transcript_1, b"s hs traffic")

    finished_verify = hashlib.sha256(server_hs_traffic + transcript_1).digest()
    transcript_2 = hashlib.sha256(transcript_1 + finished_verify).digest()
    app_secret = _hkdf_expand(handshake_secret, transcript_2, b"c ap traffic")

    nonce = os.urandom(12)
    aes = AESGCM(app_secret)
    encrypted_record = aes.encrypt(nonce, message.encode("utf-8"), transcript_2[:16])
    decrypted_record = aes.decrypt(nonce, encrypted_record, transcript_2[:16]).decode("utf-8")

    return {
        "protocol": "TLS 1.3 (X25519 + HKDF-SHA256 + AES-256-GCM)",
        "steps": [
            {
                "step": 1,
                "actor": "Client -> Server",
                "title": "ClientHello + key_share",
                "details": {
                    "client_random": client_random.hex(),
                    "client_ephemeral_pub": c_pub.hex(),
                },
                "eavesdropper_sees": f"Plaintext ClientHello, Random={client_random.hex()[:16]}..., X25519 Pub={c_pub.hex()[:16]}...",
            },
            {
                "step": 2,
                "actor": "Server -> Client",
                "title": "ServerHello + key_share + EncryptedExtensions + Finished",
                "details": {
                    "server_random": server_random.hex(),
                    "server_ephemeral_pub": s_pub.hex(),
                    "transcript_hash_1": transcript_1.hex(),
                    "server_hs_traffic_key": server_hs_traffic.hex(),
                },
                "eavesdropper_sees": f"ServerHello Pub={s_pub.hex()[:16]}..., then encrypted handshake bytes",
            },
            {
                "step": 3,
                "actor": "Client -> Server",
                "title": "Client Finished + Application Data (1-RTT)",
                "details": {
                    "application_traffic_key": app_secret.hex(),
                    "nonce_hex": nonce.hex(),
                    "ciphertext_hex": encrypted_record.hex(),
                    "decrypted_by_server": decrypted_record,
                },
                "eavesdropper_sees": f"Opaque AES-GCM ciphertext ({len(encrypted_record)} bytes): {encrypted_record.hex()[:32]}...",
            },
        ],
        "secrets_match": client_shared == server_shared,
        "forward_secrecy": True,
    }


def simulate_dh_mitm(message_from_alice: str = "Transfer $100 to Bob", tamper_to: str = "Transfer $9999 to Mallory") -> Dict[str, Any]:
    """Demonstrate an unauthenticated Diffie-Hellman Man-in-the-Middle attack."""
    a_priv, a_pub = _x25519_pair()
    b_priv, b_pub = _x25519_pair()
    m_priv_a, m_pub_a = _x25519_pair()
    m_priv_b, m_pub_b = _x25519_pair()

    # Alice thinks m_pub_a is Bob's; Bob thinks m_pub_b is Alice's
    k_alice_mallory = _hkdf_expand(a_priv.exchange(x25519.X25519PublicKey.from_public_bytes(m_pub_a)), b"", b"mitm")
    k_mallory_alice = _hkdf_expand(m_priv_a.exchange(x25519.X25519PublicKey.from_public_bytes(a_pub)), b"", b"mitm")

    k_bob_mallory = _hkdf_expand(b_priv.exchange(x25519.X25519PublicKey.from_public_bytes(m_pub_b)), b"", b"mitm")
    k_mallory_bob = _hkdf_expand(m_priv_b.exchange(x25519.X25519PublicKey.from_public_bytes(b_pub)), b"", b"mitm")

    nonce1 = os.urandom(12)
    ct_alice = AESGCM(k_alice_mallory).encrypt(nonce1, message_from_alice.encode("utf-8"), None)
    intercepted_by_mallory = AESGCM(k_mallory_alice).decrypt(nonce1, ct_alice, None).decode("utf-8")

    nonce2 = os.urandom(12)
    ct_tampered = AESGCM(k_mallory_bob).encrypt(nonce2, tamper_to.encode("utf-8"), None)
    received_by_bob = AESGCM(k_bob_mallory).decrypt(nonce2, ct_tampered, None).decode("utf-8")

    return {
        "attack": "Unauthenticated Diffie-Hellman MitM",
        "alice_pub": a_pub.hex(),
        "bob_pub": b_pub.hex(),
        "mallory_fake_to_alice": m_pub_a.hex(),
        "mallory_fake_to_bob": m_pub_b.hex(),
        "key_alice_mallory": k_alice_mallory.hex(),
        "key_mallory_bob": k_mallory_bob.hex(),
        "keys_are_different": k_alice_mallory != k_bob_mallory,
        "alice_sent": message_from_alice,
        "mallory_decrypted": intercepted_by_mallory,
        "mallory_reencrypted": tamper_to,
        "bob_received": received_by_bob,
        "mitigation": "Authenticate DH public keys with signatures (TLS certificates / Ed25519) or verify key fingerprints out-of-band.",
    }


def simulate_double_ratchet(messages: List[str] = None) -> Dict[str, Any]:
    """Simulate Signal-style Double Ratchet (symmetric chain + DH ratchet steps)."""
    if not messages:
        messages = ["Hi Bob!", "Hey Alice, got your key.", "Rotating DH ratchet now!"]

    root_key = os.urandom(32)
    alice_dh_priv, alice_dh_pub = _x25519_pair()
    bob_dh_priv, bob_dh_pub = _x25519_pair()

    # Initial root ratchet
    dh_out = alice_dh_priv.exchange(x25519.X25519PublicKey.from_public_bytes(bob_dh_pub))
    root_key = _hkdf_expand(dh_out, root_key, b"SignalRoot")
    chain_key = _hkdf_expand(root_key, b"", b"SignalChain")

    events = []
    for idx, msg in enumerate(messages):
        sender = "Alice" if idx % 2 == 0 else "Bob"
        if idx > 0 and idx % 2 == 0:
            # Perform DH ratchet step
            alice_dh_priv, alice_dh_pub = _x25519_pair()
            dh_out = alice_dh_priv.exchange(x25519.X25519PublicKey.from_public_bytes(bob_dh_pub))
            root_key = _hkdf_expand(dh_out, root_key, b"SignalRoot")
            chain_key = _hkdf_expand(root_key, b"", b"SignalChain")
            ratchet_type = "DH + Symmetric Ratchet (Post-Compromise Recovery)"
        else:
            ratchet_type = "Symmetric Chain Ratchet (Forward Secrecy)"

        msg_key = _hkdf_expand(chain_key, b"", b"MessageKey")
        next_chain_key = _hkdf_expand(chain_key, b"", b"NextChainKey")

        nonce = os.urandom(12)
        ct = AESGCM(msg_key).encrypt(nonce, msg.encode("utf-8"), None)
        pt = AESGCM(msg_key).decrypt(nonce, ct, None).decode("utf-8")

        events.append({
            "index": idx + 1,
            "sender": sender,
            "ratchet_type": ratchet_type,
            "chain_key_before": chain_key.hex()[:24] + "...",
            "message_key": msg_key.hex(),
            "chain_key_after": next_chain_key.hex()[:24] + "...",
            "ciphertext_hex": ct.hex(),
            "decrypted": pt,
        })
        chain_key = next_chain_key

    return {
        "protocol": "Signal Double Ratchet",
        "events": events,
        "properties": ["Forward Secrecy (old message keys deleted)", "Post-Compromise Security (DH ratchet heals state)"],
    }


def simulate_noise_xx(payload: str = "Authenticated Noise XX payload") -> Dict[str, Any]:
    """Simulate a 3-message Noise_XX_25519_AESGCM_SHA256 handshake."""
    # Static & Ephemeral keys
    i_s_priv, i_s_pub = _x25519_pair()
    i_e_priv, i_e_pub = _x25519_pair()
    r_s_priv, r_s_pub = _x25519_pair()
    r_e_priv, r_e_pub = _x25519_pair()

    ck = hashlib.sha256(b"Noise_XX_25519_AESGCM_SHA256").digest()
    h = hashlib.sha256(ck).digest()

    # Msg 1: -> e
    h = hashlib.sha256(h + i_e_pub).digest()
    # Msg 2: <- e, ee, s, es
    h = hashlib.sha256(h + r_e_pub).digest()
    ee = i_e_priv.exchange(x25519.X25519PublicKey.from_public_bytes(r_e_pub))
    ck = _hkdf_expand(ee, ck, b"noise-ee")
    es = i_e_priv.exchange(x25519.X25519PublicKey.from_public_bytes(r_s_pub))
    ck = _hkdf_expand(es, ck, b"noise-es")
    h = hashlib.sha256(h + r_s_pub).digest()
    # Msg 3: -> s, se
    se = i_s_priv.exchange(x25519.X25519PublicKey.from_public_bytes(r_e_pub))
    ck = _hkdf_expand(se, ck, b"noise-se")
    h = hashlib.sha256(h + i_s_pub).digest()

    transport_key = _hkdf_expand(ck, h, b"noise-transport")
    nonce = os.urandom(12)
    ct = AESGCM(transport_key).encrypt(nonce, payload.encode("utf-8"), h[:16])
    pt = AESGCM(transport_key).decrypt(nonce, ct, h[:16]).decode("utf-8")

    return {
        "protocol": "Noise_XX_25519_AESGCM_SHA256",
        "messages": [
            {"msg": 1, "direction": "Initiator -> Responder", "pattern": "-> e", "ephemeral_pub": i_e_pub.hex()},
            {"msg": 2, "direction": "Responder -> Initiator", "pattern": "<- e, ee, s, es", "ephemeral_pub": r_e_pub.hex(), "static_pub": r_s_pub.hex()},
            {"msg": 3, "direction": "Initiator -> Responder", "pattern": "-> s, se", "static_pub": i_s_pub.hex()},
        ],
        "final_handshake_hash": h.hex(),
        "transport_key": transport_key.hex(),
        "ciphertext_hex": ct.hex(),
        "decrypted": pt,
    }
