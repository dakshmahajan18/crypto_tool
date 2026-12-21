"""
Encrypted Keyring / Vault (Argon2id + AES-256-GCM) for persistent named keys and secrets.
"""
import base64
import json
import os
import tempfile
import time
from typing import Dict, Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from algorithms import hashing


DEFAULT_VAULT_PATH = os.path.join(tempfile.gettempdir(), ".vault.ctool")


class EncryptedVault:
    def __init__(self, path: str = DEFAULT_VAULT_PATH):
        self.path = path
        self._master_key: Optional[bytes] = None
        self._salt: Optional[bytes] = None
        self._data: Dict[str, Any] = {"entries": {}, "created_at": time.time()}

    def _derive(self, password: str, salt: bytes) -> bytes:
        res = hashing.derive_key(password, kdf="argon2id", salt=salt, length=32)
        return bytes.fromhex(res["derived_hex"])

    def init_or_unlock(self, password: str) -> Dict[str, Any]:
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                blob = json.load(f)
            salt = bytes.fromhex(blob["salt_hex"])
            nonce = bytes.fromhex(blob["nonce_hex"])
            ct = base64.b64decode(blob["ciphertext_b64"])
            key = self._derive(password, salt)
            plain = AESGCM(key).decrypt(nonce, ct, b"CRYPTO_TOOL_VAULT_V1")
            self._master_key = key
            self._salt = salt
            self._data = json.loads(plain.decode("utf-8"))
            return {"status": "unlocked", "entry_count": len(self._data["entries"])}
        else:
            self._salt = os.urandom(16)
            self._master_key = self._derive(password, self._salt)
            self._data = {"entries": {}, "created_at": time.time()}
            self._save()
            return {"status": "created_and_unlocked", "entry_count": 0}

    def _save(self):
        if self._master_key is None or self._salt is None:
            raise RuntimeError("Vault is locked")
        nonce = os.urandom(12)
        raw = json.dumps(self._data).encode("utf-8")
        ct = AESGCM(self._master_key).encrypt(nonce, raw, b"CRYPTO_TOOL_VAULT_V1")
        blob = {
            "format": "CRYPTO_TOOL_VAULT_V1",
            "kdf": "argon2id",
            "salt_hex": self._salt.hex(),
            "nonce_hex": nonce.hex(),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        }
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(blob, f, indent=2)

    def lock(self):
        self._master_key = None
        self._data = {"entries": {}}

    def add_entry(self, name: str, value: str, kind: str = "secret", tags: list = None) -> Dict[str, Any]:
        if self._master_key is None:
            raise RuntimeError("Vault is locked")
        entry = {
            "name": name,
            "kind": kind,
            "value": value,
            "tags": tags or [],
            "version": self._data["entries"].get(name, {}).get("version", 0) + 1,
            "updated_at": time.time(),
        }
        self._data["entries"][name] = entry
        self._save()
        return {"name": name, "kind": kind, "version": entry["version"]}

    def list_entries(self) -> list:
        if self._master_key is None:
            raise RuntimeError("Vault is locked")
        return [
            {"name": k, "kind": v["kind"], "tags": v["tags"], "version": v["version"]}
            for k, v in self._data["entries"].items()
        ]

    def get_entry(self, name: str) -> Dict[str, Any]:
        if self._master_key is None:
            raise RuntimeError("Vault is locked")
        if name not in self._data["entries"]:
            raise KeyError(f"Entry '{name}' not found")
        return self._data["entries"][name]

    def delete_entry(self, name: str) -> bool:
        if self._master_key is None:
            raise RuntimeError("Vault is locked")
        removed = self._data["entries"].pop(name, None) is not None
        if removed:
            self._save()
        return removed


vault_instance = EncryptedVault()
