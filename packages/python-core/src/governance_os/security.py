"""Local key material, MACs, scoped API tokens and receipt signing."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .canonical import canonical_json, sha256_hex
from .errors import AuthorizationError, ConfigurationError


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _create_once(path: Path, data: bytes) -> bytes:
    """Create a private file atomically; if another process won the race, use theirs."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        try:
            os.link(tmp, path)
        except FileExistsError:
            pass
    finally:
        os.unlink(tmp)
    return path.read_bytes()


class Keyring:
    """Keys live next to the database with owner-only permissions, or only in memory."""

    def __init__(self, directory: Optional[Path]) -> None:
        self.directory = directory
        if directory is None:
            self._key = secrets.token_bytes(32)
        else:
            path = directory / "hmac.key"
            raw = path.read_bytes() if path.exists() else _create_once(path, secrets.token_hex(32).encode())
            self._key = bytes.fromhex(raw.decode().strip())
            if len(self._key) != 32:
                raise ConfigurationError(f"{path} is not a valid 32-byte key")
        self._signer: Any = None

    def mac(self, purpose: str, data: str) -> str:
        return hmac.new(self._key, purpose.encode() + b"\0" + data.encode("utf-8", "surrogatepass"),
                        hashlib.sha256).hexdigest()

    def check(self, purpose: str, data: str, mac: Optional[str]) -> bool:
        return hmac.compare_digest(self.mac(purpose, data), mac or "")

    # -- scoped tokens for the HTTP API
    def issue_token(self, role: str, *, user_id: Optional[str] = None, agent_id: Optional[str] = None,
                    ttl_seconds: int = 3600) -> str:
        if role not in ("admin", "approver", "agent"):
            raise ConfigurationError("role must be admin, approver or agent")
        if role == "approver" and not user_id:
            raise ConfigurationError("an approver token must name a user_id")
        if role == "agent" and not agent_id:
            raise ConfigurationError("an agent token must name an agent_id")
        payload = _b64(canonical_json({"role": role, "user_id": user_id, "agent_id": agent_id,
                                       "exp": int(time.time()) + ttl_seconds,
                                       "jti": secrets.token_hex(8)}).encode())
        return f"gos1.{payload}.{self.mac('api-token', payload)}"

    def read_token(self, token: str) -> Dict[str, Any]:
        try:
            prefix, payload, mac = token.split(".")
            if prefix != "gos1" or not self.check("api-token", payload, mac):
                raise ValueError
            claims = json.loads(_unb64(payload))
        except Exception:
            raise AuthorizationError("invalid token") from None
        if claims["exp"] <= time.time():
            raise AuthorizationError("token has expired")
        return claims

    # -- Ed25519 receipt signatures
    def _load_signer(self) -> Any:
        if self._signer is None:
            try:
                from cryptography.hazmat.primitives import serialization as ser
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            except ImportError:
                raise ConfigurationError(
                    'receipt signing needs the signing extra: pip install "governance-os[signing]"') from None
            path = self.directory / "receipt-signing.pem" if self.directory else None
            if path and path.exists():
                pem = path.read_bytes()
            else:
                pem = Ed25519PrivateKey.generate().private_bytes(
                    ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
                if path:
                    pem = _create_once(path, pem)
            self._signer = ser.load_pem_private_key(pem, None)
        return self._signer

    def public_key(self) -> Tuple[str, str]:
        """(key id, base64url raw public key)"""
        from cryptography.hazmat.primitives import serialization as ser
        raw = self._load_signer().public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        return sha256_hex(raw)[:16], _b64(raw)

    def sign(self, message: str) -> Tuple[str, str]:
        return self.public_key()[0], _b64(self._load_signer().sign(message.encode()))


def verify_signature(public_key: str, signature: str, message: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(_unb64(public_key)).verify(_unb64(signature), message.encode())
        return True
    except (InvalidSignature, ValueError):
        return False
