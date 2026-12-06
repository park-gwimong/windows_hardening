"""Server configuration: enrollment token and administrator password (stored hashed)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

CONFIG_NAME = "config.json"
_SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_hex, digest_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex), **_SCRYPT)
        return hmac.compare_digest(digest, bytes.fromhex(digest_hex))
    except (ValueError, AttributeError):
        return False


class Config:
    def __init__(self, path: Path, data: dict):
        self.path = path
        self.data = data

    @property
    def enrollment_token(self) -> str:
        return self.data["enrollment_token"]

    @property
    def admin_user(self) -> str:
        return self.data["admin_user"]

    def check_admin(self, user: str, password: str) -> bool:
        # Evaluate both so a wrong user name costs the same time as a wrong password.
        user_ok = hmac.compare_digest(user.encode("utf-8"), self.admin_user.encode("utf-8"))
        password_ok = verify_password(password, self.data["admin_password_hash"])
        return user_ok and password_ok

    def check_token(self, token: str) -> bool:
        return hmac.compare_digest(token.encode("utf-8"), self.enrollment_token.encode("utf-8"))

    def set_password(self, password: str) -> None:
        self.data["admin_password_hash"] = hash_password(password)
        self.save()

    def rotate_token(self) -> str:
        self.data["enrollment_token"] = secrets.token_urlsafe(32)
        self.save()
        return self.enrollment_token

    def save(self) -> None:
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, self.path)


def load_or_create(data_dir: Path) -> tuple[Config, str | None]:
    """Load the configuration, creating it on first run.

    Returns (config, initial_password). initial_password is only set when the file was
    just created; it is not stored anywhere in clear text.
    """
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / CONFIG_NAME
    if path.exists():
        return Config(path, json.loads(path.read_text(encoding="utf-8"))), None
    password = secrets.token_urlsafe(12)
    config = Config(path, {
        "admin_user": "admin",
        "admin_password_hash": hash_password(password),
        "enrollment_token": secrets.token_urlsafe(32),
    })
    config.save()
    return config, password
