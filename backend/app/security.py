import re
import secrets

import bcrypt
from cryptography.fernet import Fernet, InvalidToken

from .config import get_settings

settings = get_settings()

# ──────────────────────────────────────────────
# Password hashing (bcrypt directly — see note in README re: passlib)
# ──────────────────────────────────────────────
_BCRYPT_MAX_BYTES = 72


def hash_password(plain: str) -> str:
    pw_bytes = plain.encode("utf-8")[:_BCRYPT_MAX_BYTES]
    return bcrypt.hashpw(pw_bytes, bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        pw_bytes = plain.encode("utf-8")[:_BCRYPT_MAX_BYTES]
        return bcrypt.checkpw(pw_bytes, hashed.encode("utf-8"))
    except (ValueError, TypeError):
        return False


PASSWORD_POLICY = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,}$")


def password_meets_policy(plain: str) -> bool:
    """At least 12 chars, upper+lower+digit+symbol."""
    return bool(PASSWORD_POLICY.match(plain))


# ──────────────────────────────────────────────
# Secret-at-rest encryption (symmetric, server-held key) for provider API keys
# ──────────────────────────────────────────────
def _fernet() -> Fernet:
    return Fernet(settings.ENCRYPTION_KEY.encode() if isinstance(settings.ENCRYPTION_KEY, str) else settings.ENCRYPTION_KEY)


def encrypt_secret(plain_secret: str) -> str:
    return _fernet().encrypt(plain_secret.encode("utf-8")).decode("utf-8")


def decrypt_secret(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode("utf-8")).decode("utf-8")
    except InvalidToken as e:
        raise ValueError("Unable to decrypt stored secret — ENCRYPTION_KEY may have changed.") from e


def mask_secret(plain_secret: str) -> str:
    """Return a display-safe preview; the real value is never shown again after creation."""
    if len(plain_secret) <= 8:
        return "*" * len(plain_secret)
    return f"{plain_secret[:4]}{'*' * 6}{plain_secret[-4:]}"


# ──────────────────────────────────────────────
# Session tokens / CSRF
# ──────────────────────────────────────────────
def new_session_token() -> str:
    return secrets.token_urlsafe(48)


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def constant_time_eq(a: str, b: str) -> bool:
    return secrets.compare_digest(a or "", b or "")


# ──────────────────────────────────────────────
# Log redaction — never let secrets reach the network/audit log tables
# ──────────────────────────────────────────────
_SENSITIVE_KEYS = {
    "password", "passwd", "secret", "token", "access_token", "refresh_token",
    "authorization", "api_key", "apikey", "x-api-key", "x-apikey", "secret_key",
    "client_secret", "cookie", "set-cookie", "csrf", "mfa_secret", "private_key",
}
_SECRET_LIKE_PATTERN = re.compile(
    r"(sk-[A-Za-z0-9_\-]{10,}|xai-[A-Za-z0-9_\-]{10,}|ghp_[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_\-]{20,})"
)


def redact_value(value: str) -> str:
    return _SECRET_LIKE_PATTERN.sub("[REDACTED]", value or "")


def redact_dict(d: dict) -> dict:
    out = {}
    for k, v in (d or {}).items():
        if k.lower() in _SENSITIVE_KEYS:
            out[k] = "[REDACTED]"
        elif isinstance(v, str):
            out[k] = redact_value(v)
        elif isinstance(v, dict):
            out[k] = redact_dict(v)
        else:
            out[k] = v
    return out


def truncate_ip(ip: str) -> str:
    """Optional privacy-preserving truncation: drop the last IP octet/segment."""
    if not ip:
        return ip
    if "." in ip:  # IPv4
        parts = ip.split(".")
        if len(parts) == 4:
            return ".".join(parts[:3] + ["0"])
    if ":" in ip:  # IPv6 — keep first 4 groups
        parts = ip.split(":")
        return ":".join(parts[:4] + ["0000"] * max(0, 8 - 4))
    return ip
