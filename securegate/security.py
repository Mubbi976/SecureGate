from __future__ import annotations

import base64
import hashlib
import hmac
import html
import os
import re
import secrets
import time
from dataclasses import dataclass
from urllib.parse import quote

import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from securegate.config import APP_CONFIG, SECURITY_CONFIG


@dataclass
class SecureGateError(Exception):
    safe_message: str
    status_code: int = 400

    def __str__(self) -> str:
        return self.safe_message


class AuthenticationError(SecureGateError):
    pass


class AuthorizationError(SecureGateError):
    pass


class ValidationError(SecureGateError):
    def __init__(self, safe_message: str = "Invalid input provided.", status_code: int = 422):
        super().__init__(safe_message, status_code)


class SecurityError(SecureGateError):
    def __init__(self, safe_message: str = "Security verification failed.", status_code: int = 403):
        super().__init__(safe_message, status_code)


class Validator:
    @staticmethod
    def escape(value: object) -> str:
        return html.escape("" if value is None else str(value), quote=True)

    @staticmethod
    def sanitize_text(value: object, max_length: int = 255) -> str:
        text = str(value or "").strip()
        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
        return text[:max_length]

    @staticmethod
    def username(value: str) -> str:
        value = value.strip()
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{3,50}", value):
            raise ValidationError("Username must be 3-50 characters using letters, numbers, dots, underscores, or hyphens.")
        return value

    @staticmethod
    def email(value: str) -> str:
        value = value.strip().lower()
        if len(value) > 120 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            raise ValidationError("Please provide a valid email address.")
        return value

    @staticmethod
    def password_strength(value: str, min_length: int = 10) -> None:
        if len(value) < min_length:
            raise ValidationError(f"Password must be at least {min_length} characters long.")
        if not (re.search(r"[A-Z]", value) and re.search(r"[a-z]", value)
                and re.search(r"[0-9]", value) and re.search(r"[^a-zA-Z0-9]", value)):
            raise ValidationError("Password must include uppercase, lowercase, a number, and a special character.")

    @staticmethod
    def enum(value: str, allowed: list[str], field: str = "value") -> str:
        if value not in allowed:
            raise ValidationError(f"Invalid {field} selected.")
        return value

    @staticmethod
    def int_range(value: object, minimum: int, maximum: int, field: str = "value") -> int:
        try:
            parsed = int(str(value))
        except (TypeError, ValueError):
            raise ValidationError(f"Invalid integer for {field}.") from None
        if str(parsed) != str(value).strip() and not isinstance(value, int):
            raise ValidationError(f"Invalid integer for {field}.")
        if parsed < minimum or parsed > maximum:
            raise ValidationError(f"{field} must be between {minimum} and {maximum}.")
        return parsed


class Passwords:
    _argon = PasswordHasher(time_cost=4, memory_cost=65536, parallelism=1)

    @classmethod
    def hash(cls, password: str) -> str:
        return cls._argon.hash(password)

    @classmethod
    def verify(cls, stored_hash: str, password: str) -> bool:
        if stored_hash.startswith("$argon2"):
            try:
                return cls._argon.verify(stored_hash, password)
            except (InvalidHashError, VerificationError, VerifyMismatchError):
                return False
        if stored_hash.startswith(("$2a$", "$2b$", "$2y$")):
            try:
                compatible_hash = stored_hash.replace("$2y$", "$2b$", 1).encode("ascii")
                return bcrypt.checkpw(password.encode("utf-8"), compatible_hash)
            except (ValueError, UnicodeEncodeError):
                return False
        return False


class Totp:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    def __init__(self) -> None:
        self.period = int(SECURITY_CONFIG["mfa"]["totp_period"])
        self.digits = int(SECURITY_CONFIG["mfa"]["totp_digits"])
        self.window = int(SECURITY_CONFIG["mfa"]["totp_window"])
        self.issuer = str(SECURITY_CONFIG["mfa"]["issuer"])
        self.encryption_key = hashlib.sha256(str(APP_CONFIG["app_key"]).encode("utf-8")).digest()

    @classmethod
    def generate_secret(cls, byte_length: int = 20) -> str:
        return base64.b32encode(os.urandom(byte_length)).decode("ascii").rstrip("=")

    @classmethod
    def base32_decode(cls, secret: str) -> bytes:
        cleaned = re.sub(r"[^A-Z2-7]", "", secret.upper())
        return base64.b32decode(cleaned + "=" * ((8 - len(cleaned) % 8) % 8))

    def encrypt_secret(self, secret: str) -> tuple[bytes, bytes, bytes]:
        iv = os.urandom(12)
        sealed = AESGCM(self.encryption_key).encrypt(iv, secret.encode("ascii"), None)
        return sealed[:-16], iv, sealed[-16:]

    def decrypt_secret(self, ciphertext: bytes, iv: bytes, tag: bytes) -> str:
        try:
            return AESGCM(self.encryption_key).decrypt(iv, ciphertext + tag, None).decode("ascii")
        except (InvalidTag, ValueError, UnicodeDecodeError) as error:
            raise SecurityError("Unable to decrypt MFA secret.", 500) from error

    def code(self, secret: str, timestamp: int | None = None) -> str:
        counter = int(timestamp if timestamp is not None else time.time()) // self.period
        key = self.base32_decode(secret)
        digest = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        binary = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
        return str(binary % (10 ** self.digits)).zfill(self.digits)

    def verify(self, secret: str, submitted: str, timestamp: int | None = None) -> bool:
        clean = re.sub(r"\s+", "", submitted)
        if not re.fullmatch(rf"\d{{{self.digits}}}", clean):
            return False
        now = int(timestamp if timestamp is not None else time.time())
        for offset in range(-self.window, self.window + 1):
            if hmac.compare_digest(self.code(secret, now + offset * self.period), clean):
                return True
        return False

    def otp_uri(self, account: str, secret: str) -> str:
        label = quote(f"{self.issuer}:{account}", safe="")
        return (
            f"otpauth://totp/{label}?secret={secret}&issuer={quote(self.issuer)}"
            f"&algorithm=SHA1&digits={self.digits}&period={self.period}"
        )

    @staticmethod
    def generate_recovery_codes(count: int = 8) -> tuple[list[str], list[str]]:
        plain = [f"{secrets.token_hex(4)[:4]}-{secrets.token_hex(4)[:4]}".upper() for _ in range(count)]
        return plain, [Passwords.hash(code) for code in plain]
