"""Age encryption utilities backed by pyrage (X25519)."""

from typing import Callable, Optional, Tuple, TypeVar

import pyrage
from pyrage import x25519
from pyrage.pyrage import DecryptError

AGE_ARMOR_HEADER = "-----BEGIN AGE ENCRYPTED FILE-----"
AGE_BINARY_INTRO = "age-encryption.org/v1"

_T = TypeVar("_T")


def _parse_keys(raw_keys: tuple[str, ...], parser: Callable[[str], _T]) -> list[_T]:
    parsed: list[_T] = []
    for raw in raw_keys:
        if not raw or not isinstance(raw, str):
            continue
        try:
            parsed.append(parser(raw))
        except Exception:
            continue
    return parsed


def _verify_key(raw_key: str, parser: Callable[[str], object]) -> Optional[str]:
    try:
        parser(raw_key)
        return None
    except Exception as exc:
        return str(exc)


def is_age_encrypted(data: bytes | str) -> bool:
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    return data.startswith(AGE_ARMOR_HEADER.encode()) or data.startswith(
        AGE_BINARY_INTRO.encode()
    )


def decrypt_bytes(data: bytes, *secret_keys: str) -> bytes:
    if not is_age_encrypted(data):
        return data
    identities = _parse_keys(secret_keys, x25519.Identity.from_str)
    if not identities:
        raise DecryptError("No valid secret keys provided for decryption")
    try:
        return pyrage.decrypt(data, identities)
    except DecryptError:
        raise
    except Exception as exc:
        raise DecryptError(f"Decryption failed: {exc}") from exc


def encrypt_bytes(data: bytes | str, *public_keys: str, armored: bool = True) -> bytes:
    if isinstance(data, str):
        data = data.encode("utf-8")
    recipients = _parse_keys(public_keys, x25519.Recipient.from_str)
    if not recipients:
        raise ValueError("No valid public keys provided for encryption")
    return pyrage.encrypt(data, recipients, armored=armored)


def generate_x25519_keypair() -> Tuple[str, str]:
    identity = x25519.Identity.generate()
    return str(identity), str(identity.to_public())


def secret_key_to_public(secret_key: str) -> str:
    return str(x25519.Identity.from_str(secret_key).to_public())


def verify_secret_key(secret_key: str) -> Optional[str]:
    return _verify_key(secret_key, x25519.Identity.from_str)


def verify_public_key(public_key: str) -> Optional[str]:
    return _verify_key(public_key, x25519.Recipient.from_str)
