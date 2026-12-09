"""Unit tests for the age encryption crypto module."""

import pytest
from pyrage.pyrage import DecryptError

from subio_v2.infrastructure import age


def test_keypair_generation_verification_and_conversion():
    sk1, pk1 = age.generate_x25519_keypair()
    sk2, pk2 = age.generate_x25519_keypair()
    assert sk1.startswith("AGE-SECRET-KEY-1") and pk1.startswith("age1")
    assert sk1 != sk2 and pk1 != pk2
    assert age.verify_secret_key(sk1) is None
    assert age.verify_public_key(pk1) is None
    assert age.secret_key_to_public(sk1) == pk1

    for bad in ("not-a-valid-key", ""):
        assert age.verify_secret_key(bad) is not None
        assert age.verify_public_key(bad) is not None
    with pytest.raises(Exception):
        age.secret_key_to_public("invalid-key")


@pytest.mark.parametrize(
    ("plaintext", "armored", "prefix"),
    [
        (b"Hello from SubIO age module!", True, b"-----BEGIN AGE ENCRYPTED FILE-----"),
        (b"Hello from SubIO age module (binary)!", False, b"age-encryption.org/v1"),
        ("你好，世界！Unicode content 🔐", True, b"-----BEGIN AGE ENCRYPTED FILE-----"),
        (b"x" * 100_000, True, b"-----BEGIN AGE ENCRYPTED FILE-----"),
    ],
)
def test_encrypt_decrypt_round_trip(plaintext, armored, prefix):
    sk, pk = age.generate_x25519_keypair()
    encrypted = age.encrypt_bytes(plaintext, pk, armored=armored)
    assert age.is_age_encrypted(encrypted)
    assert encrypted.startswith(prefix)
    expected = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
    assert age.decrypt_bytes(encrypted, sk) == expected


def test_multi_recipient_fallback_and_wrong_key():
    sk1, pk1 = age.generate_x25519_keypair()
    sk2, pk2 = age.generate_x25519_keypair()
    sk3, _ = age.generate_x25519_keypair()
    plaintext = b"Multi-recipient test"

    encrypted = age.encrypt_bytes(plaintext, "", pk1, pk2)
    assert age.decrypt_bytes(encrypted, sk1) == plaintext
    assert age.decrypt_bytes(encrypted, sk3, sk2) == plaintext
    with pytest.raises(DecryptError):
        age.decrypt_bytes(encrypted, sk3)
    with pytest.raises(DecryptError):
        age.decrypt_bytes(encrypted)
    with pytest.raises(ValueError, match="No valid public keys"):
        age.encrypt_bytes(b"test")


def test_passthrough_and_format_detection():
    sk, pk = age.generate_x25519_keypair()
    for plain in (b"plain text", b"", b"---\nproxies:\n  - name: test"):
        assert not age.is_age_encrypted(plain)
        assert age.decrypt_bytes(plain, sk) == plain
        assert age.decrypt_bytes(plain) == plain

    armored_str = age.encrypt_bytes(b"test", pk, armored=True).decode("ascii")
    assert age.is_age_encrypted(armored_str)
    assert not age.is_age_encrypted("plain string")
