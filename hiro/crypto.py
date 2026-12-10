"""AES-ECB/CBC, SHA/HMAC digest, base64, and big-endian integer primitives."""

from __future__ import annotations

import base64
import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK = 16


def require_key(key: bytes) -> bytes:
    """Validate that ``key`` is a 16-, 24-, or 32-byte AES key and return it as ``bytes``."""
    key = bytes(key)
    if len(key) not in (16, 24, 32):
        raise ValueError('AES key must be 16/24/32 bytes, got ' + str(len(key)))
    return key


def ecb_encrypt(key: bytes, data: bytes) -> bytes:
    """Encrypt block-aligned ``data`` with AES-ECB under ``key``."""
    key = require_key(key)
    if len(data) % BLOCK:
        raise ValueError('ECB data must be a multiple of 16 bytes')
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(data) + enc.finalize()


def ecb_decrypt(key: bytes, data: bytes) -> bytes:
    """Decrypt block-aligned ``data`` with AES-ECB under ``key``."""
    key = require_key(key)
    if len(data) % BLOCK:
        raise ValueError('ECB data must be a multiple of 16 bytes')
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return dec.update(data) + dec.finalize()


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """Encrypt block-aligned ``data`` with AES-CBC under ``key`` and 16-byte ``iv``."""
    key = require_key(key)
    if len(iv) != BLOCK:
        raise ValueError('IV must be 16 bytes')
    if len(data) % BLOCK:
        raise ValueError('CBC data must be a multiple of 16 bytes')
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """Decrypt block-aligned ``data`` with AES-CBC under ``key`` and 16-byte ``iv``."""
    key = require_key(key)
    if len(iv) != BLOCK:
        raise ValueError('IV must be 16 bytes')
    if len(data) % BLOCK:
        raise ValueError('CBC data must be a multiple of 16 bytes')
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def sha1(data: bytes) -> bytes:
    """Return the raw SHA-1 digest of ``data``."""
    return hashlib.sha1(data).digest()


def sha256(data: bytes) -> bytes:
    """Return the raw SHA-256 digest of ``data``."""
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Compute the HMAC-SHA256 digest of ``data`` under ``key``."""
    return hmac.new(key, data, hashlib.sha256).digest()


def b64decode(text: str) -> bytes:
    """Decode base64 ``text``, tolerating missing ``=`` padding."""
    return base64.b64decode(text + '=' * (-len(text) % 4))


def b64encode(data: bytes) -> str:
    """Encode ``data`` as an ASCII base64 string."""
    return base64.b64encode(data).decode('ascii')


def be32(value: int) -> bytes:
    """Pack an unsigned 32-bit integer into big-endian 4-byte representation."""
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError('value does not fit in u32')
    return value.to_bytes(4, 'big')


def read_be32(data: bytes, offset: int = 0) -> int:
    """Unpack an unsigned big-endian 32-bit integer at ``data[offset:offset + 4]``."""
    return int.from_bytes(data[offset:offset + 4], 'big')
