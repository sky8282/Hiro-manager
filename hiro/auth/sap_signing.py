"""SAP request digest, inverse AES-CBC-MAC authenticator, and signature assembly."""

from __future__ import annotations

from .adi_core import aes_block_decrypt
from .backend import expand_aes128_key

MIN_BLOB = 448
MAX_BLOB = 464


def request_digest(session_blob: bytes, body: bytes) -> bytes:
    """Compute the SHA-1 digest over ``session_blob`` concatenated with ``body``."""
    if len(session_blob) not in (MIN_BLOB, MAX_BLOB):
        raise ValueError('unsupported SAP session blob length')
    if len(body) > 1024 * 1024:
        raise ValueError('SAP request body is too large')
    import hashlib
    return hashlib.sha1(bytes(session_blob) + bytes(body)).digest()


def authenticator_message(session_blob: bytes, body: bytes) -> bytes:
    """Pad the 20-byte SAP request digest to a 32-byte authenticator input."""
    digest = request_digest(session_blob, body)
    return digest + bytes(12)


def request_authenticator(session_key: bytes, nonce: bytes, session_blob: bytes, body: bytes) -> bytes:
    """Compute the 16-byte inverse AES-CBC-MAC authenticator over ``session_blob`` and ``body``."""
    # Inverse AES-CBC-MAC: previous = AES_decrypt(key, block XOR previous), seeded by the nonce.
    message = authenticator_message(session_blob, body)
    previous = bytes(nonce)
    for offset in range(0, len(message), 16):
        block = bytes(x ^ y for x, y in zip(previous, message[offset:offset + 16]))
        previous = aes_block_decrypt(session_key, block)
    return previous


def assemble_signature(nonce: bytes, authenticator: bytes, session_blob: bytes) -> bytes:
    """Pack version, ``nonce``, ``authenticator``, and ``session_blob`` into a SAP signature."""
    if len(session_blob) not in (MIN_BLOB, MAX_BLOB):
        raise ValueError('unsupported SAP session blob length')
    out = bytearray()
    out.append(2)
    out += nonce
    out += authenticator
    out += len(session_blob).to_bytes(4, 'big')
    out += session_blob
    return bytes(out)


def sign_request(session_key: bytes, nonce: bytes, session_blob: bytes, body: bytes) -> bytes:
    """Generate a full SAP request signature using ``session_key`` and ``nonce``."""
    if len(session_key) != 16 or len(nonce) != 16:
        raise ValueError('SAP session key and nonce must be 16 bytes')
    expand_aes128_key(session_key)
    return assemble_signature(nonce, request_authenticator(session_key, nonce, session_blob, body), session_blob)
