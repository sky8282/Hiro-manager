"""FairPlay Content Key Context (CKC) TLV parsing and key-unwrap helpers (thin wrapper over kotone.ckc)."""

from __future__ import annotations

from kotone import ckc as _kotone_ckc
from kotone.ckc import (
    CkcKey,
    CkcMessage,
    CkcMetadata,
    EXTENDED_CK_HEADER_LEN,
    EXTENDED_CK_PRIMARY_LEN,
    ExtendedCkPayload,
    HDCP_NOT_REQUIRED,
    HDCP_TYPE_0,
    HDCP_TYPE_1,
    HEADER_LEN,
    KNOWN_SLABS,
    SECURITY_LEVEL_AUDIO,
    SECURITY_LEVEL_BASELINE,
    SECURITY_LEVEL_MAIN,
    SESSION_KEY_GENERIC,
    SESSION_KEY_VIDEO,
    SLAB_HEADER_LEN,
    SessionKeyVersionInfo,
    Slab,
    TAG_DURATION_CK,
    TAG_ENCRYPTED_CK,
    TAG_EXTENDED_CK,
    TAG_HDCP,
    TAG_OFFLINE_KEY,
    TAG_R1,
    TAG_SECURITY_LEVEL_REQUIRED,
    TAG_SESSION_KEY_VERSION_USED,
)

from .errors import CkcError

__all__ = [
    "TAG_R1",
    "TAG_ENCRYPTED_CK",
    "TAG_EXTENDED_CK",
    "TAG_SESSION_KEY_VERSION_USED",
    "TAG_DURATION_CK",
    "TAG_HDCP",
    "TAG_SECURITY_LEVEL_REQUIRED",
    "TAG_OFFLINE_KEY",
    "SESSION_KEY_GENERIC",
    "SESSION_KEY_VIDEO",
    "HDCP_NOT_REQUIRED",
    "HDCP_TYPE_0",
    "HDCP_TYPE_1",
    "SECURITY_LEVEL_AUDIO",
    "SECURITY_LEVEL_BASELINE",
    "SECURITY_LEVEL_MAIN",
    "EXTENDED_CK_PRIMARY_LEN",
    "EXTENDED_CK_HEADER_LEN",
    "HEADER_LEN",
    "SLAB_HEADER_LEN",
    "KNOWN_SLABS",
    "CkcMessage",
    "Slab",
    "SessionKeyVersionInfo",
    "ExtendedCkPayload",
    "CkcMetadata",
    "CkcKey",
    "parse_session_key_version",
    "parse_extended_ck",
    "inspect_ckc_slabs",
    "parse_ckc",
    "parse_slabs",
    "ckc_wrap_key",
    "decrypt_ckc_slabs",
    "unwrap_ckc_extended",
    "decrypt_extended_blob_payload",
    "unwrap_ckc",
]


def _wrap_ckc_error(error: _kotone_ckc.CkcError) -> CkcError:
    return CkcError(error.message, **error.detail)


def parse_session_key_version(value: bytes) -> SessionKeyVersionInfo:
    """Parse a 16-byte ``SessionKeyVersionUsed`` (``0x42ca089e8e9fa924``) value."""
    try:
        return _kotone_ckc.parse_session_key_version(value)
    except _kotone_ckc.CkcError as error:
        raise _wrap_ckc_error(error) from error


def parse_extended_ck(value: bytes) -> ExtendedCkPayload:
    """Parse an extended video key TLV (``0x657f8b8da628ef83``, typically 520 bytes)."""
    try:
        return _kotone_ckc.parse_extended_ck(value)
    except _kotone_ckc.CkcError as error:
        raise _wrap_ckc_error(error) from error


def inspect_ckc_slabs(slabs: tuple[Slab, ...]) -> CkcMetadata:
    """Extract structured key-format, session-key, HDCP, and security-level metadata from CKC slabs."""
    try:
        return _kotone_ckc.inspect_ckc_slabs(slabs)
    except _kotone_ckc.CkcError as error:
        raise _wrap_ckc_error(error) from error


def parse_ckc(data: bytes) -> CkcMessage:
    """Parse a binary CKC message into a ``CkcMessage``, raising ``CkcError`` if malformed."""
    try:
        return _kotone_ckc.parse_ckc(data)
    except _kotone_ckc.CkcError as error:
        raise _wrap_ckc_error(error) from error


def parse_slabs(buffer: bytes) -> tuple[Slab, ...]:
    """Parse a decrypted CKC payload buffer into a tuple of ``Slab`` entries."""
    try:
        return _kotone_ckc.parse_slabs(buffer)
    except _kotone_ckc.CkcError as error:
        raise _wrap_ckc_error(error) from error


def ckc_wrap_key(r1: bytes, anti_replay_seed: bytes) -> bytes:
    """Derive the AES-CBC wrap key from ``r1`` and the 16-byte ``anti_replay_seed``."""
    try:
        return _kotone_ckc.ckc_wrap_key(r1, anti_replay_seed)
    except _kotone_ckc.CkcError as error:
        raise _wrap_ckc_error(error) from error


def decrypt_ckc_slabs(ckc: CkcMessage, *, r1: bytes, anti_replay_seed: bytes) -> tuple[Slab, ...]:
    """Decrypt ``ckc`` payload with the anti-replay wrap key, verify R1 echo, and parse slabs."""
    try:
        return _kotone_ckc.decrypt_ckc_slabs(ckc, r1=r1, anti_replay_seed=anti_replay_seed)
    except _kotone_ckc.CkcError as error:
        raise _wrap_ckc_error(error) from error


def decrypt_extended_blob_payload(
    extended_ck: ExtendedCkPayload,
    session_key: bytes,
) -> bytes:
    """Decrypt the 448-byte ExtendedCK payload using the SPC session key."""
    helper = getattr(_kotone_ckc, "decrypt_extended_blob_payload", None)
    if helper is not None:
        try:
            return helper(extended_ck, session_key)
        except _kotone_ckc.CkcError as error:
            raise _wrap_ckc_error(error) from error
    key = bytes(session_key)
    if len(key) != 16:
        raise CkcError("session key must be 16 bytes", length=len(key))
    iv = bytes(extended_ck.wrapped_key)
    if len(iv) != 16:
        raise CkcError("ExtendedCK wrapped key (CBC IV) must be 16 bytes", length=len(iv))
    ciphertext = bytes(extended_ck.extended_blob)
    if not ciphertext or len(ciphertext) % 16:
        raise CkcError("ExtendedCK extended blob must be 16-byte aligned", length=len(ciphertext))
    from .crypto import cbc_decrypt
    return cbc_decrypt(key, iv, ciphertext)


def unwrap_ckc_extended(
    ckc: CkcMessage,
    *,
    r1: bytes,
    anti_replay_seed: bytes,
) -> tuple[ExtendedCkPayload, CkcMetadata, tuple[Slab, ...]]:
    """Decrypt ``ckc`` and parse its extended video key block (``0x657f8b8da628ef83``) and metadata."""
    try:
        return _kotone_ckc.unwrap_ckc_extended(ckc, r1=r1, anti_replay_seed=anti_replay_seed)
    except _kotone_ckc.CkcError as error:
        raise _wrap_ckc_error(error) from error


def unwrap_ckc(ckc: CkcMessage, *, r1: bytes, anti_replay_seed: bytes, sk: bytes) -> CkcKey:
    """Decrypt ``ckc`` using SPC session material and extract the content key and IV."""
    try:
        return _kotone_ckc.unwrap_ckc(ckc, r1=r1, anti_replay_seed=anti_replay_seed, sk=sk)
    except _kotone_ckc.CkcError as error:
        raise _wrap_ckc_error(error) from error
