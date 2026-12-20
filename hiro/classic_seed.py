"""Derive the per-account Classic media VM seed from account snapshot material.

The Classic video/audio VMs start from a 384-byte seed bound to the account's
FairPlay keybag.  The inputs are:

* ``IC-Info.sids`` -- the keybag snapshot stored beside the account state;
* the account Android ID;
* the 60-byte MID/profile-data from the device state;
* the two descriptor metadata words carried by the sinf2 payload (key id and
  5-byte user id, both XOR-masked with a fixed constant).

The computation is pure Python: a lifted semantic slice parses the sids record
and the seed expander evaluates the pinned CoreFP path without loading any
native library.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import re
import threading

_DESCRIPTOR_META_MASK = 0x3A2623BB4DD32B71
_SINF_BLOCK_TAG = b"\x04\x82\x01\x5c"
_SINF_FALLBACK_RE = re.compile(rb"(?:avc1|mp4a|c608|tx3g)\x02([\x01-\x08])")

_GLOBAL_LOCK = threading.Lock()
_ACCOUNT: tuple[bytes, str, bytes] | None = None
_SEED_CACHE: dict[tuple[bytes, str, bytes, int, int], bytes] = {}


def validate_sids_framing(ic_info_sids: bytes | bytearray | memoryview) -> bytes:
    """Validate the outer framing of an ``IC-Info.sids`` (0x000a0002) snapshot."""
    if not isinstance(ic_info_sids, (bytes, bytearray, memoryview)):
        raise TypeError("ic_info_sids must be bytes-like")
    sids = bytes(ic_info_sids)
    if len(sids) < 42 or len(sids) > 0x100000:
        raise ValueError("invalid sids length")
    if sids[:4] != b"\x00\x0a\x00\x02":
        raise ValueError("unsupported sids format; expected 0x000a0002")
    n = sids[4]
    if not 1 <= n <= 16:
        raise ValueError("sids header length must be between 1 and 16")
    cipher_length = len(sids) - 20 - (4 + n) - 1
    if cipher_length <= 0 or cipher_length % 16 or not 1 <= sids[-21] <= 16:
        raise ValueError("invalid sids ciphertext framing")
    return sids


def validate_account_material(
    ic_info_sids: bytes | bytearray | memoryview,
    android_id: str,
    mid60: bytes | bytearray | memoryview,
) -> tuple[bytes, str, bytes]:
    """Validate and normalize ``(ic_info_sids, android_id, mid60)`` account inputs."""
    if not isinstance(ic_info_sids, (bytes, bytearray, memoryview)):
        raise TypeError("ic_info_sids must be bytes-like")
    if not isinstance(android_id, str):
        raise TypeError("android_id must be str")
    if not isinstance(mid60, (bytes, bytearray, memoryview)):
        raise TypeError("mid60 must be bytes-like")
    mid = bytes(mid60)
    if len(mid) != 60:
        raise ValueError(f"mid60 must be 60 bytes, got {len(mid)}")
    sids = validate_sids_framing(ic_info_sids)
    return sids, android_id, mid


def validate_account_fields(
    x16: bytes | bytearray | memoryview,
    context384: bytes | bytearray | memoryview,
    mid60: bytes | bytearray | memoryview,
) -> tuple[bytes, bytes, bytes]:
    """Validate and normalize ``(x16, context384, mid60)`` account fields."""
    if not isinstance(x16, (bytes, bytearray, memoryview)):
        raise TypeError("x16 must be bytes-like")
    if not isinstance(context384, (bytes, bytearray, memoryview)):
        raise TypeError("context384 must be bytes-like")
    if not isinstance(mid60, (bytes, bytearray, memoryview)):
        raise TypeError("mid60 must be bytes-like")
    x16_bytes = bytes(x16)
    context = bytes(context384)
    mid = bytes(mid60)
    if len(x16_bytes) != 16:
        raise ValueError(f"x16 must be 16 bytes, got {len(x16_bytes)}")
    if len(context) != 384:
        raise ValueError(f"context384 must be 384 bytes, got {len(context)}")
    if len(mid) != 60:
        raise ValueError(f"mid60 must be 60 bytes, got {len(mid)}")
    return x16_bytes, context, mid


@dataclass
class ClassicSeedContext:
    """Instance-scoped Classic media seed inputs and thread-safe derivation cache."""

    account_material: tuple[bytes, str, bytes] | None = None
    account_fields: tuple[bytes, bytes, bytes] | None = None
    fallback_seed: bytes | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
    _cache: dict[tuple[object, ...], bytes] = field(
        default_factory=dict, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        if self.account_material is not None:
            self.account_material = validate_account_material(*self.account_material)
        if self.account_fields is not None:
            self.account_fields = validate_account_fields(*self.account_fields)
        if self.fallback_seed is not None:
            raw = bytes(self.fallback_seed)
            if len(raw) not in (384, 512):
                raise ValueError(f"fallback_seed must be 384 bytes, got {len(raw)}")
            self.fallback_seed = raw[:384]

    @property
    def has_account_material(self) -> bool:
        """Return whether dynamic account material or h3 account fields are bound."""
        return self.account_material is not None or self.account_fields is not None

    def set_account_fields(
        self,
        x16: bytes | bytearray | memoryview,
        context384: bytes | bytearray | memoryview,
        mid60: bytes | bytearray | memoryview,
    ) -> None:
        """Bind direct ``(x16, C384, mid60)`` account fields derived from h3."""
        fields = validate_account_fields(x16, context384, mid60)
        with self._lock:
            self.account_fields = fields

    def bind_subkeybag(
        self,
        subkeybag: bytes,
        sbsync_plain: bytes,
        *,
        dsid: int,
        mid18: bytes,
        android_id: str,
        mid60: bytes,
    ) -> bool:
        """Decrypt ``subkeybag`` and bind its h3 record2 fields; return whether full."""
        from . import classic_keybag

        result = classic_keybag.decrypt_subkeybag(
            subkeybag, sbsync_plain, dsid, mid18,
        )
        fields = classic_keybag.derive_h3_account_fields(result["h3"], android_id)
        if fields is None:
            return False
        self.set_account_fields(fields[0], fields[1], mid60)
        return True

    def resolve_seed(self, sinf2_bytes: bytes) -> bytes | None:
        """Return the 384-byte seed for ``sinf2_bytes``, preferring dynamic derivation."""
        with self._lock:
            fields = self.account_fields
            material = self.account_material
        if fields is not None:
            x16, context384, mid60 = fields
            meta10_raw, meta18_raw = parse_sinf2_metadata(sinf2_bytes)
            key: tuple[object, ...] = (
                "fields", x16, context384, mid60, meta10_raw, meta18_raw,
            )
            with self._lock:
                cached = self._cache.get(key)
            if cached is not None:
                return cached
            seed = derive_seed_for_account_fields(
                x16, context384, mid60, sinf2_bytes,
            )
            with self._lock:
                self._cache[key] = seed
            return seed
        if material is not None:
            sids, android_id, mid60 = material
            meta10_raw, meta18_raw = parse_sinf2_metadata(sinf2_bytes)
            key = (
                "sids",
                hashlib.sha256(sids).digest(),
                android_id,
                hashlib.sha256(mid60).digest(),
                meta10_raw,
                meta18_raw,
            )
            with self._lock:
                cached = self._cache.get(key)
            if cached is not None:
                return cached
            seed = derive_seed_for_sinf2(sids, android_id, mid60, sinf2_bytes)
            with self._lock:
                self._cache[key] = seed
            return seed
        return self.fallback_seed


def parse_sinf2_metadata(sinf2_bytes: bytes) -> tuple[int, int]:
    """Return ``(meta10_raw, meta18_raw)`` from a Classic sinf2 payload."""
    from . import classic

    data = bytes(sinf2_bytes)
    pos, _ = classic._find_sinf_block(data)
    if pos < 0:
        pos = data.find(_SINF_BLOCK_TAG)
    if pos < 0 or pos + 16 > len(data):
        raise ValueError("sinf2 does not contain the 04 82 01 5c block")
    key_id = int.from_bytes(data[pos + 12 : pos + 16], "big")

    is_pkcs7_meta, _fourcc, user_id, _iv = classic._parse_sinf2_der_metadata(data)
    if is_pkcs7_meta:
        if user_id is None:
            raise ValueError("sinf2 PKCS#7 metadata is missing the user id integer")
    elif user_id is None:
        values: set[int] = set()
        for match in _SINF_FALLBACK_RE.finditer(data):
            nbytes = match.group(1)[0]
            start = match.end()
            if start + nbytes <= len(data):
                values.add(int.from_bytes(data[start : start + nbytes], "big"))
        if len(values) != 1:
            raise ValueError(
                f"sinf2 must carry one track metadata user id integer, found {len(values)} distinct values"
            )
        user_id = next(iter(values))

    meta10_raw = key_id ^ _DESCRIPTOR_META_MASK
    meta18_raw = user_id ^ _DESCRIPTOR_META_MASK
    return meta10_raw, meta18_raw


def derive_seed_for_account_fields(
    x16: bytes,
    context384: bytes,
    mid60: bytes,
    sinf2_bytes: bytes,
) -> bytes:
    """Derive the 384-byte Classic media VM seed from decoded account fields."""
    from . import classic_seed_expand

    x16_b, context_b, mid = validate_account_fields(x16, context384, mid60)
    meta10_raw, meta18_raw = parse_sinf2_metadata(sinf2_bytes)
    return classic_seed_expand.derive_seed(
        x16_b, context_b, mid, meta10_raw, meta18_raw
    )


def derive_seed_for_sinf2(
    ic_info_sids: bytes,
    android_id: str,
    mid60: bytes,
    sinf2_bytes: bytes,
) -> bytes:
    """Derive the 384-byte Classic media VM seed for ``sinf2_bytes``."""
    from . import classic_sids

    if len(mid60) != 60:
        raise ValueError(f"mid60 must be 60 bytes, got {len(mid60)}")
    x16, context384 = classic_sids.derive_account_fields(ic_info_sids, android_id)
    return derive_seed_for_account_fields(x16, context384, mid60, sinf2_bytes)


def set_account_material(
    ic_info_sids: bytes | bytearray | memoryview,
    android_id: str,
    mid60: bytes | bytearray | memoryview,
) -> None:
    """Bind process-level account inputs used when no ``ClassicSeedContext`` is passed."""
    normalized = validate_account_material(ic_info_sids, android_id, mid60)
    global _ACCOUNT
    with _GLOBAL_LOCK:
        _ACCOUNT = normalized
        _SEED_CACHE.clear()


def clear_account_material() -> None:
    """Drop any process-level bound account inputs and cached seeds."""
    global _ACCOUNT
    with _GLOBAL_LOCK:
        _ACCOUNT = None
        _SEED_CACHE.clear()


def account_material_bound() -> bool:
    """Return whether process-level account material is currently bound."""
    with _GLOBAL_LOCK:
        return _ACCOUNT is not None


def resolve_seed_for_sinf2(sinf2_bytes: bytes) -> bytes | None:
    """Return the process-level bound account's seed for ``sinf2_bytes``, or ``None`` if unbound."""
    with _GLOBAL_LOCK:
        account = _ACCOUNT
    if account is None:
        return None
    sids, android_id, mid60 = account
    meta10_raw, meta18_raw = parse_sinf2_metadata(sinf2_bytes)
    key = (
        hashlib.sha256(sids).digest(),
        android_id,
        hashlib.sha256(mid60).digest(),
        meta10_raw,
        meta18_raw,
    )
    with _GLOBAL_LOCK:
        cached = _SEED_CACHE.get(key)
    if cached is not None:
        return cached
    seed = derive_seed_for_sinf2(sids, android_id, mid60, sinf2_bytes)
    with _GLOBAL_LOCK:
        if _ACCOUNT == account:
            _SEED_CACHE[key] = seed
    return seed
