"""Deterministic Android/store device identity and GUID derivation helpers."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .errors import IdentityError

# wrapper uses 1469598103934665603 as the FNV-1a 64 offset basis, not the
# standard 14695981039346656037. Copying the value verbatim is required: a
# corrected basis yields a device identity nothing else in the ecosystem knows.
FNV1A64_OFFSET_BASIS = 1469598103934665603
FNV1A64_PRIME = 1099511628211
MASK64 = 0xFFFFFFFFFFFFFFFF

SEGMENT_LEN = 14
F1_LEN = 36
GUID_LEN = 111
ZERO_SEGMENT = '0' * SEGMENT_LEN

DEVICE_INFO_PREFIX = 'amp/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US'


def android_id_from_username(username: str) -> str:
    """Derive a deterministic 16-character lowercase hex ``android_id`` from ``username``."""
    if not username:
        raise IdentityError('username must not be empty')
    h = FNV1A64_OFFSET_BASIS
    for byte in username.encode('utf-8'):
        h ^= byte
        h = (h * FNV1A64_PRIME) & MASK64
    return format(h, '016x')


def f2_from_android_id(android_id: str) -> str:
    """Derive a deterministic per-device 14-character lowercase hex ``f2`` segment from ``android_id``."""
    if not android_id:
        raise IdentityError('android_id must not be empty')
    return hashlib.sha1(('hiro:guid-f2:v1:' + android_id).encode('utf-8')).hexdigest()[:SEGMENT_LEN]


def f4_from_android_id(android_id: str) -> str:
    """Derive the 14-character ``f4`` GUID segment from ``android_id``."""
    return hashlib.sha1(android_id.encode('utf-8')).hexdigest()[-SEGMENT_LEN:]


def f1_from_android_id(android_id: str, f2: str = ZERO_SEGMENT) -> str:
    """Build the 36-character ``f1`` GUID segment from ``android_id`` and ``f2``."""
    try:
        from kotone import build_guid
    except ImportError as error:
        raise IdentityError('kotone is required for GUID segment 1') from error
    guid = build_guid(android_id, f2=f2)
    return guid.split('.')[0]


def device_info(android_id: str, prefix: str = DEVICE_INFO_PREFIX) -> str:
    """Format the device-info string combining ``prefix`` and ``android_id``."""
    return prefix + '/' + android_id


@dataclass(frozen=True)
class DeviceIdentity:
    """Derived or imported device identity carrying ``android_id``, ``guid``, and ``device_id``."""

    android_id: str
    guid: str
    device_id: str = ''
    origin: str = 'derived'

    @property
    def f1(self) -> str:
        """Return the first segment of ``guid``."""
        return self.guid.split('.')[0]

    @property
    def f4(self) -> str:
        """Return the fourth segment of ``guid``."""
        return self.guid.split('.')[3]

    @property
    def device_info(self) -> str:
        """Return the formatted device-info header value for this identity."""
        return device_info(self.android_id)

    @property
    def hardware_hash(self) -> bytes:
        """Return the 20-byte hardware hash derived from ``android_id``."""
        return hardware_hash_from_android_id(self.android_id)

    def to_dict(self) -> dict:
        """Serialize identity fields into a JSON-compatible dictionary."""
        return {
            'android_id': self.android_id,
            'device_id': self.device_id,
            'guid': self.guid,
            'origin': self.origin,
            'device_info': self.device_info,
        }


def build_identity(android_id: str, f2: str = ZERO_SEGMENT, origin: str = 'derived') -> DeviceIdentity:
    """Validate ``android_id`` and ``f2`` and construct a full ``DeviceIdentity``."""
    android_id = android_id.strip()
    if len(android_id) != 16 or any(c not in '0123456789abcdef' for c in android_id):
        raise IdentityError('android_id must be 16 lowercase hex characters', value=android_id)
    if len(f2) != SEGMENT_LEN or '.' in f2:
        raise IdentityError('f2 must be 14 characters without a dot')
    f1 = f1_from_android_id(android_id, f2)
    if len(f1) != F1_LEN:
        raise IdentityError('GUID segment 1 has unexpected length', length=len(f1))
    device_id = device_id_from_android_id(android_id)
    guid = '.'.join([f1, f2, ZERO_SEGMENT, f4_from_android_id(android_id), ZERO_SEGMENT, ZERO_SEGMENT])
    if len(guid) != GUID_LEN:
        raise IdentityError('GUID must be 111 characters', length=len(guid))
    return DeviceIdentity(android_id=android_id, guid=guid, device_id=device_id, origin=origin)


def identity_from_username(username: str, f2: str | None = None) -> DeviceIdentity:
    """Derive a complete ``DeviceIdentity`` from an account ``username``."""
    android_id = android_id_from_username(username)
    resolved_f2 = f2_from_android_id(android_id) if f2 is None else f2
    return build_identity(android_id, f2=resolved_f2, origin='username')


STORE_GUID_LEN = 12


def store_guid_from_android_id(android_id: str) -> str:
    """Derive the 12-character uppercase hex store GUID for ``android_id``."""
    # The Android store protocol carries a 12-character hexadecimal GUID (six
    # bytes), which is a different value from the 111-character wrapper GUID.
    digest = hashlib.sha1(('hiro:store-guid:v1:' + android_id).encode('utf-8')).hexdigest()
    return digest[:STORE_GUID_LEN].upper()


DEVICE_ID_LEN = 36


def device_id_from_android_id(android_id: str) -> str:
    """Derive the deterministic 36-character UUID-formatted device ID from ``android_id``."""
    # The store control channel identifies the device with a 36-character
    # UUID-shaped string (32 hex digits with four dashes), not with the GUID.
    digest = hashlib.sha1(('hiro:device-id:v1:' + android_id).encode('utf-8')).hexdigest()[:32]
    return '-'.join([digest[0:8], digest[8:12], digest[12:16], digest[16:20], digest[20:32]])


def hardware_hash_from_android_id(android_id: str) -> bytes:
    """Derive the 20-byte SHA-1 hardware hash for ``android_id``."""
    if not android_id:
        raise IdentityError('android_id must not be empty')
    return hashlib.sha1(('hiro:hardware:v1:' + android_id).encode('utf-8')).digest()

# A rotating table of real Android handsets. Each entry carries the Android
# release, an authentic build id, and Apple's AMS Android Music device type
# token (`dt:66`, matching 0x42 in sbsync TLV #2 and SAP device_type=66).
# Apple binds session cookies and subPlaybackDispatch/subtool validation to
# `dt:66`; non-66 tokens trigger HTTP 401 or 5113 (MZFairplay.subtoolRefreshBagError_message).
ANDROID_DEVICE_MODELS: tuple[tuple[str, str, str, str], ...] = (
    ('Pixel 7', '13', 'TQ3A.230805.001', '66'),
    ('Pixel 8', '14', 'UQ1A.240205.004', '66'),
    ('Pixel 8 Pro', '14', 'UQ1A.240205.004', '66'),
    ('SM-S918B', '14', 'UP1A.231005.007', '66'),
    ('SM-G991B', '13', 'TP1A.220624.014', '66'),
    ('22081212C', '13', 'TP1A.220624.014', '66'),
    ('V2134A', '13', 'TP1A.220624.014', '66'),
    ('SM-A536B', '14', 'UP1A.231005.007', '66'),
    ('moto g84 5G', '14', 'U1SMS34.102-13-6', '66'),
    ('CPH2451', '13', 'TP1A.220905.001', '66'),
)

ANDROID_UA_SALT = 'hiro:ua-model:v1:'
_ANDROID_UA_DT_RE = re.compile(r'^(Music/\S+\s+Android/.*)\(dt:(?!66\))\d+\)$')


def normalize_android_user_agent(user_agent: str) -> str:
    """Rewrite legacy persisted Android Music UAs carrying dt!=66 back to dt:66."""
    if not user_agent:
        return user_agent
    stripped = user_agent.strip()
    if not stripped:
        return user_agent
    return _ANDROID_UA_DT_RE.sub(r'\1(dt:66)', stripped)


def android_device_model(android_id: str) -> tuple[str, str, str, str]:
    """Return the ``(model, os_version, build, dt)`` chosen deterministically for ``android_id``."""
    index = int(hashlib.sha1((ANDROID_UA_SALT + (android_id or '')).encode('utf-8')).hexdigest(), 16)
    return ANDROID_DEVICE_MODELS[index % len(ANDROID_DEVICE_MODELS)]


def android_user_agent(android_id: str) -> str:
    """Build the per-device AMS store User-Agent for ``android_id``."""
    model, os_version, build, dt = android_device_model(android_id)
    return ('Music/6.0 Android/' + os_version + ' model/' + model
            + ' build/' + build + ' (dt:' + dt + ')')


def android_client_info(android_id: str) -> str:
    """Build the per-device AuthKit ``X-MMe-Client-Info`` string for ``android_id``."""
    model, os_version, build, _dt = android_device_model(android_id)
    return (
        '<' + model + '> <Android;' + os_version + ';' + build + '> '
        '<com.apple.AuthKit/1 (com.apple.android.music/6.0)>'
    )



