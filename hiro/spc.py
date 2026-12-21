"""FairPlay Streaming SPC construction, material extraction, and inspection helpers (thin wrapper over kotone)."""

from __future__ import annotations

import os
import random
import struct
from dataclasses import asdict, dataclass, replace
from typing import Any, ClassVar

from kotone import container as _kotone_container
from kotone import device_auth as _kotone_device_auth
from kotone import options as _kotone_options
from kotone.container import (
    SPC_V2_VERSION,
    SPC_V3_CERT_HASH_LEN,
    SPC_V3_ENCRYPTION_IV_SEED,
    SPC_V3_ENCRYPTION_KEY_SEED,
    SPC_V3_HEADER_LEN,
    SPC_V3_INTEGRITY_KEY_SEED,
    SPC_V3_INTEGRITY_TAG_LEN,
    SPC_V3_MIN_LEN,
    SPC_V3_PROTOCOL_VERSION_UUID,
    SPC_V3_RESERVED,
    SPC_V3_VERSION,
    SPC_V3_WRAPPED_KEY_LEN,
)
from kotone.device_auth import (
    EXT_DEVICE_AUTH_AES_IV,
    EXT_DEVICE_AUTH_AES_KEY,
    EXT_DEVICE_AUTH_BODY_LEN,
    EXT_DEVICE_AUTH_CERT_SHA1_LEN,
    EXT_DEVICE_AUTH_FLAGS,
    EXT_DEVICE_AUTH_NONCE_LEN,
    EXT_DEVICE_AUTH_SESSION_MATERIAL_LEN,
    EXT_DEVICE_AUTH_TOTAL_LEN,
    EXT_DEVICE_AUTH_TYPE,
    EXT_DEVICE_AUTH_TYPE_MACOS,
    EXT_DEVICE_AUTH_VERSION,
    MACOS_DEVICE_IDENTITY_LEN,
)
from kotone.options import (
    APPLE_SILICON_CHIP_ID_LEN,
    CAPABILITIES_BASELINE,
    CAPABILITIES_MAIN,
    DEFAULT_SUPPORTED_KEY_FORMATS,
    DEVICE_TYPE_ANDROID,
    DEVICE_TYPE_IOS,
    DEVICE_TYPE_MAC,
    DEVICE_TYPE_TV,
    DEVICE_TYPE_WINDOWS,
    KEY_FORMAT_EXTENDED_ALT,
    KEY_FORMAT_EXTENDED_ALT_WINDOWS,
    KEY_FORMAT_V1_ENCRYPTED_CK,
    KEY_FORMAT_V1_ENCRYPTED_CK_WINDOWS,
    KEY_FORMAT_VIDEO_EXTENDED,
    KEY_FORMAT_VIDEO_EXTENDED_WINDOWS,
    MACOS_PLATFORM_EXT_LEN,
    MACOS_PROTOCOL_VERSIONS_SUPPORTED,
    MACOS_SUPPORTED_KEY_FORMATS,
    R2_V3_MAX_LEN,
    R2_V3_STD_LEN,
    SECURITY_LEVEL_AUDIO,
    SECURITY_LEVEL_BASELINE,
    SECURITY_LEVEL_MAIN,
    SKR1_V3_MAX_LEN,
    SKR1_V3_STD_LEN,
    SKR1_V3_VERSION_UUID,
    STREAMING_INDICATOR_AIRPLAY,
    STREAMING_INDICATOR_ALT,
    STREAMING_INDICATOR_AV_ADAPTER,
    STREAMING_INDICATOR_DEFAULT,
    WINDOWS_EXT_CONTEXT_MAGIC,
    WINDOWS_PROTOCOL_VERSIONS_SUPPORTED,
    WINDOWS_SUPPORTED_KEY_FORMATS,
)
from kotone.tllv import (
    TAG_ANTI_REPLAY_SEED as TAG_AR,
    TAG_APPLE_SILICON_ATTESTATION,
    TAG_APPLE_SILICON_CHIP_ID,
    TAG_ASSET_ID as TAG_ASSET,
    TAG_CLIENT_CAPABILITIES as TAG_CAPABILITIES,
    TAG_DEVICE_IDENTITY,
    TAG_DEVICE_INFO,
    TAG_EXT_DEVICE_AUTH_BLOCK as TAG_EXT_DEVICE_AUTH,
    TAG_KEXT_DENY_LIST,
    TAG_MACOS_PLATFORM_EXT,
    TAG_MEDIA_PLAYBACK_STATE as TAG_MEDIA_PLAYBACK,
    TAG_OFFLINE_SYNC,
    TAG_PROTOCOL_VERSION_USED,
    TAG_PROTOCOL_VERSIONS_SUPPORTED,
    TAG_R2,
    TAG_R2_V3,
    TAG_SECURITY_LEVEL_REPORT,
    TAG_SESSION_KEY_R1 as TAG_SKR1,
    TAG_SESSION_KEY_R1_INTEGRITY as TAG_SKR1_INTEGRITY,
    TAG_SKR1_V3,
    TAG_STREAMING_INDICATOR,
    TAG_SUPPORTED_KEY_FORMATS,
    TAG_WINDOWS_EXT_CONTEXT,
    TAG_WINDOWS_EXT_FLAGS,
)

from .crypto import cbc_decrypt, ecb_encrypt
from .errors import SpcError

R1_LEN = 44

_KOTONE_INSTALL_HINT = (
    'install it with `pip install git+https://github.com/SyngUp/Kotone.git` '
    '(requires git and access to the SyngUp/Kotone repository)'
)


@dataclass(frozen=True)
class SpcTllvOptions(_kotone_options.SpcTllvOptions):
    """Configurable SPC TLLV field alignment options raising :class:`SpcError` on invalid input."""

    _error_cls: ClassVar[type[Exception]] = SpcError


@dataclass(frozen=True)
class SpcMaterials:
    """Cryptographic session materials extracted from a generated SPC payload."""

    # Everything needed to open the CKC the server returns for this SPC.
    spck: bytes
    data_iv: bytes
    anti_replay_seed: bytes
    r2: bytes
    dask: bytes
    sk: bytes
    hu: bytes
    r1: bytes
    r1_integrity: bytes
    asset_id: str
    media_playback_hex: str

    def to_dict(self) -> dict:
        """Serialize fields to a JSON-friendly dictionary with hex-encoded byte fields."""
        data = asdict(self)
        out = {}
        for key, value in data.items():
            out[key] = value.hex() if isinstance(value, (bytes, bytearray)) else value
        return out

    @classmethod
    def from_dict(cls, data: dict) -> "SpcMaterials":
        """Reconstruct an :class:`SpcMaterials` instance from :meth:`to_dict` output."""
        fields = {}
        for key, value in data.items():
            if key in ('asset_id', 'media_playback_hex'):
                fields[key] = value
            else:
                fields[key] = bytes.fromhex(value)
        return cls(**fields)


@dataclass(frozen=True)
class SpcArtifact:
    """Generated SPC message paired with extracted session materials and summary metadata."""

    data: bytes
    materials: SpcMaterials
    summary: dict


def _require_len(value: bytes, size: int, name: str) -> bytes:
    if len(value) != size:
        raise SpcError(name + ' must be ' + str(size) + ' bytes')
    return value


def _kotone_missing_error(action: str) -> SpcError:
    return SpcError(f'kotone is required to {action}; {_KOTONE_INSTALL_HINT}')


def encode_ext_device_auth_plaintext(
    *,
    cert_sha1: bytes | None = None,
    cert_der: bytes | None = None,
    nonce: bytes | None = None,
    session_material: bytes | None = None,
    flags: int = EXT_DEVICE_AUTH_FLAGS,
    auth_type: int = EXT_DEVICE_AUTH_TYPE,
) -> bytes:
    """Assemble the 80-byte plaintext body for an ExtDeviceAuthBlock (0x82c2a59e989cd817)."""
    try:
        return _kotone_device_auth.encode_ext_device_auth_plaintext(
            cert_sha1=cert_sha1,
            cert_der=cert_der,
            nonce=nonce,
            session_material=session_material,
            flags=flags,
            auth_type=auth_type,
        )
    except ValueError as error:
        raise SpcError(str(error)) from error


def encode_ext_device_auth_block(
    *,
    cert_sha1: bytes | None = None,
    cert_der: bytes | None = None,
    nonce: bytes | None = None,
    session_material: bytes | None = None,
    plaintext_body: bytes | None = None,
    flags: int = EXT_DEVICE_AUTH_FLAGS,
    auth_type: int = EXT_DEVICE_AUTH_TYPE,
    version: int = EXT_DEVICE_AUTH_VERSION,
) -> bytes:
    """Encode an 88-byte ExtDeviceAuthBlock (8-byte header + AES-128-CBC encrypted 80-byte body)."""
    try:
        return _kotone_device_auth.encode_ext_device_auth_block(
            cert_sha1=cert_sha1,
            cert_der=cert_der,
            nonce=nonce,
            session_material=session_material,
            plaintext_body=plaintext_body,
            flags=flags,
            auth_type=auth_type,
            version=version,
        )
    except ValueError as error:
        raise SpcError(str(error)) from error


def decode_ext_device_auth_block(raw: bytes) -> dict[str, Any]:
    """Decode and decrypt an 88-byte ExtDeviceAuthBlock into its structured fields."""
    try:
        return _kotone_device_auth.decode_ext_device_auth_block(raw)
    except ValueError as error:
        raise SpcError(str(error)) from error


def derive_spc_v3_keys(master_key: bytes) -> tuple[bytes, bytes, bytes]:
    """Derive ``(encryption_key, encryption_iv, integrity_key)`` from a 16-byte SPC v3 master key."""
    try:
        return _kotone_container.derive_spc_v3_keys(master_key)
    except ValueError as error:
        raise SpcError(str(error)) from error


def compute_spc_v3_cmac(integrity_key: bytes, data: bytes) -> bytes:
    """Compute the 16-byte AES-128-CMAC transport integrity tag for an SPC v3 message."""
    try:
        return _kotone_container.compute_spc_v3_cmac(integrity_key, data)
    except ValueError as error:
        raise SpcError(str(error)) from error


def build_spc_v3_container(
    plaintext_tllv: bytes,
    cert_der: bytes,
    *,
    master_key: bytes | None = None,
    protocol_version_uuid: bytes = SPC_V3_PROTOCOL_VERSION_UUID,
) -> tuple[bytes, bytes, bytes]:
    """Wrap a 16-byte-aligned TLLV stream into an SPC v3 container and return ``(spc_bytes, master_key, data_iv)``."""
    try:
        return _kotone_container.build_spc_v3_container(
            plaintext_tllv,
            cert_der,
            master_key=master_key,
            protocol_version_uuid=protocol_version_uuid,
        )
    except ValueError as error:
        raise SpcError(str(error)) from error


def parse_spc_v3_container(
    spc_bytes: bytes,
    *,
    expected_cert_der: bytes | None = None,
    master_key: bytes | None = None,
    private_key: Any | None = None,
) -> dict[str, Any]:
    """Parse and validate an SPC v3 binary container, optionally verifying CMAC and decrypting its TLLV payload."""
    try:
        return _kotone_container.parse_spc_v3_container(
            spc_bytes,
            expected_cert_der=expected_cert_der,
            master_key=master_key,
            private_key=private_key,
        )
    except ValueError as error:
        raise SpcError(str(error)) from error


def _apply_tllv_options(
    spc_bytes: bytes,
    *,
    cert_der: bytes,
    spck: bytes,
    options: SpcTllvOptions,
    seed: int | None,
    container_version: int = SPC_V2_VERSION,
) -> bytes:
    try:
        from kotone import generator as kotone_generator
    except ImportError as error:
        raise _kotone_missing_error('align SPC TLLV fields') from error

    try:
        rebuilt, _ = kotone_generator.apply_tllv_options(
            spc_bytes,
            cert_der=cert_der,
            spck=spck,
            options=options,
            seed=seed,
            container_version=container_version,
        )
    except (ValueError, RuntimeError) as error:
        raise SpcError(str(error)) from error
    return rebuilt


def build_spc(
    cert_der: bytes,
    key_uri: str,
    adam_id: int,
    *,
    config: str | None = None,
    spck: bytes | None = None,
    seed: int | None = None,
    now: int | None = None,
    tllv_options: SpcTllvOptions | None = None,
    container_version: int = SPC_V2_VERSION,
) -> SpcArtifact:
    """Build an SPC v2 or v3 message via ``kotone`` and extract its CKC decryption materials."""
    if container_version not in (SPC_V2_VERSION, SPC_V3_VERSION):
        raise SpcError('unsupported SPC container version', container_version=container_version)
    try:
        from kotone import SpcRequest, generate
        from kotone import container as kotone_container
    except ImportError as error:
        raise _kotone_missing_error('build an SPC') from error

    if spck is not None:
        spck_bytes = _require_len(bytes(spck), 16, 'spck')
    elif seed is not None:
        spck_bytes = random.Random(int(seed) ^ 0x5350434B).randbytes(16)
    else:
        spck_bytes = os.urandom(16)

    request = SpcRequest(
        cert_der=bytes(cert_der),
        key_uri=key_uri,
        adam_id=int(adam_id),
        config=config,
        spck=spck_bytes,
        seed=seed,
        now=now,
    )
    result = generate(request)
    data = result.data
    summary = dict(result.summary)
    if tllv_options is not None:
        data = _apply_tllv_options(
            data,
            cert_der=bytes(cert_der),
            spck=spck_bytes,
            options=tllv_options,
            seed=seed,
            container_version=container_version,
        )
        summary['tllv_options'] = tllv_options.describe()
    elif container_version == SPC_V3_VERSION:
        base_parsed = kotone_container.parse_spc(bytes(data), spck=spck_bytes)
        if not base_parsed.get('valid') or base_parsed.get('plaintext_tllv') is None:
            raise SpcError('base SPC failed validation before v3 packaging')
        data, _, _ = build_spc_v3_container(
            bytes(base_parsed['plaintext_tllv']),
            bytes(cert_der),
            master_key=spck_bytes,
        )
    summary['spc_version'] = container_version
    summary['container_len'] = len(data)
    parsed = _parse_with_materials(data, spck_bytes)
    return SpcArtifact(data=data, materials=parsed, summary=summary)


def build_spc_v3_video(
    cert_der: bytes,
    key_uri: str,
    adam_id: int,
    *,
    config: str | None = None,
    spck: bytes | None = None,
    seed: int | None = None,
    now: int | None = None,
    tllv_options: SpcTllvOptions | None = None,
    protocol_version_used: int = 2,
    r2_v3: bytes | None = None,
    sk_r1_v3: bytes | None = None,
    ext_device_auth: bytes | None = None,
    device_identity: bytes | None = None,
    windows_ext_context: bytes | None = None,
) -> SpcArtifact:
    """Build an SPC v3 video container message aligned with Main/4K client options."""
    if tllv_options is None:
        opts = SpcTllvOptions.windows_v3_video(
            protocol_version_used=protocol_version_used,
            ext_device_auth=ext_device_auth,
            device_identity=device_identity,
            r2_v3=r2_v3,
            sk_r1_v3=sk_r1_v3,
            windows_ext_context=windows_ext_context,
        )
    else:
        updates: dict[str, Any] = {}
        if ext_device_auth is not None:
            updates['ext_device_auth'] = ext_device_auth
        if device_identity is not None:
            updates['device_identity'] = device_identity
        if r2_v3 is not None:
            updates['r2_v3'] = r2_v3
        if sk_r1_v3 is not None:
            updates['sk_r1_v3'] = sk_r1_v3
        if windows_ext_context is not None:
            updates['windows_ext_context'] = windows_ext_context
        opts = replace(tllv_options, **updates) if updates else tllv_options
    artifact = build_spc(
        cert_der,
        key_uri,
        adam_id,
        config=config,
        spck=spck,
        seed=seed,
        now=now,
        tllv_options=opts,
        container_version=SPC_V3_VERSION,
    )
    artifact.summary['has_video_session_key'] = bool(opts.r2_v3 and opts.sk_r1_v3)
    return artifact


def inspect_spc(
    spc_bytes: bytes,
    *,
    expected_cert_der: bytes | None = None,
    spck: bytes | None = None,
    private_key: Any | None = None,
) -> dict[str, Any]:
    """Inspect an SPC v2 or v3 message, optionally decrypting and parsing its TLLV payload."""
    try:
        from kotone import inspect_spc as _kotone_inspect_spc
    except ImportError as error:
        raise _kotone_missing_error('inspect an SPC') from error

    raw = bytes(spc_bytes)
    spck_bytes = _require_len(bytes(spck), 16, 'spck') if spck is not None else None
    cert_bytes = bytes(expected_cert_der) if expected_cert_der is not None else None
    try:
        return _kotone_inspect_spc(
            raw,
            expected_cert_der=cert_bytes,
            spck=spck_bytes,
            private_key=private_key,
        )
    except ValueError as error:
        raise SpcError(str(error)) from error


def _parse_with_materials(spc_bytes: bytes, spck: bytes | None) -> SpcMaterials:
    try:
        from kotone import container as kotone_container
        from kotone import session_key as kotone_session_key
        from kotone import tllv as kotone_tllv
    except ImportError as error:
        raise _kotone_missing_error('parse an SPC') from error

    if spck is None:
        raise SpcError('SPCK is required to read back the SPC payload')
    raw = bytes(spc_bytes)
    if len(raw) >= 4 and struct.unpack('>I', raw[:4])[0] == SPC_V3_VERSION:
        parsed = parse_spc_v3_container(raw, master_key=spck)
        if not parsed.get('valid'):
            raise SpcError('SPC v3 failed container validation', checks=parsed.get('checks'))
    else:
        parsed = kotone_container.parse_spc(raw, spck=spck)
        if not parsed.get('valid'):
            raise SpcError('SPC failed kotone container validation', checks=parsed.get('checks'))
    plain = parsed.get('plaintext_tllv')
    if plain is None:
        raise SpcError('SPC payload did not decrypt')

    blocks = kotone_tllv.parse_tllv_stream(plain)
    semantic = {b['tag']: b['value'] for b in blocks if b.get('is_semantic')}
    for tag, name in (
        (TAG_AR, 'AntiReplaySeed'),
        (TAG_SKR1, 'SessionKeyR1'),
        (TAG_R2, 'R2'),
        (TAG_SKR1_INTEGRITY, 'SessionKeyR1Integrity'),
    ):
        if tag not in semantic:
            raise SpcError('SPC is missing a required TLV', block=name)

    anti_replay_seed = semantic[TAG_AR]
    skr1 = semantic[TAG_SKR1]
    r2 = semantic[TAG_R2]
    r1_integrity = semantic[TAG_SKR1_INTEGRITY]
    if len(skr1) != 112:
        raise SpcError('SessionKeyR1 has unexpected length', length=len(skr1))

    dask = kotone_session_key.dfunc(r2)
    plaintext96 = cbc_decrypt(dask, skr1[:16], skr1[16:112])
    sk, hu = plaintext96[0:16], plaintext96[16:36]
    r1, integrity = plaintext96[36:80], plaintext96[80:96]
    if integrity != r1_integrity:
        raise SpcError('SessionKeyR1 integrity does not match its own TLV')
    if len(r1) != R1_LEN:
        raise SpcError('R1 has unexpected length', length=len(r1))

    asset = semantic.get(TAG_ASSET, b'')
    media = semantic.get(TAG_MEDIA_PLAYBACK, b'')
    return SpcMaterials(
        spck=bytes(spck),
        data_iv=bytes(parsed['data_iv']),
        anti_replay_seed=anti_replay_seed,
        r2=r2,
        dask=dask,
        sk=sk,
        hu=hu,
        r1=r1,
        r1_integrity=integrity,
        asset_id=asset.decode('utf-8', 'replace'),
        media_playback_hex=media.hex(),
    )
