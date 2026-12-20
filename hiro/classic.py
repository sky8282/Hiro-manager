"""Pure-Python Classic sinf2 key derivation, asset selection, and chunk verification."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import struct
from typing import Any, Iterable, Mapping, Sequence

from .errors import MediaError, PlaylistError
from .log import get_logger

_log = get_logger("classic")

__all__ = [
    "CLASSIC_BUNDLE_MAGIC",
    "CLASSIC_TRACK_HANDLERS",
    "VIDEO_QUALITIES",
    "VIDEO_QUALITY_ALIASES",
    "ClassicAsset",
    "TrackKeyMaterial",
    "is_classic_vm_available",
    "normalize_video_quality",
    "iv_from_sinf2",
    "sinf2_key_id",
    "sinf2_track_type",
    "parse_video_sinf2",
    "parse_audio_sinf2",
    "derive_video_key_iv",
    "derive_audio_key_iv",
    "derive_text_key_iv",
    "derive_track_key_iv",
    "derive_asset_keys",
    "extract_classic_assets",
    "select_classic_asset",
    "order_classic_assets",
    "verify_classic_chunks",
    "describe_classic_asset",
]

CLASSIC_BUNDLE_MAGIC = b"HCLV0001"
CLASSIC_TRACK_HANDLERS = {"audio": b"soun", "video": b"vide", "subtitle": b"clcp"}
VIDEO_QUALITIES: tuple[str, ...] = ("best", "1080p", "720p", "480p", "sd")
VIDEO_QUALITY_ALIASES: dict[str, str] = {
    "best": "best",
    "highest": "best",
    "auto": "best",
    "1080p": "1080p",
    "1080": "1080p",
    "fhd": "1080p",
    "720p": "720p",
    "720": "720p",
    "hdmv": "720p",
    "hd": "720p",
    "480p": "480p",
    "480": "480p",
    "sd": "sd",
    "sdmv": "sd",
}

_VIDEO_FLAVOR_ORDER: dict[str, tuple[str, ...]] = {
    "best": ("1080p", "hdmv", "720p", "480p", "sdmv"),
    "1080p": ("1080p", "hdmv", "720p", "480p", "sdmv"),
    "720p": ("hdmv", "720p", "1080p", "480p", "sdmv"),
    "480p": ("480p", "sdmv", "hdmv", "720p", "1080p"),
    "sd": ("sdmv", "480p", "hdmv", "720p", "1080p"),
}

_VIDEO_FLAVOR_META: dict[str, tuple[str, str]] = {
    "1080p": ("1080p", "1920x1080"),
    "hdmv": ("720p", "1280x720"),
    "720p": ("720p", "1280x720"),
    "480p": ("480p", "720x480"),
    "sdmv": ("sd", "640x480"),
}

_IV_TAG = b"\x04\x10"
_SINF_BLOCK_TAG = b"\x04\x82\x01\x5c"
# A 04 82 01 5c block is followed by a 12 B preamble: TT(4 BE) || 00000000(4) || key-id(4).
# The trailing key id is bound to the FairPlay keybag that answered the dispatch, so it
# differs per account ("05 00 00 02" for one keybag generation, "05 00 00 06" for another).
# It must never be matched against a fixed constant: doing so hid the block preamble from
# other accounts entirely, which silently degraded track-type detection to sinf id guessing.
_SINF_PREAMBLE_RESERVED = b"\x00\x00\x00\x00"
_TT_TEXT = 0x23
_TT_AUDIO = 0x24
_TT_VIDEO = 0x25
_TT_TO_TRACK: dict[int, str] = {
    _TT_VIDEO: "video",
    _TT_AUDIO: "audio",
    _TT_TEXT: "subtitle",
}

_MASK32 = 0xFFFFFFFF

# Per-account Classic media VM seed (384 B, padded to a 512 B VM slot image).
#
# The Classic video (TT=0x25), audio (TT=0x24), and subtitle (TT=0x23) key derivations
# all start from a per-account 384-byte seed derived from the account's FairPlay keybag
# (IC-Info.sids -> (x16, C384) -> seed expansion). No real account seed is embedded
# in source code; callers supply either an instance-scoped ``ClassicSeedContext``
# (bound by ``Runtime.create`` / CLI ``--state``), process-level account material
# via ``classic_seed.set_account_material()``, or an explicit captured seed via
# ``set_media_d80()`` / ``HIRO_MEDIA_D80`` / ``HIRO_MEDIA_D80_FILE``.
MEDIA_D80_SIZE = 384
_MEDIA_D80_SLOT = 512
_MEDIA_D80: bytes | None = None


def set_media_d80(seed: bytes | bytearray | memoryview) -> None:
    """Bind the process-level fallback 384-byte media VM seed."""
    raw = bytes(seed)
    if len(raw) not in (MEDIA_D80_SIZE, _MEDIA_D80_SLOT):
        raise ValueError(
            f"media d80 seed must be {MEDIA_D80_SIZE} bytes, got {len(raw)}"
        )
    global _MEDIA_D80
    _MEDIA_D80 = raw[:MEDIA_D80_SIZE].ljust(_MEDIA_D80_SLOT, b"\x00")


def media_d80() -> bytes | None:
    """Return the process-level 384-byte fallback seed, or ``None`` if unset."""
    return None if _MEDIA_D80 is None else _MEDIA_D80[:MEDIA_D80_SIZE]


def load_media_d80_file(path: str | os.PathLike[str]) -> bytes:
    """Read a 384-byte seed from ``path``, bind it at process level, and return it."""
    raw = read_media_d80_file(path)
    set_media_d80(raw)
    return raw


def read_media_d80_file(path: str | os.PathLike[str]) -> bytes:
    """Read and validate a 384-byte Classic media VM seed from ``path`` without mutating globals."""
    raw = Path(path).read_bytes()
    if len(raw) not in (MEDIA_D80_SIZE, _MEDIA_D80_SLOT):
        raise ValueError(
            f"media d80 seed must be {MEDIA_D80_SIZE} bytes, got {len(raw)}"
        )
    return raw[:MEDIA_D80_SIZE]


def read_media_d80_env() -> tuple[bytes | None, str | None]:
    """Read a 384-byte fallback seed from ``HIRO_MEDIA_D80`` or ``HIRO_MEDIA_D80_FILE``."""
    hexed = os.environ.get("HIRO_MEDIA_D80", "").strip()
    if hexed:
        raw = bytes.fromhex(hexed)
        if len(raw) not in (MEDIA_D80_SIZE, _MEDIA_D80_SLOT):
            raise ValueError(
                f"HIRO_MEDIA_D80 must decode to {MEDIA_D80_SIZE} bytes, got {len(raw)}"
            )
        return raw[:MEDIA_D80_SIZE], "env:HIRO_MEDIA_D80"
    path = os.environ.get("HIRO_MEDIA_D80_FILE", "").strip()
    if path:
        return read_media_d80_file(path), "env:HIRO_MEDIA_D80_FILE"
    return None, None


def reset_media_d80() -> None:
    """Reset the process-level fallback media seed (re-applying any valid env override)."""
    global _MEDIA_D80
    _MEDIA_D80 = None
    try:
        _apply_media_d80_env()
    except (OSError, ValueError):
        pass


def _apply_media_d80_env() -> None:
    """Bind the seed from ``HIRO_MEDIA_D80`` (hex) or ``HIRO_MEDIA_D80_FILE``."""
    seed, _src = read_media_d80_env()
    if seed is not None:
        set_media_d80(seed)


try:
    _apply_media_d80_env()
except (OSError, ValueError):
    # A malformed override must not break import; leave fallback seed unset.
    pass

# Standard AES-128 S-box & round constants for algebraic schedule verification.
_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)

_VID_M_INV = {
    24: (0xFF, 0x9C, 0x5C, 0xCB, 0x6E, 0xF5, 0x7A, 0xC3),
    16: (0xA6, 0xAC, 0xE6, 0x29, 0x59, 0x68, 0x27, 0x76),
    8:  (0x30, 0x27, 0x08, 0xF9, 0xB1, 0x29, 0x0A, 0xC2),
    0:  (0x32, 0xF1, 0x8A, 0x18, 0x1B, 0xB9, 0x26, 0x09),
}
_VID_G_MASK = (
    (0xC0FDDE6B, 0x07E3C504, 0x70A66E7E, 0x74F9508F),
    (0x0DBC103D, 0x02A5AECD, 0x9D9306D7, 0xECAFDDCD),
    (0xF6EEE087, 0xFAF99D98, 0xF49610F1, 0x05A81B8D),
    (0x20DEC17C, 0xE1CC9C7D, 0x2DB16F4E, 0xAC76BB0A),
    (0x34A1FFF9, 0x190DBB71, 0x89FC453D, 0x4AF1F57E),
    (0x2CEFE866, 0xDCE8585B, 0x5C0DD6F6, 0x42D0E1E1),
    (0xE3B3B1E6, 0x98A68A27, 0xFC33D3F1, 0x9466AFF7),
    (0x37326EED, 0x60C62FAF, 0xF814634D, 0xFDA73ACB),
    (0x9F6A74E8, 0xF269F9EF, 0xA699D8A4, 0xCAD159A2),
    (0x6EF50F79, 0x0FD51D3F, 0xBF51E6F5, 0xAEABAA75),
    (0x859F1AEC, 0xC145B693, 0xF7629780, 0xB4F2FDFE),
)

# Audio VM #2 (TT=0x24) RK88 decoding inverse encoding matrices.
_AUD_M_INV: dict[int, tuple[int, ...]] = {
    24: (0x4E, 0x1F, 0xF9, 0x3E, 0xF6, 0x72, 0x09, 0xFC),
    16: (0x64, 0x2C, 0xEF, 0xEB, 0x11, 0x47, 0x74, 0x6D),
    8:  (0xDC, 0x62, 0xCB, 0x9D, 0x05, 0x4B, 0xC7, 0xA8),
    0:  (0xD2, 0x5F, 0x78, 0xCD, 0x21, 0xBE, 0x39, 0x8F),
}

# Text/Subtitle VM #3 (TT=0x23) RK88 decoding inverse encoding matrices.
_TEXT_M_INV: dict[int, tuple[int, ...]] = {
    24: (0xD6, 0x79, 0x7A, 0x08, 0x8D, 0xC2, 0x75, 0xE6),
    16: (0x6F, 0x2E, 0xD7, 0xE9, 0x57, 0x30, 0xF3, 0x87),
    8:  (0x80, 0x88, 0xA4, 0x3D, 0x1C, 0x7E, 0x9F, 0xD3),
    0:  (0x3F, 0x1B, 0x83, 0x55, 0x6B, 0x26, 0xDA, 0x87),
}

@dataclass(frozen=True)
class TrackKeyMaterial:
    """Derived AES-128 key and IV for a single Classic media track."""

    track_id: int
    track: str
    key: bytes
    iv: bytes
    steps: int = 0

    def to_dict(self) -> dict:
        """Return a JSON-serializable summary of this track key material."""
        return {
            "id": self.track_id,
            "track": self.track,
            "key": self.key.hex(),
            "iv": self.iv.hex(),
            "steps": self.steps,
        }


@dataclass(frozen=True)
class ClassicAsset:
    """Parsed Classic non-fragmented asset entry from subPlaybackDispatch."""

    flavor: str
    url: str
    file_size: int | None
    file_extension: str
    kind: str
    md5: str
    sinfs: tuple[tuple[int, bytes], ...]
    chunks: dict | None
    metadata: dict
    artwork_url: str = ""

    @property
    def is_video(self) -> bool:
        """Return True when this asset carries a video stream (music-video or m4v)."""
        ext = self.file_extension.lower().lstrip(".")
        kind = self.kind.lower()
        flavor = self.flavor.lower()
        return ext == "m4v" or "video" in kind or flavor in _VIDEO_FLAVOR_META


def is_classic_vm_available() -> bool:
    """Return True when Classic sinf2 key derivation is available."""
    return True


# ---- AES-128 algebraic key-schedule helpers ----
def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def _gmul(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _mc_word(w: int) -> int:
    b0, b1, b2, b3 = (w >> 24) & 255, (w >> 16) & 255, (w >> 8) & 255, w & 255
    return (
        ((_gmul(b0, 2) ^ _gmul(b1, 3) ^ b2 ^ b3) << 24)
        | ((b0 ^ _gmul(b1, 2) ^ _gmul(b2, 3) ^ b3) << 16)
        | ((b0 ^ b1 ^ _gmul(b2, 2) ^ _gmul(b3, 3)) << 8)
        | (_gmul(b0, 3) ^ b1 ^ b2 ^ _gmul(b3, 2))
    )


def _imc_word(w: int) -> int:
    b0, b1, b2, b3 = (w >> 24) & 255, (w >> 16) & 255, (w >> 8) & 255, w & 255
    return (
        ((_gmul(b0, 14) ^ _gmul(b1, 11) ^ _gmul(b2, 13) ^ _gmul(b3, 9)) << 24)
        | ((_gmul(b0, 9) ^ _gmul(b1, 14) ^ _gmul(b2, 11) ^ _gmul(b3, 13)) << 16)
        | ((_gmul(b0, 13) ^ _gmul(b1, 9) ^ _gmul(b2, 14) ^ _gmul(b3, 11)) << 8)
        | (_gmul(b0, 11) ^ _gmul(b1, 13) ^ _gmul(b2, 9) ^ _gmul(b3, 14))
    )


def _aes128_expand(key16: bytes) -> list[list[int]]:
    w = [int.from_bytes(key16[4 * i : 4 * i + 4], "big") for i in range(4)]
    for i in range(4, 44):
        t = w[i - 1]
        if i % 4 == 0:
            t = ((t << 8) & _MASK32) | (t >> 24)
            t = (
                (_SBOX[(t >> 24) & 255] << 24)
                | (_SBOX[(t >> 16) & 255] << 16)
                | (_SBOX[(t >> 8) & 255] << 8)
                | _SBOX[t & 255]
            )
            t ^= _RCON[i // 4 - 1] << 24
        w.append(w[i - 4] ^ t)
    return [w[4 * r : 4 * r + 4] for r in range(11)]


def _aes128_eq_dec_schedule(key16: bytes) -> list[list[int]]:
    rk = _aes128_expand(key16)
    return [rk[0]] + [[_imc_word(w) for w in rk[r]] for r in range(1, 10)] + [rk[10]]


def _bswap32(w: int) -> int:
    return ((w & 0xFF) << 24) | ((w & 0xFF00) << 8) | ((w & 0xFF0000) >> 8) | ((w >> 24) & 0xFF)


def _mat8_apply(cols: Sequence[int], x: int) -> int:
    out = 0
    for i in range(8):
        if (x >> i) & 1:
            out ^= cols[i]
    return out


def _apply_uniform8(cols: Sequence[int], w: int) -> int:
    return (
        (_mat8_apply(cols, (w >> 24) & 255) << 24)
        | (_mat8_apply(cols, (w >> 16) & 255) << 16)
        | (_mat8_apply(cols, (w >> 8) & 255) << 8)
        | _mat8_apply(cols, w & 255)
    )


def _apply_diag8(mats_by_shift: Mapping[int, Sequence[int]], w: int) -> int:
    return (
        (_mat8_apply(mats_by_shift[24], (w >> 24) & 255) << 24)
        | (_mat8_apply(mats_by_shift[16], (w >> 16) & 255) << 16)
        | (_mat8_apply(mats_by_shift[8], (w >> 8) & 255) << 8)
        | _mat8_apply(mats_by_shift[0], w & 255)
    )


# ---- sinf2 parsing ----
_PKCS7_DATA_OID = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"


def _read_der_tlv(data: bytes, pos: int, end: int) -> tuple[int, int, int, int] | None:
    """Return ``(tag, val_start, val_end, next_pos)`` for one DER TLV or ``None``."""
    if pos + 2 > end:
        return None
    tag = data[pos]
    lb = data[pos + 1]
    off = pos + 2
    if lb < 0x80:
        length = lb
    else:
        n = lb & 0x7F
        if n == 0 or n > 4 or off + n > end:
            return None
        length = int.from_bytes(data[off : off + n], "big")
        off += n
    val_end = off + length
    if val_end > end:
        return None
    return tag, off, val_end, val_end


def _iter_der_children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    items: list[tuple[int, int, int]] = []
    pos = start
    while pos < end:
        tlv = _read_der_tlv(data, pos, end)
        if tlv is None:
            return []
        tag, vs, ve, pos = tlv
        items.append((tag, vs, ve))
    return items


def _parse_sinf2_der_metadata(data: bytes) -> tuple[bool, bytes | None, int | None, bytes | None]:
    """Extract ``(is_pkcs7_meta, fourcc, user_id, iv16)`` from a PKCS#7 SignedData sinf2 payload."""
    der_start = 0
    if len(data) >= 26 and data[4:8] == b"UUID" and data[24] == 0x30:
        der_start = 24
    elif not data or data[0] != 0x30:
        return False, None, None, None

    outer = _read_der_tlv(data, der_start, len(data))
    if outer is None or outer[0] != 0x30:
        return False, None, None, None
    ci_children = _iter_der_children(data, outer[1], outer[2])
    if len(ci_children) < 2 or ci_children[1][0] != 0xA0:
        return False, None, None, None
    sd_tlv = _read_der_tlv(data, ci_children[1][1], ci_children[1][2])
    if sd_tlv is None or sd_tlv[0] != 0x30:
        return False, None, None, None

    inner_set: tuple[int, int] | None = None
    for tag, vs, ve in _iter_der_children(data, sd_tlv[1], sd_tlv[2]):
        if tag != 0x30:
            continue
        ec_children = _iter_der_children(data, vs, ve)
        if (
            len(ec_children) >= 2
            and ec_children[0][0] == 0x06
            and data[ec_children[0][1] : ec_children[0][2]] == _PKCS7_DATA_OID
            and ec_children[1][0] == 0xA0
        ):
            oct_tlv = _read_der_tlv(data, ec_children[1][1], ec_children[1][2])
            if oct_tlv is None or oct_tlv[0] != 0x04:
                continue
            set_tlv = _read_der_tlv(data, oct_tlv[1], oct_tlv[2])
            if set_tlv is not None and set_tlv[0] == 0x31:
                inner_set = (set_tlv[1], set_tlv[2])
                break
    if inner_set is None:
        return False, None, None, None

    for tag, vs, ve in _iter_der_children(data, inner_set[0], inner_set[1]):
        if tag != 0x30:
            continue
        rec = _iter_der_children(data, vs, ve)
        if len(rec) < 3 or rec[0][0] != 0x02 or rec[1][0] != 0x02 or rec[2][0] != 0x04:
            continue
        rec_type = int.from_bytes(data[rec[0][1] : rec[0][2]], "big")
        rec_ver = int.from_bytes(data[rec[1][1] : rec[1][2]], "big")
        if rec_type != 1 or rec_ver != 1:
            continue
        meta_tlv = _read_der_tlv(data, rec[2][1], rec[2][2])
        if meta_tlv is None or meta_tlv[0] != 0x30:
            return True, None, None, None
        fields = _iter_der_children(data, meta_tlv[1], meta_tlv[2])
        if len(fields) < 2 or fields[0][0] != 0x02 or fields[1][0] != 0x02:
            return True, None, None, None
        fourcc = data[fields[0][1] : fields[0][2]]
        user_id = int.from_bytes(data[fields[1][1] : fields[1][2]], "big")
        iv16: bytes | None = None
        for f_tag, f_vs, f_ve in reversed(fields):
            if f_tag == 0x04 and (f_ve - f_vs) == 16:
                iv16 = data[f_vs:f_ve]
                break
        return True, fourcc, user_id, iv16
    return True, None, None, None


def iv_from_sinf2(sinf2_bytes: bytes) -> bytes:
    """Extract the 16-byte plaintext IV from a Classic sinf2 payload."""
    data = bytes(sinf2_bytes)
    is_pkcs7_meta, _fourcc, _user_id, der_iv = _parse_sinf2_der_metadata(data)
    if is_pkcs7_meta:
        if der_iv is not None:
            return der_iv
        raise MediaError("sinf2 PKCS#7 metadata does not contain a 16-byte IV")
    block_pos, _ = _find_sinf_block(data)
    if block_pos >= 0:
        last = data.rfind(_IV_TAG, 0, block_pos)
    else:
        last = data.rfind(_IV_TAG)
    if last < 0:
        raise MediaError("sinf2 does not contain a 16-byte IV marker (04 10)")
    iv = data[last + 2 : last + 18]
    if len(iv) != 16:
        raise MediaError("sinf2 IV block is shorter than 16 bytes", length=len(iv))
    return iv


def _find_sinf_block(data: bytes) -> tuple[int, int | None]:
    first_valid = -1
    start = 0
    while True:
        pos = data.find(_SINF_BLOCK_TAG, start)
        if pos < 0 or pos + 352 > len(data):
            break
        if first_valid < 0:
            first_valid = pos
        if data[pos + 8 : pos + 12] != _SINF_PREAMBLE_RESERVED:
            start = pos + 1
            continue
        tt = struct.unpack_from(">I", data, pos + 4)[0]
        if tt in _TT_TO_TRACK:
            return pos, tt
        start = pos + 1
    return first_valid, None


def sinf2_key_id(sinf2_bytes: bytes) -> bytes | None:
    """Return the 4 B FairPlay key id carried by the sinf2 block preamble, if present."""
    pos, _tt = _find_sinf_block(bytes(sinf2_bytes))
    if pos < 0 or pos + 352 > len(sinf2_bytes):
        return None
    return bytes(sinf2_bytes[pos + 12 : pos + 16])


def sinf2_track_type(sinf2_bytes: bytes) -> int | None:
    """Return the Classic sinf2 track type (0x25=video, 0x24=audio, 0x23=text/subtitle) if declared."""
    _, tt = _find_sinf_block(bytes(sinf2_bytes))
    return tt


def parse_video_sinf2(sinf2_bytes: bytes) -> tuple[bytes, bytes]:
    """Extract (sinf_iv, sinf_body) inputs for the Classic video sinf2 VM."""
    data = bytes(sinf2_bytes)
    pos, _ = _find_sinf_block(data)
    if pos >= 0 and pos + 352 <= len(data):
        return data[pos + 16 : pos + 32], data[pos + 32 : pos + 352]
    if len(data) < 0x3B9:
        raise MediaError("video sinf2 payload is too short", length=len(data))
    return data[0x399:0x3A9], data[0x3A9:]


def parse_audio_sinf2(sinf2_bytes: bytes) -> tuple[bytes, bytes, bytes]:
    """Extract (iv, sinf_iv, sinf_body) inputs for the Classic audio/subtitle sinf2 VM."""
    data = bytes(sinf2_bytes)
    iv = iv_from_sinf2(data)
    pos, _ = _find_sinf_block(data)
    if pos < 0 or pos + 352 > len(data):
        raise MediaError("audio sinf2 does not contain a complete 04 82 01 5c block")
    return iv, data[pos + 16 : pos + 32], data[pos + 32 : pos + 352]


# ---- Video VM (lifted pure-Python sinf2 -> d98 -> GF(2) E_file -> K0) ----
# ---- Phase A constants (384 bytes total) ----
_VID_C1 = bytes.fromhex("16305faa9ec59f3b27ebbcb3006cbb36")
_VID_K0_FLAT = bytes.fromhex(
    "c3162b25a8bf149d6341b6c430fa8ee2b2ad1fcda817a685469827cc18f8ad01a839c337c160d5dd"
    "8d3d56f63714678cad447b7b430a20dc10ab3b410db0e0074ac327c81a69b4ff37ae04c1d44ddd0c"
    "708f7d8322f65dd580a54c1e102b4ecbb6014549240c3f871ef3620d9d0a0504206577857b9af280"
    "47284f1d9805e2cf08622572c5900e0e1298ab03ddab12493f4f27fcd7f4bedd25c226871ed94a73"
    "e56a25a0935d083787ba365069c71e9fb25d8189720e032668d2223b144a6ee3fbfbea97ed4aecc8"
    "fe1c511460ca6e73b81c5b4902c4944666bf8bc93fe1354b4c4826ecd77d8483f9c8f0398b104bfb"
    "fd1970de5c6061153a084fe2ff8bef464e6b29b5fa8352aa524270683ddda70355b0330f874c5c59"
    "1ed405e66b58f3fce05006a3bc4098f0518a82bf47cf1491d1cdc8f3c3d62653c7bfd1c3562f8212"
    "9f98be79735c98c66a335a56b7233298d4152ad39d300b1d669f9a683562ae35cecc998e694c1bad"
    "dcada5057f67c6e6"
)

# ---- Key-unpacking constants (176 + 704 + 64 = 944 bytes) ----
_VID_BASE_RK = bytes.fromhex(
    "fee40ece00000000000000006b586d58000000000000000000000000bc7ca27c927811cb00000000"
    "58005ad695917091eb1b7ef0b53e78f47c8eb827e7d894d8ca903d1d000000000000000000000000"
    "000000005a539050000000000000000057bdf471b869176a26af0f3a00000000000000007db2bd6b"
    "c677b57ab019d519ce0050a0000000000000000053824682e58e6acc000000000000000000000000"
    "00000000b50e8ee70000000000000000"
)
_VID_RK_DEPS_RAW = bytes.fromhex(
    "35002a0165017a019d0067011100c9006b008c00b600ed002b00e70076006601b000f1006d00c700"
    "75008f00ec005801050179014a00180147018201ba00d7008d0089012600940017018d014800e000"
    "cc00f6007400a5002f007f017000ad000b012901bd00ef004c00ff0062000d015b01790103011801"
    "24014701cf00d70035003e0004017a014a01670111002c005b007d0198003401b500160142006400"
    "f7004e0146016401de00e6002e009f00ea007901dd0018015c004701d700710135007b0163007a01"
    "2f01670111005000460083005e00a900b100d000be00780186004e0121004601de00080115002e00"
    "fd0079011801850147018701d700210135008c0111017a0163016701110061009200f8001a012201"
    "ab00af003000890042015201c4006e0116002e014e00540085004b0165005701c100300123007201"
    "a00045019c00db00a300750167006a00460061019e00a9004b00d00059017801ee00410158005101"
    "510097001000f4008a0081015700aa002d004001a40080013500e10034007a01f900670111003f01"
    "4600ca00a100a900d000dc007d00780179004e013b004601de0032012e003c006f00780038007200"
    "2b01620184000c011e00c000f5007301d9005c012900c80046005301a9003d01d000d5003a007801"
    "4e01740133014601a200de002e000f0117007901fa001801e3004701d7002d013500770013007a01"
    "67016d0111001501a8001e0139016b0168009a00b200f20012005d017f00df005a0028014d009500"
    "fe00790169001801d30047013f00d70035005001fb007a01600167011100200033006e003b015501"
    "c50070013c0177011c00020118005a0109018e014300a70027014301200154010701560149001c01"
    "9900b700d2004f0139001401c2004c014600e5001400a900d0005e011d017801530049018e00e200"
    "da005f013d007b001f0025008100900048018f017e009300"
)

_VID_M_COLS = (
    (0xD1, 0x13, 0x96, 0x51, 0x15, 0xAB, 0x2C, 0xDE),
    (0x03, 0x48, 0xB5, 0xE3, 0x4F, 0xBC, 0x33, 0xE5),
    (0xFA, 0xDC, 0xB2, 0x7A, 0x29, 0x5D, 0x65, 0x54),
    (0xBD, 0x73, 0xCA, 0x08, 0xC1, 0x62, 0x5C, 0xB4),
    (0xE0, 0xA0, 0x05, 0x26, 0x28, 0xAA, 0x11, 0x17),
    (0x3D, 0x7B, 0x89, 0x7A, 0x97, 0xA7, 0x9E, 0x87),
    (0xFE, 0xF5, 0x33, 0x07, 0x6F, 0x54, 0xA8, 0x79),
    (0xE4, 0x0E, 0x7C, 0x93, 0x5B, 0xF2, 0xC5, 0x8F),
)

# ---- Phase D2 permutation (608 bytes) ----
_VID_PERM_RAW = bytes.fromhex(
    "7700270111010b0176008c002b0016014d0039007400de00eb009a00e100310019011c005800cc00"
    "1301fd004e00c9002a00c4007c007500dc00c0005000a900ca0021009d00f600d20011002801a200"
    "cb009e009800ec0000016d007e00810094008f00c800b80004018e00b400ef006900220056001801"
    "3101a600f4000c01b20010003f011600800003015b00ae001501120126019700d60095000a011001"
    "ce003800af008d001b0072008200370134009b006c009600c100e600ed0083006800b900e0002501"
    "0d01d500be00c6001700d4002a018900f900300049006a001c01b5003b013e00270006017a002400"
    "e300d8006f005e002f005c00a0003c017900280008010e0137002f015100bd00c700a70009013b00"
    "f30018003f00870063007100e4002000b00034017b007000ba002c00ee002001c200910001011300"
    "b7001b017300ab00b300d300330152005a0042001400bf001f002900d900f0001d00da001e01f800"
    "0501c5008a00e7002d01db00d1006b00e500a4004c0054002101f7009f00ea00620012003d005f00"
    "230132013e010701a800cf009c004000fa00aa00a1006e00bc00f5005900e20093003d0146004100"
    "3801920044001f016700350099006400d70019001500a30030014f002d00e800b100320060008b00"
    "2b016600fe00430085008600b60023001a00ff009000dd001e001701e9004a002c012201d000f200"
    "7f00650002014b007d005d00ac002600a500fb00550029013600f100240145003c0048003a001a01"
    "0f01350139013300bb003a01cd0036011401ad00c300fc0061002e002e014700250084005300df00"
    "78001d0188005700"
)


def _vid_build_tables():
    spn_sbox = tuple(
        (((197 - 209 * ((x + 38) & 0xFF)) + 131 * ((x ^ 18) * ((x + 38) & 0xFF))) & 0xFF)
        ^ ((85 * pow(x, 6, 256)) & 0xFF)
        for x in range(256)
    )
    k0_blocks = tuple(tuple(_VID_K0_FLAT[16 * i : 16 * i + 16]) for i in range(23))
    rk_deps = tuple(struct.unpack_from("<HH", _VID_RK_DEPS_RAW, 4 * j) for j in range(176))
    perm = struct.unpack("<304H", _VID_PERM_RAW)

    inv_m = []
    for cols in _VID_M_COLS:
        lut = [0] * 256
        for x in range(256):
            y = 0
            for b in range(8):
                if (x >> b) & 1:
                    y ^= cols[b]
            lut[y] = x
        inv_m.append(tuple(lut))

    inv_sbox = [0] * 256
    for i, v in enumerate(_SBOX):
        inv_sbox[v] = i

    td0 = [0] * 256
    td1 = [0] * 256
    td2 = [0] * 256
    td3 = [0] * 256
    for i in range(256):
        s = inv_sbox[i]
        m14 = _gmul(s, 14)
        m9 = _gmul(s, 9)
        m13 = _gmul(s, 13)
        m11 = _gmul(s, 11)
        td0[i] = (m14 << 24) | (m9 << 16) | (m13 << 8) | m11
        td1[i] = (m11 << 24) | (m14 << 16) | (m9 << 8) | m13
        td2[i] = (m13 << 24) | (m11 << 16) | (m14 << 8) | m9
        td3[i] = (m9 << 24) | (m13 << 16) | (m11 << 8) | m14

    return (
        spn_sbox,
        k0_blocks,
        rk_deps,
        perm,
        tuple(inv_m),
        tuple(inv_sbox),
        tuple(td0),
        tuple(td1),
        tuple(td2),
        tuple(td3),
    )


(
    _VID_SPN_SBOX,
    _VID_K0_BLOCKS,
    _VID_RK_DEPS,
    _VID_PERM,
    _VID_INV_M,
    _VID_AES_INV_SBOX,
    _VID_TD0,
    _VID_TD1,
    _VID_TD2,
    _VID_TD3,
) = _vid_build_tables()

_VID_RK_CACHE: dict[bytes, tuple[tuple[int, int, int, int], ...]] = {}


def _vid_derive_rks_eq_words(seed384: bytes) -> tuple[tuple[int, int, int, int], ...]:
    cached = _VID_RK_CACHE.get(seed384)
    if cached is not None:
        return cached

    sbox = _VID_SPN_SBOX
    c1 = _VID_C1
    k0_blocks = _VID_K0_BLOCKS
    d80 = bytearray(400)
    d80[:384] = seed384

    for k in range(1, 24):
        if k == 1:
            p0 = seed384[0]
            k_cur = [
                (p0 if i == 0 else (p0 ^ seed384[i])) ^ c1[i]
                for i in range(16)
            ]
            d80[384:400] = bytes(k_cur)
        else:
            off = 16 * (k - 1)
            pk0 = k0_blocks[k - 2]
            k_cur = [seed384[off + i] ^ pk0[i] for i in range(16)]

        rks = [k0_blocks[k - 1], k_cur]
        for _ in range(6):
            k_cur = [
                ((k_cur[(i + 7) & 15] ^ k_cur[(i + 10) & 15]) + k_cur[(i + 6) & 15] - k_cur[(i + 3) & 15]) & 0xFF
                for i in range(16)
            ]
            rks.append(k_cur)

        base = 16 * k
        s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15 = seed384[base : base + 16]
        for r in range(7):
            rk = rks[r]
            x0 = s0 ^ rk[0]; x1 = s1 ^ rk[1]; x2 = s2 ^ rk[2]; x3 = s3 ^ rk[3]
            x4 = s4 ^ rk[4]; x5 = s5 ^ rk[5]; x6 = s6 ^ rk[6]; x7 = s7 ^ rk[7]
            x8 = s8 ^ rk[8]; x9 = s9 ^ rk[9]; x10 = s10 ^ rk[10]; x11 = s11 ^ rk[11]
            x12 = s12 ^ rk[12]; x13 = s13 ^ rk[13]; x14 = s14 ^ rk[14]; x15 = s15 ^ rk[15]

            s0 = sbox[x0 ^ x4 ^ x8]
            s1 = sbox[x4 ^ x12]
            s2 = sbox[x8 ^ x12]
            s3 = sbox[x12]
            s4 = sbox[x1 ^ x5 ^ x9]
            s5 = sbox[x5 ^ x13]
            s6 = sbox[x9 ^ x13]
            s7 = sbox[x13]
            s8 = sbox[x2 ^ x6 ^ x10]
            s9 = sbox[x6 ^ x14]
            s10 = sbox[x10 ^ x14]
            s11 = sbox[x14]
            s12 = sbox[x3 ^ x7 ^ x11]
            s13 = sbox[x7 ^ x15]
            s14 = sbox[x11 ^ x15]
            s15 = sbox[x15]

        rk7 = rks[7]
        d80[base : base + 16] = bytes((
            s0 ^ rk7[0], s1 ^ rk7[1], s2 ^ rk7[2], s3 ^ rk7[3],
            s4 ^ rk7[4], s5 ^ rk7[5], s6 ^ rk7[6], s7 ^ rk7[7],
            s8 ^ rk7[8], s9 ^ rk7[9], s10 ^ rk7[10], s11 ^ rk7[11],
            s12 ^ rk7[12], s13 ^ rk7[13], s14 ^ rk7[14], s15 ^ rk7[15],
        ))

    base_rk = _VID_BASE_RK
    rk_deps = _VID_RK_DEPS
    inv_m = _VID_INV_M
    rk_bytes = bytearray(176)
    for j in range(176):
        i1, i2 = rk_deps[j]
        v = base_rk[j] ^ d80[i1]
        if i2:
            v ^= d80[i2]
        rk_bytes[j] = inv_m[j & 7][v]

    rk_words = tuple(
        struct.unpack_from(">4I", rk_bytes, 16 * r)
        for r in range(11)
    )
    if len(_VID_RK_CACHE) < 64:
        _VID_RK_CACHE[seed384] = rk_words
    return rk_words


def _vid_aes_cbc_decrypt(iv16: bytes, body320: bytes, rks: tuple[tuple[int, int, int, int], ...]) -> bytes:
    td0, td1, td2, td3 = _VID_TD0, _VID_TD1, _VID_TD2, _VID_TD3
    inv_s = _VID_AES_INV_SBOX
    rk10_0, rk10_1, rk10_2, rk10_3 = rks[10]
    rk0_0, rk0_1, rk0_2, rk0_3 = rks[0]

    p0, p1, p2, p3 = struct.unpack(">4I", iv16)
    out = bytearray(320)
    unpack_from = struct.unpack_from
    pack_into = struct.pack_into

    for off in range(0, 320, 16):
        c0, c1, c2, c3 = unpack_from(">4I", body320, off)
        s0 = c0 ^ rk10_0
        s1 = c1 ^ rk10_1
        s2 = c2 ^ rk10_2
        s3 = c3 ^ rk10_3

        for r in range(9, 0, -1):
            rk_r = rks[r]
            t0 = td0[s0 >> 24] ^ td1[(s3 >> 16) & 0xFF] ^ td2[(s2 >> 8) & 0xFF] ^ td3[s1 & 0xFF] ^ rk_r[0]
            t1 = td0[s1 >> 24] ^ td1[(s0 >> 16) & 0xFF] ^ td2[(s3 >> 8) & 0xFF] ^ td3[s2 & 0xFF] ^ rk_r[1]
            t2 = td0[s2 >> 24] ^ td1[(s1 >> 16) & 0xFF] ^ td2[(s0 >> 8) & 0xFF] ^ td3[s3 & 0xFF] ^ rk_r[2]
            t3 = td0[s3 >> 24] ^ td1[(s2 >> 16) & 0xFF] ^ td2[(s1 >> 8) & 0xFF] ^ td3[s0 & 0xFF] ^ rk_r[3]
            s0, s1, s2, s3 = t0, t1, t2, t3

        w0 = (
            (inv_s[s0 >> 24] << 24)
            | (inv_s[(s3 >> 16) & 0xFF] << 16)
            | (inv_s[(s2 >> 8) & 0xFF] << 8)
            | inv_s[s1 & 0xFF]
        ) ^ rk0_0 ^ p0
        w1 = (
            (inv_s[s1 >> 24] << 24)
            | (inv_s[(s0 >> 16) & 0xFF] << 16)
            | (inv_s[(s3 >> 8) & 0xFF] << 8)
            | inv_s[s2 & 0xFF]
        ) ^ rk0_1 ^ p1
        w2 = (
            (inv_s[s2 >> 24] << 24)
            | (inv_s[(s1 >> 16) & 0xFF] << 16)
            | (inv_s[(s0 >> 8) & 0xFF] << 8)
            | inv_s[s3 & 0xFF]
        ) ^ rk0_2 ^ p2
        w3 = (
            (inv_s[s3 >> 24] << 24)
            | (inv_s[(s2 >> 16) & 0xFF] << 16)
            | (inv_s[(s1 >> 8) & 0xFF] << 8)
            | inv_s[s0 & 0xFF]
        ) ^ rk0_3 ^ p3

        pack_into(">4I", out, off, w0, w1, w2, w3)
        p0, p1, p2, p3 = c0, c1, c2, c3

    return bytes(out)


def _require_slot_seed(seed: bytes | None) -> bytes:
    if seed is not None:
        raw = bytes(seed)
        if len(raw) not in (MEDIA_D80_SIZE, _MEDIA_D80_SLOT):
            raise MediaError(f"media d80 seed must be {MEDIA_D80_SIZE} bytes", length=len(raw))
        return raw[:MEDIA_D80_SIZE].ljust(_MEDIA_D80_SLOT, b"\x00")
    if _MEDIA_D80 is not None:
        return _MEDIA_D80
    raise MediaError(
        "Classic media seed is not configured for this account "
        "(provide IC-Info.sids + device.json, <state>/media_d80.bin, or --d80)"
    )


def _run_video_vm(
    sinf_iv: bytes,
    sinf_body: bytes,
    *,
    d80: bytes | None = None,
    seed: bytes | None = None,
    max_steps: int = 2_000_000,
) -> tuple[bytes, int]:
    del max_steps
    iv = bytes(sinf_iv)
    body = bytes(sinf_body)
    slot_seed = _require_slot_seed(seed if seed is not None else d80)
    if len(iv) != 16:
        raise ValueError(f"sinf_iv must be 16 bytes, got {len(iv)}")
    if len(body) < 320:
        raise ValueError(f"sinf_body must be at least 320 bytes, got {len(body)}")

    rks = _vid_derive_rks_eq_words(slot_seed[:MEDIA_D80_SIZE])
    p = _vid_aes_cbc_decrypt(iv, body[:320], rks)

    w0, w1, w2, w3 = struct.unpack_from(">4I", p, 0)
    a = w0 ^ 0x0B92C955
    b_st = w1 ^ 0x748FA032
    c_st = w2 ^ 0x9E27BA6E
    d_st = w3 ^ 0x9AAE2B07
    mask = _MASK32
    stream = bytearray(304)
    pack_into = struct.pack_into
    for i in range(19):
        b = b_st & 0xF64049FB
        c = c_st & 0xFD89A22F
        d = d_st | 0x3E5AB83A
        t = (((b - c) + d + 0x8482AEDC) * 0x9BAE79BF) & mask
        a_plus = (a + 0x9B652BA8) & mask
        x = (a_plus ^ t ^ 0x44B77984) & mask
        a1 = (x + a_plus) & mask
        c1 = (c - x) & mask
        d1 = (d ^ x) & mask
        o = ((((x ^ c1) ^ 0x5E1ABEB5) - d1 - a1) + 0x08A40BF3) & mask
        a = o
        b_st = (o ^ c1) & mask
        c_st = (d1 - o) & mask
        d_st = (a1 - o) & mask
        pack_into(">4I", stream, 16 * i, a, b_st, c_st, d_st)

    state = bytearray(320)
    for i in range(16):
        state[i] = p[i] ^ 0x28
    perm = _VID_PERM
    for j in range(304):
        state[16 + j] = p[perm[j]] ^ stream[j] ^ 0x28
    return bytes(state), 0


def _d98_pair_indices(r: int, j: int) -> tuple[int, int]:
    w0 = 4 + (10 - r) * 4 + j
    if r >= 7:
        w1 = 48 + (10 - r) * 4 + j
    elif r <= 1:
        w1 = 64 + (1 - r) * 4 + j
    else:
        w1 = 76 + j
    return w0, w1


def _d98_to_x44(d98_bytes: bytes) -> list[list[int]]:
    dw = struct.unpack_from("<80I", d98_bytes, 0)
    return [
        [
            _bswap32(dw[_d98_pair_indices(r, j)[0]] ^ dw[_d98_pair_indices(r, j)[1]]) ^ _VID_G_MASK[r][j]
            for j in range(4)
        ]
        for r in range(11)
    ]


def _d98_to_k0(d98_bytes: bytes) -> bytes:
    x44 = _d98_to_x44(d98_bytes)
    cols_192: list[int] = []
    for col in range(8):
        for row in range(8):
            e_basis = [0] * 8
            e_basis[col] = 1 << row
            dk0 = [_apply_diag8(_VID_M_INV, _apply_uniform8(e_basis, x44[0][j])) for j in range(4)]
            dk1 = [_apply_diag8(_VID_M_INV, _apply_uniform8(e_basis, x44[1][j])) for j in range(4)]
            dk9 = [_apply_diag8(_VID_M_INV, _apply_uniform8(e_basis, x44[9][j])) for j in range(4)]
            dk10 = [_apply_diag8(_VID_M_INV, _apply_uniform8(e_basis, x44[10][j])) for j in range(4)]
            k1 = [_mc_word(w) for w in dk1]
            k9 = [_mc_word(w) for w in dk9]
            eqs = [k1[j] ^ dk0[j] ^ k1[j - 1] for j in range(1, 4)] + [
                dk10[j] ^ k9[j] ^ dk10[j - 1] for j in range(1, 4)
            ]
            packed = 0
            for idx, w in enumerate(eqs):
                packed |= w << (32 * idx)
            cols_192.append(packed)

    rows = [[(cols_192[c] >> r) & 1 for c in range(64)] for r in range(192)]
    piv = 0
    piv_cols: list[int] = []
    for c in range(64):
        found = next((r for r in range(piv, 192) if rows[r][c]), None)
        if found is None:
            continue
        rows[piv], rows[found] = rows[found], rows[piv]
        for r in range(192):
            if r != piv and rows[r][c]:
                for k in range(c, 64):
                    rows[r][k] ^= rows[piv][k]
        piv_cols.append(c)
        piv += 1

    free_cols = [c for c in range(64) if c not in piv_cols]
    basis: list[list[int]] = []
    for fc in free_cols:
        vec = [0] * 64
        vec[fc] = 1
        for idx, pc in enumerate(piv_cols):
            vec[pc] = rows[idx][fc]
        basis.append([sum(vec[col * 8 + row] << row for row in range(8)) for col in range(8)])

    if not basis:
        # The output stops satisfying the AES-128 key-schedule relations whenever the
        # d80 seed it ran with belongs to a different FairPlay keybag than the sinf2. The
        # seed is per-account key material, not a library constant.
        raise MediaError(
            "video sinf2 was not wrapped for this account's FairPlay keybag "
            "(no AES-128 key-schedule solution; seed/keybag mismatch)",
            dim=0,
        )
    if len(basis) > 12:
        raise MediaError("unexpected GF(2) nullspace dimension for video sinf2", dim=len(basis))

    matches: list[bytes] = []
    for mask in range(1, 1 << len(basis)):
        e_cand = [0] * 8
        for bi, bvec in enumerate(basis):
            if (mask >> bi) & 1:
                for c in range(8):
                    e_cand[c] ^= bvec[c]
        dk = [[_apply_diag8(_VID_M_INV, _apply_uniform8(e_cand, x44[r][j])) for j in range(4)] for r in range(11)]
        k0 = b"".join(w.to_bytes(4, "big") for w in dk[0])
        if dk == _aes128_eq_dec_schedule(k0):
            matches.append(k0)
    if len(matches) != 1:
        raise MediaError("video sinf2 failed AES-128 key-schedule verification", matches=len(matches))
    return matches[0]


def _resolve_media_seed(sinf2_bytes: bytes, *, seed_context: Any = None) -> bytes:
    """Return the per-account 384-byte seed for ``sinf2_bytes`` or raise ``MediaError``."""
    from . import classic_seed

    if seed_context is not None:
        try:
            seed = seed_context.resolve_seed(sinf2_bytes)
        except Exception as exc:
            raise MediaError("classic account seed derivation failed", detail=str(exc)) from exc
        if seed is not None:
            return seed
        raise MediaError(
            "Classic media seed is not configured for this account "
            "(provide IC-Info.sids + device.json, <state>/media_d80.bin, or --d80)"
        )
    if classic_seed.account_material_bound():
        try:
            seed = classic_seed.resolve_seed_for_sinf2(sinf2_bytes)
        except Exception as exc:
            raise MediaError("classic account seed derivation failed", detail=str(exc)) from exc
        if seed is not None:
            return seed
    if _MEDIA_D80 is not None:
        return _MEDIA_D80[:MEDIA_D80_SIZE]
    raise MediaError(
        "Classic media seed is not configured for this account "
        "(provide IC-Info.sids + device.json, <state>/media_d80.bin, or --d80)"
    )


def derive_video_key_iv(sinf2_bytes: bytes, *, seed_context: Any = None) -> tuple[bytes, bytes, int]:
    """Derive (key16, iv16, vm_steps) for a Classic video track from its sinf2 payload."""
    tt = sinf2_track_type(sinf2_bytes)
    if tt is not None and tt != _TT_VIDEO:
        raise MediaError("sinf2 track type is not video", track_type=tt)
    iv = iv_from_sinf2(sinf2_bytes)
    sinf_iv, sinf_body = parse_video_sinf2(sinf2_bytes)
    d98, steps = _run_video_vm(
        sinf_iv, sinf_body, seed=_resolve_media_seed(sinf2_bytes, seed_context=seed_context)
    )
    key = _d98_to_k0(d98)
    return key, iv, steps


# ---- Audio/Subtitle RK88 algebraic decoder (RK88 -> K0) ----
def _find_rk88_pairs(groups: list[list[int]]) -> list[tuple[int, int, int]]:
    # Fast greedy pass first; fall back to exact perfect-matching search if a triple collision occurs.
    compat: list[list[tuple[int, int]]] = [[] for _ in range(22)]
    for i in range(22):
        gi = groups[i]
        for j in range(i + 1, 22):
            gj = groups[j]
            x0 = gi[0] ^ gj[0]
            if (gi[1] ^ gj[1]) == x0 and (gi[2] ^ gj[2]) == x0 and (gi[3] ^ gj[3]) == x0:
                compat[i].append((j, x0))
                compat[j].append((i, x0))
    pairs: list[tuple[int, int, int]] = []
    used: set[int] = set()
    for i in range(22):
        if i in used:
            continue
        for j, xor_val in compat[i]:
            if j > i and j not in used:
                pairs.append((i, j, xor_val))
                used.add(i)
                used.add(j)
                break
    if len(pairs) == 11:
        return pairs
    matched: list[tuple[int, int, int]] = []
    taken: set[int] = set()

    def _bt(idx: int) -> bool:
        while idx < 22 and idx in taken:
            idx += 1
        if idx == 22:
            return len(matched) == 11
        taken.add(idx)
        for j, xor_val in compat[idx]:
            if j > idx and j not in taken:
                taken.add(j)
                matched.append((idx, j, xor_val))
                if _bt(idx + 1):
                    return True
                matched.pop()
                taken.remove(j)
        taken.remove(idx)
        return False

    if _bt(0):
        return matched
    raise MediaError("audio RK88 pairing failed", pairs=len(pairs))


def _find_rk88_chains(groups: list[list[int]], reps: list[int]) -> list[list[int]]:
    adj: dict[int, list[int]] = {}
    indeg: dict[int, int] = {r: 0 for r in reps}
    total_edges = 0
    for a in reps:
        ga = groups[a]
        for b in reps:
            if a == b:
                continue
            gb = groups[b]
            d1 = gb[1] ^ gb[0] ^ ga[1]
            if (gb[2] ^ gb[1] ^ ga[2]) == d1 and (gb[3] ^ gb[2] ^ ga[3]) == d1:
                adj.setdefault(a, []).append(b)
                indeg[b] = indeg.get(b, 0) + 1
                total_edges += 1
    if total_edges == 0:
        raise MediaError(
            "audio sinf2 was not wrapped for this account's FairPlay keybag "
            "(RK88 chain has no valid edges; seed/keybag mismatch)",
            edges=0,
            starts=0,
        )
    starts = [r for r in adj if indeg.get(r, 0) == 0]
    if len(starts) == 1 and all(len(vs) == 1 for vs in adj.values()):
        chain = [starts[0]]
        seen = {starts[0]}
        while chain[-1] in adj:
            nxt_node = adj[chain[-1]][0]
            if nxt_node in seen:
                break
            seen.add(nxt_node)
            chain.append(nxt_node)
        if len(chain) == 9:
            return [chain]
    # General simple-path search handles accidental spurious edges or cycles.
    ordered_roots = starts + [r for r in adj if r not in starts]
    chains: list[list[int]] = []

    def _dfs(node: int, path: list[int], visited: set[int]) -> None:
        if len(path) == 9:
            chains.append(list(path))
            return
        for nb in adj.get(node, ()):
            if nb not in visited:
                visited.add(nb)
                path.append(nb)
                _dfs(nb, path, visited)
                path.pop()
                visited.remove(nb)

    for root in ordered_roots:
        _dfs(root, [root], {root})
    if not chains:
        raise MediaError("audio RK88 chain start ambiguous", starts=len(starts), edges=total_edges)
    return chains


def _decode_rk88(rk88: Sequence[int], m_inv: Mapping[int, Sequence[int]]) -> bytes:
    groups = [list(rk88[4 * g : 4 * g + 4]) for g in range(22)]
    pairs = _find_rk88_pairs(groups)
    reps = [p[0] for p in pairs]
    chains = _find_rk88_chains(groups, reps)
    for chain in chains:
        rem = [r for r in reps if r not in chain]
        if len(rem) != 2:
            continue
        g1 = groups[chain[0]]
        dk0_1 = _mc_word(_apply_diag8(m_inv, g1[1] ^ g1[0]))
        dk0_2 = _mc_word(_apply_diag8(m_inv, g1[2] ^ g1[1]))
        dk0_3 = _mc_word(_apply_diag8(m_inv, g1[3] ^ g1[2]))
        for r0_id, r10_id in ((rem[0], rem[1]), (rem[1], rem[0])):
            g0 = groups[r0_id]
            c0_1 = _apply_diag8(m_inv, g0[1]) ^ dk0_1
            c0_2 = _apply_diag8(m_inv, g0[2]) ^ dk0_2
            c0_3 = _apply_diag8(m_inv, g0[3]) ^ dk0_3
            if not (c0_1 == c0_2 == c0_3):
                continue
            dk0_0 = _apply_diag8(m_inv, g0[0]) ^ c0_1
            k0 = b"".join(w.to_bytes(4, "big") for w in (dk0_0, dk0_1, dk0_2, dk0_3))
            sched = _aes128_eq_dec_schedule(k0)
            order = [r0_id] + chain + [r10_id]
            ok_rounds = 0
            for r_idx, gid in enumerate(order):
                ms = [_apply_diag8(m_inv, groups[gid][j]) ^ sched[r_idx][j] for j in range(4)]
                if len(set(ms)) == 1:
                    ok_rounds += 1
            if ok_rounds == 11:
                return k0
    raise MediaError("audio RK88 failed AES-128 key-schedule verification")


def _decode_audio_rk88(rk88: Sequence[int]) -> bytes:
    return _decode_rk88(rk88, _AUD_M_INV)


def _decode_text_rk88(rk88: Sequence[int]) -> bytes:
    return _decode_rk88(rk88, _TEXT_M_INV)


# ---- Subtitle/Text VM #3 (lifted pure-Python sinf2 -> RK88 -> K0) ----
_TEXT_EQ_MAP = tuple(
    struct.unpack_from("<HHB", raw, 5 * i)
    for raw in (base64.b64decode("twCZAABPAdIAADkAFAEATAHCAADlAAgAJxQAYAAAXgExAAAdAcsAAE4BUwCCRgHiAJPeAF8BuC4APQCZeQElALIYAYEAQkcBSAEY1wB+AEJQAUAAAPsAfAEAYAGmAAAgAGkBAG4AMwAAOwFVAQDFAHABADwBdwEAAgFOARlaAUYBhAkB3gBaQwAuAEd5AScBaRgBVAHjRwFWAW7XABwB43oAdwAABgATAJ8yAG0BAIIAFQEAqAAeAQA5AWsBAGgAmgAAsgDyAAASAF0BAH8A3wAAKAFaAABNAJUAAL8A/gAAEwFpAACuANMAAOkAPwAAwAAeAABzAfUAANkAXAEAyAApAADOAFMBAB0APQEAJwDVAABmADoAAE4BdAHGRgEzAXfeAKIAtS4ADwF6FwB5AbD6ABgBGeMARwHVLQHXABnwAOEAAAEBNAAA2AD5AAAqAD8BAMoAMQEAoQA3AQDcACIAAH0ARAEAgAB5AABEADsAACMBMgEAwwA8AABvAHgAAHIAOAAAYgErAQAMAYQAADUARQGMegGcABdnAXUB/BEAZwCW1gBhAQCIAJ4AAAQASwCevABZAQBBAe4AAFgAUQEAlwBRAAD0ABAAAHkBigC3GAGqAMZHAS0AO9cApADGNQAMAMp6AREBkGcBYwE9EQBhAB34AJIAABoBIgEAqwCvAAAwAIkAAE4BUgGRRgHEAGLeABYAfS4AVAB1eQFLAXQYAWUAJkcBMAHp1wByASZPAHsBABsBYwAAGQEvAQBFAFAAAIMARgC1XgCpAD6xANAAeL4AeAH0hgDrAAAhAFYAAAgBUgAAFQBvAQD9AAoBAAUAswDFBwAAATshAfwAAKwAPgAAVQAEAQCbAEoBANQALAAARgBbAA+pADQBt9AAtQCeeAFkAPxOAfcAWEYBZAEA3gDmAFouAJ8A1nkB6gCVGAHdAJFHAVwAcNcAcQGRCQCNAOsmAJQAABcBDQBsSADgAAD2AMwAAHQApQAAfwEvAABwAK0AACkBTgHo7wBGAW9MAN4Aqw0BLgAyeQFbAbwYAQMBfEcBJAGi1wDPAHwqAbsAAGUB8wAAnQB2AQDJAA4BAGsARgB9tgCpAOcrANAAEHYAeAF+TgGwADNGAccAvd4AjwC1LgBYAfcQAQUBAGwBSgAANQECAF9sALoAAA=="),)
    for i in range(176)
)


def _text_build_mat_luts() -> tuple[bytes, ...]:
    raw = bytes.fromhex("7b6674e81fdc6c099a9b13be3879bccc2be6558b5bb08e0989950708ab51e47d3efa3ad87ec803ca0abf615a90a0dd5456613f34cefdd189a4feab5774e56926")
    luts: list[bytes] = []
    for m in range(8):
        cols = raw[8 * m : 8 * (m + 1)]
        lut = bytearray(256)
        for x in range(256):
            v = 0
            for b in range(8):
                if (x >> b) & 1:
                    v ^= cols[b]
            lut[x] = v
        luts.append(bytes(lut))
    return tuple(luts)


_TEXT_M_INV_LUTS = _text_build_mat_luts()
_TEXT_PERM = list(range(16)) + [v + 16 for v in struct.unpack("<304H", base64.b64decode("2wBrAAIBJQGBALQA6wBGAC8BswBdALEAEgB5APcA4QAlALoAygARAOAAwADoAFMALwCqACgBVADJALAAEAEeAc4ASQDQACYAXgAcAIcAZwCYALgAqwCFALIALQGXAMcAbQAAAYYACgFiAKgAPQAqAP0AUQDfAH8AVwAmAQ0BSwAdAf8AXwBVAD4AMgAAACsBIgCUAJ4AoACVAB0A0gAUANoADgCJAJkAwQCRACwABAEoABAAoQA3AOUAGQFxABUApQAhACMBzQAFAfYALgAHAEMAzAC+AFkAnADnAEgAWwA1AFwABAADAfIAywBgAI8ARQAFAPQAtgANAAkAnQATAEEAfgBjAM8AIgG5ABUBbAByAMQArADxAGkA6QAxAO8AJAFhACEB7QAwAK8AAQEuASkBtwAzAHoA2QAbAUoAQABEAFYAdQCCAN0ArQCLAH0AjQAqAfMAfAAOARwB2ACkABQBLAEPAWQAuwBvAAwAUABzANQAOwD6AGgAGwAHAW4A0QA/ALwA8AB4APUAwgAjABIBOQCEAKYACAADADQAvwAaAQoAogB7AE4ACAH5AMYAigAeAEcACwDIAFIATQDeAOwA6gCbAAEA/gDXACcAKQDcABgAwwACAJMATAAZAFoAGgBCAHYAvQCaAJ8AFwFPAKcALQAfAREBFgGWAHcA5ACQAJIANgBmADoAZQDuACsA5gDjAK4AIADiACQAWADVAHAAqQAPAGoAGAEGAHQAjAAnAdMAHwD4AI4AFgD7AIgAPACDAIAA1gAMAaMAEwEgAQYBCwHFABcACQH8ADgAtQA="))]
_TEXT_K4 = bytes.fromhex("cd3880e71ba8c435e9df5d41d6011da5")
_TEXT_CA = (0xD9, 0x8E, 0x7F, 0xA0, 0x4E, 0xFA, 0x87, 0x0B)
_TEXT_CB = (0xD5, 0xBE, 0xD7, 0x0F, 0xCF, 0xA1, 0xFC, 0x92)
_TEXT_S5_ROUNDS = (
    (16,  192, 15,  5, 0x3B103322, 0x73F2346D, bytes.fromhex("d9ad5bb7b96e50021785cb642283ee72")),
    (32,  208, 12,  9, 0x9D7B0953, 0x0080D01C, bytes.fromhex("e76605daed91e33feaad0939d018669c")),
    (48,  224, 10, 11, 0xDB1214F7, 0xEE9417C0, bytes.fromhex("e64191c11f9debf2ee3c02051f66d845")),
    (64,  240, 16,  4, 0x87A176D5, 0x83B21B50, bytes.fromhex("aa509b869aeb62681e269edf73c62f15")),
    (80,  304, 17,  6, 0xFE5096F6, 0x6A1A3FF9, bytes.fromhex("a2046d4f0f0a2a7a55412eede95939a4")),
    (96,  304,  0,  8, 0xD92B1193, 0xB15A86F3, bytes.fromhex("2c0c0b6e6d8af8e72fd10c61875d3e99")),
    (112, 304, 20,  3, 0x3EFD6744, 0x36BC83E2, bytes.fromhex("f80a906059ba6aabe2818fef04cc2f9d")),
    (128, 304,  2, 13, 0x3B93B446, 0x21174563, bytes.fromhex("679282950432e192b4f7901adaa9bb92")),
    (144, 304,  1, 19, 0xC3A56E88, 0x192E7E71, bytes.fromhex("79564f8a91d1e1fdc78414db2a9734e0")),
    (160, 256,  7, 18, 0xC358BE98, 0xA5557F44, bytes.fromhex("7ee900012174fd6d948354226b83a711")),
    (176, 272, 21, 14, 0xC4DB5194, 0x11203308, bytes.fromhex("f09570b9240550a4cea4362d5ed07780")),
)

_TEXT_RK_CACHE: dict[bytes, tuple[tuple[int, int, int, int], ...]] = {}


def _text_derive_eq_rks(seed384: bytes) -> tuple[tuple[int, int, int, int], ...]:
    cached = _TEXT_RK_CACHE.get(seed384)
    if cached is not None:
        return cached

    buf = bytearray(384)
    p0 = seed384[0]
    buf[0] = p0
    c_init = _VID_C1
    h = [p0 ^ c_init[0]] + [0] * 15
    for i in range(1, 16):
        v = p0 ^ seed384[i]
        buf[i] = v
        h[i] = v ^ c_init[i]

    q = _VID_SPN_SBOX
    k0_blocks = _VID_K0_BLOCKS
    for k in range(1, 24):
        cur = seed384[16 * k : 16 * (k + 1)]
        rk = k0_blocks[k - 1]
        x = [cur[i] ^ rk[i] for i in range(16)]
        s = [0] * 16
        for c in range(4):
            a, b, cc, d = x[c], x[4 + c], x[8 + c], x[12 + c]
            s[c] = q[a ^ b ^ cc]
            s[4 + c] = q[b ^ d]
            s[8 + c] = q[cc ^ d]
            s[12 + c] = q[d]
        hk = h
        for _ in range(6):
            t = [s[4 * c + r] ^ hk[4 * r + c] for r in range(4) for c in range(4)]
            for c in range(4):
                a, b, cc, d = t[c], t[4 + c], t[8 + c], t[12 + c]
                s[c] = q[a ^ b ^ cc]
                s[4 + c] = q[b ^ d]
                s[8 + c] = q[cc ^ d]
                s[12 + c] = q[d]
            hk = [
                (((hk[(i + 10) & 15] ^ hk[(i + 7) & 15]) + hk[(i + 6) & 15] - hk[(i + 3) & 15]) & 0xFF)
                for i in range(16)
            ]
        off = 16 * k
        for r in range(4):
            for c in range(4):
                buf[off + 4 * r + c] = s[4 * c + r] ^ hk[4 * r + c]
        h = x

    luts = _TEXT_M_INV_LUTS
    eq_map = _TEXT_EQ_MAP
    rks: list[tuple[int, int, int, int]] = []
    idx = 0
    for _ in range(11):
        words: list[int] = []
        for col in range(4):
            base_lut = 0 if (col & 1) == 0 else 4
            w = 0
            for row in range(4):
                a_i, b_i, c_i = eq_map[idx]
                idx += 1
                w = (w << 8) | luts[base_lut + row][buf[a_i] ^ buf[b_i] ^ c_i]
            words.append(w)
        rks.append((words[0], words[1], words[2], words[3]))

    # Store in reversed order to reuse _vid_aes_cbc_decrypt (which applies rks[10]..rks[0]).
    rk_tuple = tuple(reversed(rks))
    if len(_TEXT_RK_CACHE) < 64:
        _TEXT_RK_CACHE[seed384] = rk_tuple
    return rk_tuple


def _run_text_vm(
    sinf_iv: bytes,
    sinf_body: bytes,
    *,
    d80: bytes | None = None,
    seed: bytes | None = None,
    max_steps: int = 10_000_000,
) -> tuple[list[int], int]:
    del max_steps
    iv = bytes(sinf_iv)
    body = bytes(sinf_body)
    slot_seed = _require_slot_seed(seed if seed is not None else d80)
    if len(iv) != 16:
        raise ValueError(f"sinf_iv must be 16 bytes, got {len(iv)}")
    if len(body) < 320:
        raise ValueError(f"sinf_body must be at least 320 bytes, got {len(body)}")

    eq_rks = _text_derive_eq_rks(slot_seed[:MEDIA_D80_SIZE])
    h2_pre = _vid_aes_cbc_decrypt(iv, body[:320], eq_rks)

    h2 = bytearray(h2_pre[p] for p in _TEXT_PERM)
    w0, w1, w2, w3 = struct.unpack(">4I", bytes(h2[i] ^ _TEXT_K4[i] for i in range(16)))
    m32 = _MASK32
    unpack_from = struct.unpack_from
    pack_into = struct.pack_into
    for blk in range(1, 20):
        a0 = w0 & 0x84465EFF
        a1 = w1 & 0x3F9909B2
        a2 = w2 ^ 0x402EE900
        a3 = w3 | 0xD0623C75
        t1 = ((((a3 + a1) & m32) ^ 0xB851DB16) + 0xB0E02C5C) & m32
        t2 = (a2 + t1) & m32
        t3 = ((a0 ^ t2) + 0x33BFC7AF) & m32
        d1 = (a1 - t3) & m32
        d2 = (a2 - t3) & m32
        u = (((d2 + (d1 ^ t3)) & m32) - 0x54B5BC05) & m32
        v = a0 ^ t3
        w0 = (v ^ u ^ 0x8EB846BE) & m32
        w1 = (w0 + d1) & m32
        w2 = (w0 + d2) & m32
        w3 = (v ^ w0) & m32
        off = 16 * blk
        x0, x1, x2, x3 = unpack_from(">4I", h2, off)
        pack_into(">4I", h2, off, x0 ^ w0, x1 ^ w1, x2 ^ w2, x3 ^ w3)

    mat_a = [h2[288 + i] ^ h2[304 + i] ^ _TEXT_CA[i] for i in range(8)]
    mat_b = [h2[296 + i] ^ h2[312 + i] ^ _TEXT_CB[i] for i in range(8)]
    mat_c = [_mat8_apply(mat_a, b) for b in mat_b]
    h1 = bytes(_mat8_apply(mat_c, x) for x in range(256))

    rk = [0] * 88
    for base, partner, ga, gb, ca, diff, kin in _TEXT_S5_ROUNDS:
        cb = ca ^ diff
        for j in range(4):
            off = 4 * j
            w = (
                (h1[h2[base + off] ^ h2[partner + off] ^ kin[off]] << 24)
                | (h1[h2[base + off + 1] ^ h2[partner + off + 1] ^ kin[off + 1]] << 16)
                | (h1[h2[base + off + 2] ^ h2[partner + off + 2] ^ kin[off + 2]] << 8)
                | h1[h2[base + off + 3] ^ h2[partner + off + 3] ^ kin[off + 3]]
            )
            rk[ga * 4 + j] = w ^ ca
            rk[gb * 4 + j] = w ^ cb
    return rk, 0


def derive_text_key_iv(
    sinf2_bytes: bytes, *, max_steps: int = 10_000_000, seed_context: Any = None
) -> tuple[bytes, bytes, int]:
    """Derive (key16, iv16, block_steps) for a Classic text/subtitle track (TT=0x23)."""
    tt = sinf2_track_type(sinf2_bytes)
    if tt is not None and tt != _TT_TEXT:
        raise MediaError("sinf2 track type is not text/subtitle", track_type=tt)
    iv, sinf_iv, sinf_body = parse_audio_sinf2(sinf2_bytes)
    rk, steps = _run_text_vm(
        sinf_iv, sinf_body, max_steps=max_steps,
        seed=_resolve_media_seed(sinf2_bytes, seed_context=seed_context),
    )
    key = _decode_text_rk88(rk)
    return key, iv, steps


# ---- Audio VM #2 (lifted pure-Python sinf2 -> RK88 -> K0) ----
_AUD_SEED_MASK384: bytes = bytes.fromhex("162649bc88d3892d31fdaaa5167aad20") + _VID_K0_FLAT
_AUD_DRK_SPECS396: bytes = bytes.fromhex(
    "996e497b9a83a230a646ca514805cd6b47bc53923a12a7ed6b8f3d1f4a0482f4"
    "00a99f4935a0eed30bf66c041033dcecac5a0c2ecfbb029d1ad5ea2da18b2127"
    "f362a47ad4ea358e35ee4cd07bb66d848aa83ce65c8b46932c79129cfe31ea0d"
    "a58b26fef2a6c138ede88f6b1e6ad4d3cbf56c8414cea676e879a29a0e33cde8"
    "0699b94894c18717e644d2374ea7c99635c2d1d09bef6c849fca6286ba29825b"
    "1fa27900ed203252268f616ff2cac17854ec3586358a72d27bb66e8433d6c222"
    "f2446009afac419d62317ac99b0b7a01145d51d5022800520cc8e18a686c6c18"
    "9c4624a512f90a5a22bc4ea512336ac19b0b2a859696b91a0ce608b94ff68ed9"
    "98f165112883d01ef1b220962f9b869c8630ea0d610517fdf216c078e0e8b590"
    "3e585521b849290b6a46b6a4a2590b1a19bc03ee1d22abc05c864fea7c76e9c6"
    "250ebab8096a98d07bf16c0424ccecd129f5e22f9c56299dbe33cac49b8b864d"
    "b7da184852ed8d67355496d5dbe96c846446d6a4b2b5029a1dbcb09c1e33fac8"
    "9b0bac05f32ac128e0a8ae6b"
)
_AUD_DRK_C0_176: bytes = bytes.fromhex(
    "000000007884e35b0000000000000000b6fa5396000000008cdfb8ff2d9c46f0"
    "9f00d52c000000008d56ffafb9eb8fd8a2698002000000000000000000000000"
    "1aba39970000000000000000aed35618952ab244000000009239b38c00000000"
    "000000001e64cdb66d5e909000000000000000000000000033fa694aff43786c"
    "0000000026b02d220000000000000000fcc2d946000000005169ff6f00000000"
    "5c1a380369fdcefadeba9c78d717714a"
)
_AUD_PERM304_PACKED: bytes = bytes.fromhex(
    "b05ea270e9e553b9603f762d2cb4281915295b388969d1c4cc256f900e1219f4"
    "b3dfb88b23352089144859c5506a5c9530128e0e3327274aee538472c598376d"
    "30866459e40c1a92ab104293d92e830a895032a50ce1898f9b9b4a48d432e9c3"
    "a3c32933d944b891e81c104177fe7dcbf9c4123630361a959267ed820471c208"
    "12ab372cca9c691a454284804adfa10eda54d1a3f10c4f1e9d2f2c18ace1f35e"
    "4240bc2c4e8ca14b8e966cfce26c68388bc91238588e8d3071654d409e8e6046"
    "8bd72dc92f5cee286242678e02ce0902c358f1b763e0368e328af5aaf6055817"
    "4aad7208c1c721c8a414b73cf43104af278e4da7b864b467ec9aa987051975d4"
    "94aa922f72887289e8412de69f933040bd03c88dcc90329df47cb0f5688fa82a"
    "205d344b372a1f3859a4d645b45361190b106958f9d1619321bb8d2d8fbca299"
    "858734422b9da993f451e13c5a7562a99c81a1e64e64"
)
_AUD_CA: tuple[int, ...] = (0x0E, 0x42, 0x8E, 0x7B, 0x30, 0xFD, 0xA2, 0x2A)
_AUD_CB: tuple[int, ...] = (0x92, 0x86, 0xAA, 0x37, 0xFE, 0xCE, 0x50, 0xEE)
_AUD_GROUPS11: tuple[tuple[int, int, int, int, bytes, int, int], ...] = (
    ( 8, 14,  1, 12, bytes.fromhex("49343ddc6f3cc07056126475a8a8f146"), 0xB270F23F, 0xB42AD747),
    ( 1, 10,  2, 13, bytes.fromhex("9ce4528c7ae1fab60c332082c765c2a4"), 0x855BF259, 0x1CB3E9F8),
    ( 4, 16,  3, 14, bytes.fromhex("63480bb7706afa98b4713acc10f8bb85"), 0xABB6622A, 0x6A4BB27C),
    (13, 18,  4, 15, bytes.fromhex("cc2b06a8c85e129c585e3ed3387c9f42"), 0x3EB83F97, 0x6C9EC8B0),
    ( 5, 11,  5, 19, bytes.fromhex("39c270d4ba75759f1ae89d7cdd28a479"), 0x6C4F8F07, 0xF424B8EE),
    ( 0,  3,  6, 19, bytes.fromhex("27fee6baef13bab9273fc5c0a7d36d77"), 0xB5C7C656, 0xD8B4C2B5),
    ( 6,  9,  7, 19, bytes.fromhex("78f727d00dbc7de4eb667371562e04d0"), 0x01F4D384, 0x45755B7A),
    (12, 20,  8, 19, bytes.fromhex("49e71b2e9e12deecbd210c2fff5acd8f"), 0x3D3125FE, 0x089DD893),
    (15, 21,  9, 19, bytes.fromhex("012fa146645b104c6975939ebb75cfdf"), 0x18BC3CF9, 0x127EE91E),
    (17, 19, 10, 16, bytes.fromhex("ecce9c892b686356281c04b47a481574"), 0x9DAC511C, 0x0F348948),
    ( 2,  7, 11, 17, bytes.fromhex("33d8eeaaa01e57017ac4f08bfab985fa"), 0x2E58AB9D, 0x311DB130),
)


def _aud_unpack_9bit(blob: bytes, count: int) -> tuple[int, ...]:
    vals: list[int] = []
    acc = 0
    nbits = 0
    pos = 0
    for _ in range(count):
        while nbits < 9:
            acc |= blob[pos] << nbits
            pos += 1
            nbits += 8
        vals.append(acc & 0x1FF)
        acc >>= 9
        nbits -= 9
    return tuple(vals)


_AUD_DRK_IDX352: tuple[int, ...] = _aud_unpack_9bit(_AUD_DRK_SPECS396, 352)
_AUD_DRK_UNPACKED: tuple[tuple[int, int, bytes, int], ...] = tuple(
    (_AUD_DRK_IDX352[2 * i], _AUD_DRK_IDX352[2 * i + 1], _TEXT_M_INV_LUTS[i & 7], _AUD_DRK_C0_176[i])
    for i in range(176)
)
_AUD_PERM304: tuple[int, ...] = _aud_unpack_9bit(_AUD_PERM304_PACKED, 304)
_AUD_RK_CACHE: dict[bytes, tuple[tuple[int, int, int, int], ...]] = {}


def _aud_decrypt_seed384(seed384: bytes) -> bytes:
    sbox = _VID_SPN_SBOX
    mask = _AUD_SEED_MASK384
    b0 = seed384[0] ^ mask[0]
    s = [b0] + [seed384[j] ^ b0 ^ mask[j] for j in range(1, 16)]
    out = bytearray(384)
    out[:16] = bytes(s)

    for blk in range(23):
        off = 16 + (blk << 4)
        cw = [seed384[off + j] ^ mask[off + j] for j in range(16)]
        a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15 = cw
        k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15 = s

        for _ in range(7):
            n0 = sbox[a0 ^ a4 ^ a8] ^ k0
            n1 = sbox[a4 ^ a12] ^ k1
            n2 = sbox[a8 ^ a12] ^ k2
            n3 = sbox[a12] ^ k3

            n4 = sbox[a1 ^ a5 ^ a9] ^ k4
            n5 = sbox[a5 ^ a13] ^ k5
            n6 = sbox[a9 ^ a13] ^ k6
            n7 = sbox[a13] ^ k7

            n8 = sbox[a2 ^ a6 ^ a10] ^ k8
            n9 = sbox[a6 ^ a14] ^ k9
            n10 = sbox[a10 ^ a14] ^ k10
            n11 = sbox[a14] ^ k11

            n12 = sbox[a3 ^ a7 ^ a11] ^ k12
            n13 = sbox[a7 ^ a15] ^ k13
            n14 = sbox[a11 ^ a15] ^ k14
            n15 = sbox[a15] ^ k15

            a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15 = (
                n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11, n12, n13, n14, n15
            )
            k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15 = (
                ((k7 ^ k10) + k6 - k3) & 0xFF,
                ((k8 ^ k11) + k7 - k4) & 0xFF,
                ((k9 ^ k12) + k8 - k5) & 0xFF,
                ((k10 ^ k13) + k9 - k6) & 0xFF,
                ((k11 ^ k14) + k10 - k7) & 0xFF,
                ((k12 ^ k15) + k11 - k8) & 0xFF,
                ((k13 ^ k0) + k12 - k9) & 0xFF,
                ((k14 ^ k1) + k13 - k10) & 0xFF,
                ((k15 ^ k2) + k14 - k11) & 0xFF,
                ((k0 ^ k3) + k15 - k12) & 0xFF,
                ((k1 ^ k4) + k0 - k13) & 0xFF,
                ((k2 ^ k5) + k1 - k14) & 0xFF,
                ((k3 ^ k6) + k2 - k15) & 0xFF,
                ((k4 ^ k7) + k3 - k0) & 0xFF,
                ((k5 ^ k8) + k4 - k1) & 0xFF,
                ((k6 ^ k9) + k5 - k2) & 0xFF,
            )

        out[off : off + 16] = bytes(
            (a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15)
        )
        s = cw

    return bytes(out)


def _aud_derive_eq_rks(seed384: bytes) -> tuple[tuple[int, int, int, int], ...]:
    cached = _AUD_RK_CACHE.get(seed384)
    if cached is not None:
        return cached
    d80_384 = _aud_decrypt_seed384(seed384)
    b = [c0 ^ tbl[d80_384[k0] ^ d80_384[k1]] for k0, k1, tbl, c0 in _AUD_DRK_UNPACKED]
    rks: list[tuple[int, int, int, int]] = []
    for r in range(11):
        base = r << 4
        rks.append((
            (b[base] << 24) | (b[base + 1] << 16) | (b[base + 2] << 8) | b[base + 3],
            (b[base + 4] << 24) | (b[base + 5] << 16) | (b[base + 6] << 8) | b[base + 7],
            (b[base + 8] << 24) | (b[base + 9] << 16) | (b[base + 10] << 8) | b[base + 11],
            (b[base + 12] << 24) | (b[base + 13] << 16) | (b[base + 14] << 8) | b[base + 15],
        ))
    # Store in reversed order to reuse _vid_aes_cbc_decrypt (which applies rks[10]..rks[0]).
    rk_tuple = tuple(reversed(rks))
    if len(_AUD_RK_CACHE) < 64:
        _AUD_RK_CACHE[seed384] = rk_tuple
    return rk_tuple


def _aud_prng_stream_304(hdr16: bytes) -> bytes:
    x0, x1, x2, x3 = struct.unpack(">4I", hdr16)
    x0 ^= 0xC7F83DFE
    x1 ^= 0x1A090DCC
    x2 ^= 0x6C96DFA0
    x3 ^= 0x5703BA80
    out = bytearray(304)
    pack_into = struct.pack_into
    m32 = _MASK32
    for i in range(19):
        a = x0 ^ 0x1728345F
        b = x1 ^ 0x86692168
        c = x2 & 0x6ED410DD
        d = (x3 - 0xA4948C46) & m32
        t = (((((d - b) & m32) ^ c ^ 0x8784A958) - 0xF3A082CB + a) & m32) * 0xD50C5A3D & m32
        p = (b - t) & m32
        q = (c + t) & m32
        r = (b + 0x5FF19409 - q) & m32
        u = t ^ a
        x0 = ((r ^ u) * 0x19BC0307) & m32
        x1 = (p - x0) & m32
        x2 = (q - x0) & m32
        x3 = u ^ x0
        pack_into(">4I", out, i << 4, x0, x1, x2, x3)
    return bytes(out)


def _run_audio_vm(
    sinf_iv: bytes,
    sinf_body: bytes,
    *,
    d80: bytes | None = None,
    seed: bytes | None = None,
    max_steps: int = 5_000_000,
) -> tuple[list[int], int]:
    del max_steps
    iv = bytes(sinf_iv)
    body = bytes(sinf_body)
    slot_seed = _require_slot_seed(seed if seed is not None else d80)
    if len(iv) != 16:
        raise ValueError(f"sinf_iv must be 16 bytes, got {len(iv)}")
    if len(body) < 320:
        raise ValueError(f"sinf_body must be at least 320 bytes, got {len(body)}")

    eq_rks = _aud_derive_eq_rks(slot_seed[:MEDIA_D80_SIZE])
    raw = _vid_aes_cbc_decrypt(iv, body[:320], eq_rks)

    stm = _aud_prng_stream_304(raw[:16])
    s = bytearray(320)
    s[:16] = raw[:16]
    perm = _AUD_PERM304
    for i in range(304):
        s[16 + i] = raw[perm[i]] ^ stm[i]

    ca, cb = _AUD_CA, _AUD_CB
    a_cols = [s[288 + j] ^ s[304 + j] ^ ca[j] for j in range(8)]
    b_cols = [s[296 + j] ^ s[312 + j] ^ cb[j] for j in range(8)]
    e_cols = [_mat8_apply(a_cols, b_cols[j]) for j in range(8)]
    e_tbl = [0] * 256
    for bit in range(8):
        col = e_cols[bit]
        step = 1 << bit
        for base in range(0, 256, step << 1):
            for k in range(base, base + step):
                e_tbl[k + step] = e_tbl[k] ^ col

    out = [0] * 88
    for ga, gb, b1, b2, cs, ma, mb in _AUD_GROUPS11:
        o1, o2 = b1 << 4, b2 << 4
        ga4, gb4 = ga << 2, gb << 2
        for w in range(4):
            j = w << 2
            word = (
                (e_tbl[s[o1 + j] ^ s[o2 + j] ^ cs[j]] << 24)
                | (e_tbl[s[o1 + j + 1] ^ s[o2 + j + 1] ^ cs[j + 1]] << 16)
                | (e_tbl[s[o1 + j + 2] ^ s[o2 + j + 2] ^ cs[j + 2]] << 8)
                | e_tbl[s[o1 + j + 3] ^ s[o2 + j + 3] ^ cs[j + 3]]
            )
            out[ga4 + w] = word ^ ma
            out[gb4 + w] = word ^ mb

    return out, 0


def derive_audio_key_iv(
    sinf2_bytes: bytes, *, max_steps: int = 5_000_000, seed_context: Any = None
) -> tuple[bytes, bytes, int]:
    """Derive (key16, iv16, block_steps) for a Classic audio (TT=0x24) or subtitle (TT=0x23) track from sinf2."""
    tt = sinf2_track_type(sinf2_bytes)
    if tt == _TT_TEXT:
        if seed_context is not None:
            return derive_text_key_iv(sinf2_bytes, max_steps=max(max_steps, 10_000_000), seed_context=seed_context)
        return derive_text_key_iv(sinf2_bytes, max_steps=max(max_steps, 10_000_000))
    if tt is not None and tt != _TT_AUDIO:
        raise MediaError("sinf2 track type is not audio", track_type=tt)
    iv, sinf_iv, sinf_body = parse_audio_sinf2(sinf2_bytes)
    rk, steps = _run_audio_vm(
        sinf_iv, sinf_body, max_steps=max_steps,
        seed=_resolve_media_seed(sinf2_bytes, seed_context=seed_context),
    )
    key = _decode_audio_rk88(rk)
    return key, iv, steps


def derive_track_key_iv(
    sinf2_bytes: bytes, track: str = "audio", *, seed_context: Any = None
) -> tuple[bytes, bytes, int]:
    """Derive (key16, iv16, steps) for a Classic track (audio, video, or subtitle/text/clcp)."""
    normalized = track.strip().lower()
    if normalized not in ("video", "audio", "subtitle", "text", "clcp"):
        raise ValueError("track must be 'audio', 'video', or 'subtitle'")
    tt = sinf2_track_type(sinf2_bytes)
    expected = _TT_TO_TRACK.get(tt) if tt is not None else None
    requested = {"text": "subtitle", "clcp": "subtitle"}.get(normalized, normalized)
    if expected is not None and requested != expected and not (expected == "subtitle" and normalized == "audio"):
        raise MediaError("sinf2 track type does not match requested track", track=normalized, track_type=tt)
    kwargs: dict[str, Any] = {"seed_context": seed_context} if seed_context is not None else {}
    if tt == _TT_TEXT:
        return derive_text_key_iv(sinf2_bytes, **kwargs)
    if tt == _TT_AUDIO:
        return derive_audio_key_iv(sinf2_bytes, **kwargs)
    if normalized == "video":
        return derive_video_key_iv(sinf2_bytes, **kwargs)
    if normalized in ("subtitle", "text", "clcp"):
        return derive_text_key_iv(sinf2_bytes, **kwargs)
    return derive_audio_key_iv(sinf2_bytes, **kwargs)


def _resolve_sinf_tracks(
    entries: Sequence[tuple[int, bytes]],
    *,
    is_video: bool,
) -> list[tuple[int, str, bytes]]:
    ordered = sorted(entries, key=lambda pair: pair[0])
    if not is_video and len(ordered) == 1:
        tid, raw = ordered[0]
        return [(tid, "audio", raw)]
    tts = [sinf2_track_type(raw) for _tid, raw in ordered]
    if len(ordered) > 1 and all(tt is not None for tt in tts) and len(set(tts)) == len(tts):
        resolved: list[tuple[int, str, bytes]] = []
        for (tid, raw), tt in zip(ordered, tts):
            assert tt is not None
            resolved.append((tid, _TT_TO_TRACK[tt], raw))
        return resolved
    fallback: list[tuple[int, str, bytes]] = []
    for tid, raw in ordered:
        if tid == 1 and is_video:
            track = "video"
        elif tid == 2 or (tid == 1 and not is_video):
            track = "audio"
        elif tid == 3:
            track = "subtitle"
        else:
            continue
        fallback.append((tid, track, raw))
    return fallback


def derive_asset_keys(
    sinfs: Iterable[tuple[int, bytes] | dict],
    *,
    is_video: bool = True,
    include_subtitles: bool = True,
    seed_context: Any = None,
) -> dict[str, TrackKeyMaterial]:
    """Derive AES-128 keys/IVs for every track declared in a Classic asset sinfs list."""
    normalized_entries: list[tuple[int, bytes]] = []
    for entry in sinfs:
        if isinstance(entry, dict):
            tid = int(entry.get("id", 0))
            raw = entry.get("sinf2")
            if isinstance(raw, (bytes, bytearray, memoryview)) and raw:
                normalized_entries.append((tid, bytes(raw)))
        else:
            tid, raw = entry
            if raw:
                normalized_entries.append((int(tid), bytes(raw)))
    if not normalized_entries:
        raise MediaError("Classic asset contains no sinf2 entries")

    results: dict[str, TrackKeyMaterial] = {}
    for tid, track, sinf2 in _resolve_sinf_tracks(normalized_entries, is_video=is_video):
        if track == "subtitle" and not include_subtitles:
            continue
        kid = sinf2_key_id(sinf2)
        _log.info(
            "classic: deriving %s key via sinf2 VM (id=%d, key_id=%s)...",
            track,
            tid,
            kid.hex() if kid else "?",
        )
        key, iv, steps = (
            derive_track_key_iv(sinf2, track, seed_context=seed_context)
            if seed_context is not None
            else derive_track_key_iv(sinf2, track)
        )
        results[track] = TrackKeyMaterial(track_id=tid, track=track, key=key, iv=iv, steps=steps)
    if not results:
        raise MediaError("Classic asset had no supported track sinf2 entries")
    return results


# ---- Classic dispatch asset selection & chunk verification ----
def normalize_video_quality(value: str | None) -> str:
    """Normalize a user-supplied video quality string to a canonical tier."""
    if value is None or not str(value).strip():
        return "best"
    key = str(value).strip().lower()
    if key not in VIDEO_QUALITY_ALIASES:
        choices = ", ".join(VIDEO_QUALITIES)
        raise ValueError(f"invalid video quality {value!r}; valid choices: {choices}")
    return VIDEO_QUALITY_ALIASES[key]


def extract_classic_assets(document: dict) -> list[ClassicAsset]:
    """Extract Classic downloadable assets (URL + sinfs) from a subPlaybackDispatch plist."""
    if not isinstance(document, dict):
        return []
    items = document.get("songList")
    if not isinstance(items, list) or not items or not isinstance(items[0], dict):
        return []
    raw_assets = items[0].get("assets")
    if not isinstance(raw_assets, list):
        return []
    assets: list[ClassicAsset] = []
    for item in raw_assets:
        if not isinstance(item, dict):
            continue
        url = item.get("URL")
        raw_sinfs = item.get("sinfs")
        if not isinstance(url, str) or not url.strip():
            continue
        if not isinstance(raw_sinfs, list) or not raw_sinfs:
            continue
        sinfs: list[tuple[int, bytes]] = []
        for s in raw_sinfs:
            if not isinstance(s, dict):
                continue
            payload = s.get("sinf2")
            if isinstance(payload, (bytes, bytearray, memoryview)) and payload:
                sinfs.append((int(s.get("id", 0)), bytes(payload)))
        if not sinfs:
            continue
        raw_meta = item.get("metadata")
        meta: dict[str, object] = raw_meta if isinstance(raw_meta, dict) else {}
        file_size = item.get("file-size")
        size_int = int(file_size) if isinstance(file_size, int) and not isinstance(file_size, bool) and file_size > 0 else None
        chunks = item.get("chunks") if isinstance(item.get("chunks"), dict) else None
        assets.append(
            ClassicAsset(
                flavor=str(item.get("flavor") or ""),
                url=url.strip(),
                file_size=size_int,
                file_extension=str(meta.get("fileExtension") or ""),
                kind=str(meta.get("kind") or ""),
                md5=str(item.get("md5") or "").strip().lower(),
                sinfs=tuple(sinfs),
                chunks=chunks,
                metadata=dict(meta),
                artwork_url=str(item.get("artworkURL") or ""),
            )
        )
    return assets


def select_classic_asset(
    assets: Sequence[ClassicAsset],
    *,
    video_quality: str = "best",
    prefer_video: bool = True,
) -> ClassicAsset:
    """Select the best matching Classic asset according to video_quality preference."""
    if not assets:
        raise PlaylistError("dispatch response contains no Classic assets")
    if prefer_video:
        video_assets = [a for a in assets if a.is_video]
        if video_assets:
            tier = normalize_video_quality(video_quality)
            by_flavor = {a.flavor.lower(): a for a in video_assets}
            for want in _VIDEO_FLAVOR_ORDER[tier]:
                if want in by_flavor:
                    return by_flavor[want]
            return max(video_assets, key=lambda a: a.file_size or 0)
    # Audio-only Classic assets: prefer HQ / plus or largest file size.
    by_flavor = {a.flavor.lower(): a for a in assets}
    for want in ("hq", "plus", "aac", "lq"):
        if want in by_flavor:
            return by_flavor[want]
    return max(assets, key=lambda a: a.file_size or 0)


def order_classic_assets(
    assets: Sequence[ClassicAsset],
    *,
    video_quality: str = "best",
    prefer_video: bool = True,
) -> list[ClassicAsset]:
    """Return Classic assets in key-derivation fallback order (primary choice first, then the rest).

    The primary asset is the one :func:`select_classic_asset` would pick; the remaining
    assets follow by descending file size so a broken variant cannot fail the whole track.
    """
    ordered = list(assets)
    if not ordered:
        return []
    primary = select_classic_asset(ordered, video_quality=video_quality, prefer_video=prefer_video)
    rest = [a for a in sorted(ordered, key=lambda a: a.file_size or 0, reverse=True) if a is not primary]
    return [primary] + rest


def verify_classic_chunks(
    data: bytes | bytearray | memoryview | Path | str,
    chunks_info: dict | None,
    *,
    expected_md5: str = "",
    expected_size: int | None = None,
) -> dict:
    """Verify Classic downloaded ciphertext against declared file-size, MD5, and chunk hashes."""
    if isinstance(data, (Path, str)):
        raw = Path(data).read_bytes()
    else:
        raw = bytes(data)
    actual_size = len(raw)
    warnings: list[str] = []
    errors: list[str] = []

    if expected_size is not None and actual_size != int(expected_size):
        errors.append(f"file size mismatch: expected {expected_size} bytes, got {actual_size}")

    md5_checked = False
    expected_md5_clean = (expected_md5 or "").strip().lower()
    if expected_md5_clean:
        actual_md5 = hashlib.md5(raw).hexdigest().lower()
        md5_checked = True
        if actual_md5 != expected_md5_clean:
            errors.append(f"MD5 mismatch: expected {expected_md5_clean}, got {actual_md5}")

    chunks_checked = 0
    if isinstance(chunks_info, dict):
        chunk_size = chunks_info.get("chunkSize")
        hashes = chunks_info.get("hashes")
        if isinstance(chunk_size, int) and chunk_size > 0 and isinstance(hashes, list) and hashes:
            for idx, expected_hash in enumerate(hashes):
                start = idx * chunk_size
                part = raw[start : start + chunk_size]
                if not part:
                    errors.append(f"missing chunk {idx} at offset {start}")
                    break
                actual_hash = hashlib.md5(part).hexdigest().lower()
                if actual_hash != str(expected_hash).strip().lower():
                    errors.append(f"chunk {idx} MD5 mismatch: expected {expected_hash}, got {actual_hash}")
                    break
                chunks_checked += 1
        else:
            warnings.append("chunks metadata incomplete; skipped chunk hash check")

    return {
        "ok": not errors,
        "actual_size": actual_size,
        "expected_size": expected_size,
        "md5_checked": md5_checked,
        "chunks_checked": chunks_checked,
        "warnings": warnings,
        "errors": errors,
    }


def describe_classic_asset(asset: ClassicAsset) -> dict:
    """Return a clean summary dict for a ClassicAsset (used by --list-variants / --dry-run)."""
    tier, resolution = _VIDEO_FLAVOR_META.get(asset.flavor.lower(), (asset.flavor or "classic", ""))
    resolved = _resolve_sinf_tracks(asset.sinfs, is_video=asset.is_video)
    order_rank = {"video": 0, "audio": 1, "subtitle": 2}
    track_names = [t for _tid, t, _raw in sorted(resolved, key=lambda x: order_rank.get(x[1], 99))]
    return {
        "protocol": "classic",
        "flavor": asset.flavor,
        "quality_tier": tier,
        "resolution": resolution,
        "file_size": asset.file_size,
        "file_extension": asset.file_extension or ("m4v" if asset.is_video else "m4a"),
        "kind": asset.kind,
        "tracks": track_names,
        "has_chunks": asset.chunks is not None,
    }
