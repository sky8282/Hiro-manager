"""Classic sinf2 bytecode VM key derivation, asset selection, and chunk verification."""
from __future__ import annotations

import array
from dataclasses import dataclass
import hashlib
import json
import lzma
from pathlib import Path
import struct
import sys
import types
from typing import Any, Callable, Iterable, Mapping, Sequence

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
_SINF_MAGIC = b"\x05\x00\x00\x02"
_TT_TEXT = 0x23
_TT_AUDIO = 0x24
_TT_VIDEO = 0x25
_TT_TO_TRACK: dict[int, str] = {
    _TT_VIDEO: "video",
    _TT_AUDIO: "audio",
    _TT_TEXT: "subtitle",
}

_MASK32 = 0xFFFFFFFF
_MASK64 = (1 << 64) - 1
_K_ENC = 0x5C44C60D

# Shared static 384-byte seed buffer consumed by both video and audio Classic VMs.
_D80_CONST = bytes.fromhex(
    "3f6fec3ebff9190a42903e7af3d2398439232a3c9fce1d84b848bb3b97df847874c7f0e97582830120cf169fc037b831"
    "11dafe082fe916b3b3170011cb7fae8a054e0d36a13660a6eac52c5d138fee60d3de2654174bcf1fd235d9db8b9a8ff0"
    "54a60ca2e623e2dc757f31e4cc547435f62c491317d02bc7f8d149d1f9b0b596aa98e1e428faa88f4330a69d66d20339"
    "55f1f4c3a05159a0d22d9c498e05437c91ee58d194f133084001ed7f77d8ec6f142b1c921edc82047b227c139af8bc39"
    "6e716a5edc4221cacc8f6cb99355cb056f7b1de56573aa8dfc8eaa03cea6bd2de7cd46847bdc8e919e6104e354a59767"
    "39f2d1f12d0ba9c64e940fc5bbac712625eb1e0321fb38cace7861577a644e4a44b546446c05e92f900a82021b805733"
    "7aa5c5fdabcc86d9cea0ff82ef3ee3417932b3702f4d2abda49ad937442017ab3b422215596425ff92810d367f521944"
    "6106a57df8c27c04648f43c720660b1c6b2147e226c1b5d3f05e38d25562f955c10f884d25eb5a8106bbeada7942737b"
) + bytes(128)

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
_TEXT_VREG_LEN = 7845
_TEXT_ENTRY = 0x56D33C
_TEXT_GLOBALS: dict[int, int] = {
    0x7110A8: 0x9FEDA765924170E1,
    0x711068: 0x50000000,
    0x711A90: 0,
    0x711A98: 0x50000000 ^ 0x706EF8FBC44DB258,
}

# Video VM dynamic array opcode tables.
_MALLOC_OPS = {
    0x44FC: "d98", 0x44D4: "da0", 0x44D0: "df8", 0x44D9: "d08", 0x44DC: "e28",
    0x44E2: "d68", 0x44E3: "d90", 0x4502: "de0", 0x4504: "e18", 0x450C: "eb0",
    0x450E: "e98", 0x451D: "e20", 0x4527: "dd8", 0x452A: "d40", 0x453A: "d70",
    0x453C: "e30", 0x4541: "e90", 0x4544: "e78",
}
_CHK_OPS = {
    0x44E1: "d98", 0x4501: "da0", 0x44F8: "df8", 0x44F3: "d08", 0x4511: "e28",
    0x452C: "d68", 0x4548: "d90", 0x452D: "de0", 0x4543: "e18", 0x4545: "eb0",
    0x44D6: "e98", 0x44E7: "e20", 0x44D1: "dd8", 0x4519: "d40", 0x4517: "d70",
    0x44F7: "e30", 0x4540: "e90", 0x44EA: "e78",
}
_LD_U32_OPS = {
    0x44CB: "dd8", 0x44DA: "e90", 0x44E6: "d90", 0x44E8: "e20",
    0x44ED: "e78", 0x44EE: "d08", 0x4522: "d40", 0x4515: "df8",
}
_ST_U32_OPS = {
    0x44D3: "d70", 0x44E4: "e20", 0x44F1: "dd8", 0x44F4: "d40", 0x44FA: "e90",
    0x44FF: "e78", 0x4505: "eb0", 0x4507: "df8", 0x4509: "d68", 0x4513: "d90",
    0x451A: "e30", 0x451E: "e18", 0x451F: "e28", 0x4523: "d08", 0x452B: "e98",
    0x4542: "de0",
}
_FREE_OPS = {
    0x44CA: "e90", 0x44CC: "e78", 0x44CF: "df8", 0x44D5: "e20", 0x44DF: "da0",
    0x44E5: "d70", 0x44EB: "d68", 0x44EF: "eb0", 0x44F0: "d40", 0x4503: "dd8",
    0x4508: "d98", 0x450D: "e30", 0x4514: "e18", 0x4516: "d08", 0x4526: "e98",
    0x453E: "d90", 0x453F: "de0", 0x4549: "e28",
}

# Audio VM address-space constants.
_AUD_VA = 0x40200000
_AUD_RBP = 0x30100000
_AUD_SLOT_BASE = 0x40808000
_AUD_HEAP_BASE = 0x42000000
_AUD_SLOT_NAMES = (
    "198", "548", "d80", "50", "d50", "dc8", "d18", "e10", "d88", "e38",
    "e88", "ea8", "e40", "da8", "e08", "dd0", "e60", "d48", "d20", "d30",
    "db8", "e00", "d68", "de0", "e18", "eb0", "e98", "e20", "dd8", "d40",
    "d70", "e30", "e90", "e78", "d90", "df8", "d08", "e28", "da0", "dc0",
)
_AUD_SLOTS = {name: 0x40800000 + 0x8000 * (idx + 1) for idx, name in enumerate(_AUD_SLOT_NAMES)}
_AUD_REGS = (
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)

_IS_LE = sys.byteorder == "little"
_STRUCT_I = struct.Struct("<I")
_STRUCT_H = struct.Struct("<H")
_STRUCT_Q = struct.Struct("<Q")

_BUNDLE_CACHE: dict[str, bytes] | None = None
_VIDEO_INSNS_CACHE: dict[int, tuple[int, int, int, int]] | None = None
_VIDEO_VREG_CACHE: tuple[int, ...] | None = None
_AUDIO_VREG_CACHE: tuple[int, ...] | None = None
_AUDIO_SEGS_CACHE: tuple[tuple[int, int, bytes], ...] | None = None
_AUDIO_BLOCKS_CACHE: dict[int, Any] | None = None
_AUDIO_RUN_VM_CACHE: Callable[..., tuple[int, int]] | None = None
_TEXT_VREG_CACHE: tuple[int, ...] | None = None
_TEXT_SEGS_CACHE: tuple[tuple[int, int, bytes], ...] | None = None
_TEXT_RUN_VM_CACHE: Callable[..., tuple[int, int]] | None = None
_RO_TUP_CACHE: dict[int, tuple[tuple[int, ...], tuple[int, ...]]] = {}
_RO_VIEW_CACHE: dict[tuple[int, int], tuple[tuple[int, ...], tuple[int, ...], int]] = {}
_RO_ENTRIES_CACHE: dict[tuple[tuple[int, int], ...], tuple[tuple[int, int, bytes, array.array[int] | None], ...]] = {}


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


def _default_bundle_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "classic_vm.xz"


def is_classic_vm_available() -> bool:
    """Return True when the Classic sinf2 VM static data bundle is available."""
    return _default_bundle_path().is_file()


def _load_bundle() -> dict[str, bytes]:
    global _BUNDLE_CACHE
    if _BUNDLE_CACHE is not None:
        return _BUNDLE_CACHE
    bundle_path = _default_bundle_path()
    if not bundle_path.is_file():
        raise MediaError(
            "Classic VM static data bundle not found",
            path=str(bundle_path),
        )
    raw = lzma.decompress(bundle_path.read_bytes())
    if not raw.startswith(CLASSIC_BUNDLE_MAGIC) or len(raw) < 12:
        raise MediaError("corrupt Classic VM static data bundle header")
    count = struct.unpack_from(">I", raw, 8)[0]
    pos = 12
    entries: dict[str, bytes] = {}
    for _ in range(count):
        if pos + 6 > len(raw):
            raise MediaError("truncated Classic VM static data bundle")
        name_len, data_len = struct.unpack_from(">HI", raw, pos)
        pos += 6
        name = raw[pos : pos + name_len].decode("utf-8")
        pos += name_len
        data = raw[pos : pos + data_len]
        if len(data) != data_len:
            raise MediaError("truncated Classic VM static blob", name=name)
        pos += data_len
        entries[name] = data
    _BUNDLE_CACHE = entries
    return entries


def _get_video_tables():
    global _VIDEO_INSNS_CACHE, _VIDEO_VREG_CACHE
    bundle = _load_bundle()
    if _VIDEO_INSNS_CACHE is None:
        raw_insns = bundle["r54_vm_insns.bin"]
        insns: dict[int, tuple[int, int, int, int]] = {}
        for idx, pc in enumerate(range(0x18, 0x6990, 2)):
            insns[pc] = struct.unpack_from("<4I", raw_insns, idx * 16)
        _VIDEO_INSNS_CACHE = insns
    if _VIDEO_VREG_CACHE is None:
        _VIDEO_VREG_CACHE = struct.unpack("<4680I", bundle["r54_vm_vreginit.bin"])
    return (
        _VIDEO_INSNS_CACHE,
        _VIDEO_VREG_CACHE,
        bundle["r54_vm_ro_14a630.bin"],
        bundle["r54_vm_ro_277890.bin"],
    )


def _get_audio_runtime() -> tuple[tuple[int, ...], tuple[tuple[int, int, bytes], ...], dict[int, Any], Callable[..., tuple[int, int]] | None]:
    global _AUDIO_VREG_CACHE, _AUDIO_SEGS_CACHE, _AUDIO_BLOCKS_CACHE, _AUDIO_RUN_VM_CACHE
    bundle = _load_bundle()
    if _AUDIO_VREG_CACHE is None:
        raw_vreg = bundle["r2_audio_vm_vreginit.bin"]
        _AUDIO_VREG_CACHE = struct.unpack("<4706I", raw_vreg) + (0,) * (0x1262 - 4706)
    if _AUDIO_SEGS_CACHE is None:
        raw_img = bundle["r5_dataimg.bin"]
        meta = json.loads(bundle["r5_dataimg.json"].decode("utf-8"))
        _AUDIO_SEGS_CACHE = tuple(
            (int(base), int(base) + int(length), raw_img[int(off) : int(off) + int(length)])
            for base, length, off in meta["segments"]
        )
    if _AUDIO_BLOCKS_CACHE is None:
        src = bundle["r2_vm_gen.py"].decode("utf-8")
        mod = types.ModuleType("hiro._classic_audio_blocks")
        exec(compile(src, "<hiro.classic_audio_blocks>", "exec"), mod.__dict__)
        _AUDIO_BLOCKS_CACHE = mod.BLOCKS
        _AUDIO_RUN_VM_CACHE = getattr(mod, "run_vm", None)
    return _AUDIO_VREG_CACHE, _AUDIO_SEGS_CACHE, _AUDIO_BLOCKS_CACHE, _AUDIO_RUN_VM_CACHE


def _get_text_runtime() -> tuple[tuple[int, ...], tuple[tuple[int, int, bytes], ...], Callable[..., tuple[int, int]]]:
    global _TEXT_VREG_CACHE, _TEXT_SEGS_CACHE, _TEXT_RUN_VM_CACHE
    bundle = _load_bundle()
    if "r6_vm3_gen.py" not in bundle or "r6_text_vm_vreginit.bin" not in bundle:
        raise MediaError("Classic text/subtitle VM #3 tables missing from bundle")
    if _TEXT_VREG_CACHE is None:
        raw_vreg = bundle["r6_text_vm_vreginit.bin"]
        _TEXT_VREG_CACHE = struct.unpack(f"<{_TEXT_VREG_LEN}I", raw_vreg)
    if _TEXT_SEGS_CACHE is None:
        ro_specs = (
            (0x10BCA0, "r6_text_vm_ro_10bca0.bin"),
            (0x148680, "r6_text_vm_ro_148680.bin"),
            (0x267F80, "r6_text_vm_ro_267f80.bin"),
        )
        _TEXT_SEGS_CACHE = tuple(
            (base, base + len(bundle[name]), bundle[name]) for base, name in ro_specs
        )
    if _TEXT_RUN_VM_CACHE is None:
        src = bundle["r6_vm3_gen.py"].decode("utf-8")
        mod = types.ModuleType("hiro._classic_text_blocks")
        exec(compile(src, "<hiro.classic_text_blocks>", "exec"), mod.__dict__)
        run_vm = getattr(mod, "run_vm", None)
        if not callable(run_vm):
            raise MediaError("Classic text/subtitle VM #3 core missing run_vm entry")
        _TEXT_RUN_VM_CACHE = run_vm
    return _TEXT_VREG_CACHE, _TEXT_SEGS_CACHE, _TEXT_RUN_VM_CACHE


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
def iv_from_sinf2(sinf2_bytes: bytes) -> bytes:
    """Extract the 16-byte plaintext IV from the last 04 10 OCTET STRING in sinf2."""
    data = bytes(sinf2_bytes)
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
        if data[pos + 12 : pos + 16] == _SINF_MAGIC:
            tt = struct.unpack_from(">I", data, pos + 4)[0]
            return pos, (tt if tt in _TT_TO_TRACK else None)
        start = pos + 1
    return first_valid, None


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


# ---- Video VM (d98 -> GF(2) E_file -> K0) ----
def _video_op_4512(plain_s1: int, tbl_a: bytes) -> int:
    eax = ((plain_s1 ^ _K_ENC) ^ 0x5C44C61E) & _MASK32
    ecx = ((eax * 0x6AAB) & _MASK32) ^ 0xCD5B5EF6
    eax2 = ((eax * 0xD556) & _MASK32) & 0x9AB6BDEC
    eax = (eax2 + ecx + 0x5EA3AEE7) & _MASK32
    q = (eax * 0x35C5EBBB) >> 0x2D
    idx = (eax - q * 0x9858) & _MASK32
    eax = struct.unpack_from("<I", tbl_a, idx * 4)[0]
    ecx = ((eax >> 4) & 0xF91B511) ^ 0x4110110
    edx = (-((ecx + ecx) & 0xB232222)) & _MASK32
    ecx = ((ecx + edx + 0xD5F7DBD5) ^ 0x54D3DBA5) & _MASK32
    edx = (-((ecx + ecx) & 0xE7C25628)) & _MASK32
    ecx = (ecx + edx + 0x73E12B14) & _MASK32
    ecx = (ecx ^ eax ^ 0xE07E2D38) & _MASK32
    return ecx ^ _K_ENC


def _video_op_453d(plain_s1: int, tbl_b: bytes) -> int:
    eax = (plain_s1 ^ _K_ENC) & _MASK32
    ecx = (eax ^ 0x44C632) & _MASK32
    edx = (eax ^ 0x5C000000) & _MASK32
    edx = ((edx >> 0x18) | ((ecx & 0xFFFFFF) << 8)) & _MASK32
    edx = (edx ^ 0x64F38B63) & _MASK32
    edx = (((edx << 0x18) | (edx >> 8)) & _MASK32)
    rdx = (edx ^ 0x6364F399) & _MASK32
    cl = ((eax & 0xFF) ^ 0xB3) & 0xFF
    al = (((((eax & 0xFF) * 2) & 0xFC) ^ 0x9B) + cl + 0x10) & 0xFF
    idx = rdx % len(tbl_b)
    return (al ^ tbl_b[idx] ^ 0x7D) & 0xFF


def _run_video_vm(sinf_iv: bytes, sinf_body: bytes, *, max_steps: int = 2_000_000) -> tuple[bytes, int]:
    insns, vreg_init, tbl_a, tbl_b = _get_video_tables()
    vreg = list(vreg_init)
    vreg_len = len(vreg)
    mem_u8 = {
        "198": bytearray(bytes(sinf_iv) + bytes(512 - len(sinf_iv))),
        "548": bytearray(sinf_body),
        "d80": bytearray(_D80_CONST),
    }
    mem_u32: dict[str, list[int]] = {}
    rk88: dict[int, int] = {}
    d98_snap: bytes | None = None
    pc = 0x18
    steps = 0

    while pc != 0x6990 and steps < max_steps:
        op, r8, s1, s2 = insns[pc]
        steps += 1
        next_pc = pc + 2

        if op == 0x44DE:
            val = vreg[s1] ^ vreg[s2]
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x44E9:
            val = vreg[s1] + vreg[s2]
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x44F5:
            val = vreg[s1] - vreg[s2]
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x4506:
            val = vreg[s1] * vreg[s2]
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x4529:
            val = vreg[s1] << (vreg[s2] & 31)
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x4546:
            val = (vreg[s1] & _MASK32) >> (vreg[s2] & 31)
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x4510:
            val = vreg[s1] & vreg[s2]
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x44D8:
            val = vreg[s1] | vreg[s2]
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x44FD:
            val = (vreg[s1] & _MASK32) % (vreg[s2] & _MASK32)
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x44D7:
            val = (vreg[s1] & _MASK32) // (vreg[s2] & _MASK32)
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x44F2:
            val = 1 if vreg[s1] == vreg[s2] else 0
            if r8 < 0x790: vreg[r8] = val
            elif r8 < vreg_len: vreg[r8] = val
        elif op == 0x4528:
            val = 0 if (vreg[s2] & _MASK32) > (vreg[s1] & _MASK32) else 1
            if r8 < 0x790: vreg[r8] = val
            elif r8 < vreg_len: vreg[r8] = val
        elif op == 0x4521:
            val = 1 if (vreg[s2] & _MASK32) < (vreg[s1] & _MASK32) else 0
            if r8 < 0x790: vreg[r8] = val
            elif r8 < vreg_len: vreg[r8] = val
        elif op == 0x450A:
            val = 1 if (vreg[s1] != 0 and vreg[s2] != 0) else 0
            if r8 < 0x790: vreg[r8] = val
            elif r8 < vreg_len: vreg[r8] = val
        elif op == 0x450F:
            if vreg[s1] == 0:
                next_pc = (vreg[r8] + 2) & _MASK32
        elif op == 0x44FE:
            pass
        elif op == 0x4512:
            val = _video_op_4512(vreg[s1], tbl_a)
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x453D:
            val = _video_op_453d(vreg[s1], tbl_b)
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op == 0x4525:
            val = (mem_u8["d98"][vreg[s1]] ^ 0x28) & 0xFF
            if r8 < 0x790: vreg[r8] = val
            elif r8 < vreg_len: vreg[r8] = val
        elif op == 0x4524:
            mem_u8["d98"][vreg[r8]] = (vreg[s1] ^ 0x28) & 0xFF
        elif op == 0x44E0:
            val = mem_u8["d80"][vreg[s1]]
            if r8 < 0x790: vreg[r8] = val
            elif r8 < vreg_len: vreg[r8] = val
        elif op == 0x453B:
            mem_u8["d80"][vreg[r8]] = vreg[s1] & 0xFF
        elif op == 0x451B:
            val = mem_u8["da0"][vreg[s1]]
            if r8 < 0x790: vreg[r8] = val
            elif r8 < vreg_len: vreg[r8] = val
        elif op == 0x4547:
            mem_u8["da0"][vreg[r8]] = vreg[s1] & 0xFF
        elif op == 0x44F9:
            val = mem_u8["548"][vreg[s1]]
            if r8 < 0x790: vreg[r8] = val
            elif r8 < vreg_len: vreg[r8] = val
        elif op == 0x4518:
            val = mem_u8["198"][vreg[s1]]
            if r8 < 0x790: vreg[r8] = val
            elif r8 < vreg_len: vreg[r8] = val
        elif op == 0x44DD:
            mem_u8["198"][vreg[r8]] = vreg[s1] & 0xFF
        elif op == 0x44CE:
            rk88[vreg[r8]] = vreg[s1] & _MASK32
        elif op in _MALLOC_OPS:
            nm = _MALLOC_OPS[op]
            sz = vreg[s1]
            if nm in ("d98", "da0"):
                mem_u8[nm] = bytearray(sz)
            else:
                mem_u32[nm] = [0] * (sz // 4 + 4)
        elif op in _CHK_OPS:
            nm = _CHK_OPS[op]
            val = 0 if (nm in mem_u8 or nm in mem_u32) else 1
            if r8 < 0x790: vreg[r8] = val
            elif r8 < vreg_len: vreg[r8] = val
        elif op in _LD_U32_OPS:
            val = mem_u32[_LD_U32_OPS[op]][vreg[s1]]
            if r8 < 0x790: vreg[r8] = val & 0xFF
            elif r8 < vreg_len: vreg[r8] = val & _MASK32
        elif op in _ST_U32_OPS:
            mem_u32[_ST_U32_OPS[op]][vreg[r8]] = vreg[s1] & _MASK32
        elif op in _FREE_OPS:
            nm = _FREE_OPS[op]
            if nm == "d98":
                d98_snap = bytes(mem_u8["d98"])
            mem_u8.pop(nm, None)
            mem_u32.pop(nm, None)
        else:
            raise MediaError(f"unknown video VM opcode {op:#06x} at pc={pc:#06x}")
        pc = next_pc

    if d98_snap is None or len(d98_snap) < 320:
        raise MediaError("video sinf2 VM did not produce a 320-byte d98 buffer", steps=steps)
    return d98_snap[:320], steps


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

    if not basis or len(basis) > 12:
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


def derive_video_key_iv(sinf2_bytes: bytes) -> tuple[bytes, bytes, int]:
    """Derive (key16, iv16, vm_steps) for a Classic video track from its sinf2 payload."""
    iv = iv_from_sinf2(sinf2_bytes)
    sinf_iv, sinf_body = parse_video_sinf2(sinf2_bytes)
    d98, steps = _run_video_vm(sinf_iv, sinf_body)
    key = _d98_to_k0(d98)
    return key, iv, steps


# ---- Audio/Subtitle VM (O(1) memory emulator + generated block table -> RK88 -> K0) ----
def _seg_tuples(seg: bytes) -> tuple[tuple[int, ...], tuple[int, ...]]:
    key = id(seg)
    cached = _RO_TUP_CACHE.get(key)
    if cached is not None:
        return cached
    n = len(seg) >> 2
    u32 = struct.unpack(f"<{n}I", seg[: n * 4])
    i32 = struct.unpack(f"<{n}i", seg[: n * 4])
    res = (u32, i32)
    _RO_TUP_CACHE[key] = res
    return res


def _build_ro_entries(
    img_segs: tuple[tuple[int, int, bytes], ...],
) -> tuple[tuple[int, int, bytes, array.array[int] | None], ...]:
    key = tuple((b, id(seg)) for b, _e, seg in img_segs)
    cached = _RO_ENTRIES_CACHE.get(key)
    if cached is not None:
        return cached
    entries: list[tuple[int, int, bytes, array.array[int] | None]] = []
    for b, e, seg in img_segs:
        u32: array.array[int] | None = None
        if (len(seg) & 3) == 0:
            u32 = array.array("I")
            u32.frombytes(seg)
            if not _IS_LE:
                u32.byteswap()
        entries.append((b, e, seg, u32))

    def _prio(item: tuple[int, int, bytes, array.array[int] | None]) -> tuple[int, int]:
        b, _e, seg, _u = item
        if b == 0xC0000 or b == 0x148680:
            return (0, -len(seg))
        if b == 0x0 or b == 0x10BCA0:
            return (1, -len(seg))
        return (2, -len(seg))

    entries.sort(key=_prio)
    res = tuple(entries)
    _RO_ENTRIES_CACHE[key] = res
    return res


class _FastAudioVM:
    """Lightweight x86-64 state container optimized for Classic audio (VM #2) and text (VM #3) cores."""

    def __init__(
        self,
        vreg_init: tuple[int, ...],
        img_segs: tuple[tuple[int, int, bytes], ...],
        *,
        globals_init: Mapping[int, int] | None = None,
    ) -> None:
        self.regs: dict[str, int] = {name: 0 for name in _AUD_REGS}
        self.vreg: list[int] = list(vreg_init)
        self.vend: int = _AUD_VA + len(self.vreg) * 4
        self.slot_arr: list[bytearray] = [bytearray(0x8000) for _ in _AUD_SLOT_NAMES]
        self.slots: dict[str, bytearray] = {name: self.slot_arr[i] for i, name in enumerate(_AUD_SLOT_NAMES)}
        self.frame: dict[int, int] = {}
        self.heap: list[tuple[int, int, bytearray]] = []
        self.heap_ptr: int = _AUD_HEAP_BASE
        self.rk: dict[int, int] = {}
        self.zero: bytearray = bytearray(0x20000)
        self.globals: dict[int, int] = (
            dict(globals_init)
            if globals_init is not None
            else {
                0x7110A8: 0x924170E1,
                0x711068: 0x50000000,
                0x711A90: 0,
                0x711A98: 0x50000000 ^ 0x706EF8FBC44DB258,
            }
        )
        self.cmp: tuple[int, int] = (0, 0)
        self.cf: int = 0
        self._img_segs = img_segs
        entries = _build_ro_entries(img_segs)
        gkeys = self.globals.keys()
        fast: list[tuple[int, int, bytes, array.array[int] | None]] = []
        slow: list[tuple[int, int, bytes, array.array[int] | None]] = []
        for item in entries:
            b, e, _seg, _u = item
            if any(b <= g < e for g in gkeys):
                slow.append(item)
            else:
                fast.append(item)
        self._ro_fast = tuple(fast)
        self._ro_slow = tuple(slow)
        self._ro_hi: int = max((e for _b, e, _s, _u in fast), default=0)

    def ro_view(self, base: int) -> tuple[tuple[int, ...], tuple[int, ...], int] | None:
        for b, e, seg, _u in self._ro_fast:
            if b <= base < e and ((base - b) & 3) == 0:
                key = (id(seg), base - b)
                cached = _RO_VIEW_CACHE.get(key)
                if cached is not None:
                    return cached
                u32, i32 = _seg_tuples(seg)
                w = (base - b) >> 2
                vu = u32 if w == 0 else u32[w:]
                vi = i32 if w == 0 else i32[w:]
                res = (vu, vi, len(vu))
                _RO_VIEW_CACHE[key] = res
                return res
        return None

    def alloc(self, n: int) -> int:
        size = (int(n) + 15) & ~15
        if size <= 0:
            size = 16
        base = self.heap_ptr
        self.heap.append((base, base + size, bytearray(size)))
        self.heap_ptr += max(size, 0x10000)
        return base

    def rdmem(self, addr: int, size: int) -> int:
        if addr < self._ro_hi:
            for b, e, seg, u32 in self._ro_fast:
                if b <= addr < e:
                    off = addr - b
                    if size == 4 and not (off & 3) and u32 is not None:
                        return u32[off >> 2]
                    if size == 1:
                        return seg[off]
                    if off + size <= len(seg):
                        if size == 4:
                            return int(_STRUCT_I.unpack_from(seg, off)[0])
                        if size == 8:
                            return int(_STRUCT_Q.unpack_from(seg, off)[0])
                        if size == 2:
                            return int(_STRUCT_H.unpack_from(seg, off)[0])
                    return int.from_bytes(seg[off : off + size].ljust(size, b"\x00"), "little")
        if _AUD_VA <= addr < self.vend:
            off = addr - _AUD_VA
            idx = off >> 2
            if size == 4 and (off & 3) == 0:
                return self.vreg[idx]
            return (self.vreg[idx] >> ((off & 3) << 3)) & ((1 << (size << 3)) - 1)
        if 0x300FE000 <= addr < _AUD_RBP:
            return self.frame.get(_AUD_RBP - addr, 0) & ((1 << (size << 3)) - 1)
        if addr in self.globals:
            return self.globals[addr] & ((1 << (size << 3)) - 1)
        if _AUD_SLOT_BASE <= addr < 0x40948000:
            rel = addr - _AUD_SLOT_BASE
            buf = self.slot_arr[rel >> 15]
            off = rel & 0x7FFF
            if size == 4:
                return int(_STRUCT_I.unpack_from(buf, off)[0])
            if size == 1:
                return buf[off]
            if size == 8:
                return int(_STRUCT_Q.unpack_from(buf, off)[0])
            return int(_STRUCT_H.unpack_from(buf, off)[0])
        if addr >= _AUD_HEAP_BASE:
            if 0x50000000 <= addr < 0x50020000:
                off = addr - 0x50000000
                if size == 4:
                    return int(_STRUCT_I.unpack_from(self.zero, off)[0])
                return int.from_bytes(self.zero[off : off + size], "little")
            for hb, he, blk in self.heap:
                if hb <= addr < he:
                    off = addr - hb
                    if off + size <= len(blk):
                        if size == 4:
                            return int(_STRUCT_I.unpack_from(blk, off)[0])
                        if size == 1:
                            return blk[off]
                        if size == 8:
                            return int(_STRUCT_Q.unpack_from(blk, off)[0])
                        return int(_STRUCT_H.unpack_from(blk, off)[0])
                    return int.from_bytes(blk[off : off + size].ljust(size, b"\x00"), "little")
            return 0
        for b, e, seg, u32 in self._ro_slow:
            if b <= addr < e:
                off = addr - b
                if size == 4 and not (off & 3) and u32 is not None:
                    return u32[off >> 2]
                if off + size <= len(seg):
                    if size == 4:
                        return int(_STRUCT_I.unpack_from(seg, off)[0])
                    if size == 1:
                        return seg[off]
                    if size == 8:
                        return int(_STRUCT_Q.unpack_from(seg, off)[0])
                    return int(_STRUCT_H.unpack_from(seg, off)[0])
                return int.from_bytes(seg[off : off + size].ljust(size, b"\x00"), "little")
        return 0

    def wrmem(self, addr: int, size: int, val: int) -> None:
        if _AUD_VA <= addr < self.vend:
            off = addr - _AUD_VA
            idx = off >> 2
            if size == 4 and (off & 3) == 0:
                self.vreg[idx] = val & _MASK32
                return
            sh = (off & 3) << 3
            mask = ((1 << (size << 3)) - 1) << sh
            self.vreg[idx] = (self.vreg[idx] & ~mask) | ((val << sh) & mask)
            return
        if _AUD_SLOT_BASE <= addr < 0x40948000:
            rel = addr - _AUD_SLOT_BASE
            buf = self.slot_arr[rel >> 15]
            off = rel & 0x7FFF
            if size == 4:
                _STRUCT_I.pack_into(buf, off, val & _MASK32)
            elif size == 1:
                buf[off] = val & 0xFF
            elif size == 8:
                _STRUCT_Q.pack_into(buf, off, val & _MASK64)
            else:
                _STRUCT_H.pack_into(buf, off, val & 0xFFFF)
            return
        if 0x300FE000 <= addr < _AUD_RBP:
            self.frame[_AUD_RBP - addr] = val & ((1 << (size << 3)) - 1)
            return
        if addr >= _AUD_HEAP_BASE:
            if 0x50000000 <= addr < 0x50020000:
                off = addr - 0x50000000
                self.zero[off : off + size] = (val & ((1 << (size << 3)) - 1)).to_bytes(size, "little")
                return
            for hb, he, blk in self.heap:
                if hb <= addr < he:
                    off = addr - hb
                    if size == 4:
                        _STRUCT_I.pack_into(blk, off, val & _MASK32)
                    elif size == 1:
                        blk[off] = val & 0xFF
                    elif size == 8:
                        _STRUCT_Q.pack_into(blk, off, val & _MASK64)
                    else:
                        _STRUCT_H.pack_into(blk, off, val & 0xFFFF)
                    return
            return
        if addr in self.globals:
            self.globals[addr] = val & ((1 << (size << 3)) - 1)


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
        raise MediaError("audio RK88 chain has no valid edges (wrong VM or track type)", edges=0, starts=0)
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


def derive_text_key_iv(sinf2_bytes: bytes, *, max_steps: int = 10_000_000) -> tuple[bytes, bytes, int]:
    """Derive (key16, iv16, block_steps) for a Classic text/subtitle track (TT=0x23) via VM #3."""
    iv, sinf_iv, sinf_body = parse_audio_sinf2(sinf2_bytes)
    vreg_init, img_segs, run_vm = _get_text_runtime()
    machine = _FastAudioVM(vreg_init, img_segs, globals_init=_TEXT_GLOBALS)
    machine.slots["198"][:512] = sinf_iv + bytes(512 - len(sinf_iv))
    machine.slots["548"][:512] = sinf_body + bytes(512 - len(sinf_body))
    sd = _AUD_SLOTS["d80"]
    slot_d80 = machine.slots["d80"]
    for i in range(512):
        slot_d80[i] = _D80_CONST[i] ^ (((-31 * (sd + i)) & 0xFF) ^ 0xBB)
    rk_addr = machine.alloc(0x8000)
    machine.frame[0x368] = _AUD_VA
    machine.frame[0x198] = _AUD_SLOTS["198"]
    machine.frame[0x548] = _AUD_SLOTS["548"]
    machine.frame[0xD80] = _AUD_SLOTS["d80"]
    machine.frame[0xEF0] = rk_addr
    machine.frame[0x0D4] = 320 ^ _K_ENC
    machine.regs.update(
        {
            "rax": _TEXT_ENTRY,
            "rbx": 0x0,
            "rcx": 0x148680,
            "rdx": 0x8D442408,
            "rsi": 0x41C3A3CA,
            "rdi": 0x8BEF4FE0,
            "rbp": _AUD_RBP,
            "rsp": _AUD_RBP - 0x6078,
            "r8": _K_ENC,
            "r9": 0x5674D6,
            "r10": 0x0,
            "r11": 0x5C44D8A8,
            "r12": 0x7A921D66,
            "r13": 0x279,
            "r14": _TEXT_VREG_LEN,
            "r15": 0x27A,
        }
    )
    _, steps = run_vm(machine, entry=_TEXT_ENTRY, max_steps=max_steps)
    if len(machine.rk) < 88:
        raise MediaError("text sinf2 VM did not emit 88 RK words", emitted=len(machine.rk), steps=steps)
    rk = [machine.rk[i] for i in range(88)]
    key = _decode_text_rk88(rk)
    return key, iv, steps


def derive_audio_key_iv(sinf2_bytes: bytes, *, max_steps: int = 5_000_000) -> tuple[bytes, bytes, int]:
    """Derive (key16, iv16, block_steps) for a Classic audio (TT=0x24) or subtitle (TT=0x23) track from sinf2."""
    if sinf2_track_type(sinf2_bytes) == _TT_TEXT:
        return derive_text_key_iv(sinf2_bytes, max_steps=max(max_steps, 10_000_000))
    iv, sinf_iv, sinf_body = parse_audio_sinf2(sinf2_bytes)
    vreg_init, img_segs, blocks, run_vm = _get_audio_runtime()
    machine = _FastAudioVM(vreg_init, img_segs)
    machine.slots["198"][:512] = sinf_iv + bytes(512 - len(sinf_iv))
    machine.slots["548"][:512] = sinf_body + bytes(512 - len(sinf_body))
    sd = _AUD_SLOTS["d80"]
    slot_d80 = machine.slots["d80"]
    for i in range(512):
        slot_d80[i] = _D80_CONST[i] ^ (((-31 * (sd + i)) & 0xFF) ^ 0xBB)
    machine.frame[0x340] = _AUD_VA
    machine.frame[0x198] = _AUD_SLOTS["198"]
    machine.frame[0x548] = _AUD_SLOTS["548"]
    machine.frame[0xD80] = _AUD_SLOTS["d80"]
    machine.frame[0x50] = _AUD_SLOTS["50"]
    machine.regs["rbp"] = _AUD_RBP
    machine.regs["rsp"] = _AUD_RBP - 0x6078
    machine.regs["rax"] = 320 ^ _K_ENC
    machine.regs["r13"] = 0x148680
    machine.regs["r15"] = 1044
    machine.regs["r12"] = 0xD66A911F

    if run_vm is not None:
        _, steps = run_vm(machine, entry=0x567683, max_steps=max_steps)
    else:
        rip = 0x567683
        steps = 0
        while steps < max_steps and len(machine.rk) < 88:
            if rip == 0x5679C7:
                machine.rk[machine.regs["rcx"]] = machine.rdmem(
                    (machine.regs["rdx"] + machine.regs["rsi"] * 4) & _MASK64, 4
                )
            fn = blocks.get(rip)
            if fn is None:
                raise MediaError(f"audio VM reached unmapped block {rip:#x}", steps=steps)
            rip = fn(machine)
            steps += 1

    if len(machine.rk) < 88:
        raise MediaError("audio sinf2 VM did not emit 88 RK words", emitted=len(machine.rk), steps=steps)
    rk = [machine.rk[i] for i in range(88)]
    key = _decode_audio_rk88(rk)
    return key, iv, steps


def derive_track_key_iv(sinf2_bytes: bytes, track: str = "audio") -> tuple[bytes, bytes, int]:
    """Derive (key16, iv16, steps) for a Classic track (audio, video, or subtitle/text/clcp)."""
    normalized = track.strip().lower()
    if normalized not in ("video", "audio", "subtitle", "text", "clcp"):
        raise ValueError("track must be 'audio', 'video', or 'subtitle'")
    tt = sinf2_track_type(sinf2_bytes)
    if tt == _TT_TEXT:
        return derive_text_key_iv(sinf2_bytes)
    if tt == _TT_AUDIO:
        return derive_audio_key_iv(sinf2_bytes)
    if normalized == "video":
        return derive_video_key_iv(sinf2_bytes)
    if normalized in ("subtitle", "text", "clcp"):
        return derive_text_key_iv(sinf2_bytes)
    return derive_audio_key_iv(sinf2_bytes)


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
        _log.info("classic: deriving %s key via sinf2 VM (id=%d)...", track, tid)
        key, iv, steps = derive_track_key_iv(sinf2, track)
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
