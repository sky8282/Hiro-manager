"""ALAC damaged escape-frame detection and constrained last-sample recovery.

Background (upstream server-side use-after-free):
  Uncompressed (escape) ALAC frames are 4 bytes longer than raw PCM.
  When packaged under glibc, the trailing 4 bytes of every escape frame can be
  overwritten with heap chunk metadata before the clear tail is copied:

  - 16-bit stereo (4096 samples, 16388 bytes):
      Surviving: L[4095] upper 9 bits (128 integer candidates).
      Lost (23 bits): L[4095] lower 7 bits, R[4095] all 16 bits, plus END(111)+padding.
  - 24-bit stereo (4096 samples, 24580 bytes):
      Surviving: L[4095] all 24 bits, R[4095] upper 1 bit (sign bit).
      Lost (23 bits): R[4095] lower 23 bits, plus END(111)+padding.

Important accuracy note:
  The overwritten 4 bytes are physically absent from the distributed file.
  Recovery without an external lossless reference master is therefore a
  perceptual / statistical reconstruction (NOT bit-perfect): it restores valid
  ALAC framing (END=111 + zero padding) so decoders do not drop the frame, and
  estimates the missing last sample using surviving bit constraints plus a
  bilateral multi-channel vector autoregressive (VAR) model to suppress the
  audible boundary click.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import math
import os
import shutil
from pathlib import Path
import struct
import time
from typing import Callable, Iterator

from .errors import MediaError
from .media import (
    Box,
    MP4_ALAC_BROKEN_KEY,
    _iter_raw_boxes,
    _sample_entry_child_start,
    find_path,
    iter_boxes,
)

# Known little-endian uint32 glibc heap chunk-size signatures seen in damaged escape tails.
KNOWN_CHUNK_SIZE_LE32: frozenset[int] = frozenset({0x4010, 0x6010, 0x8010, 0x8050})
# Seconds between ISO BMFF / QuickTime epoch (1904-01-01) and Unix epoch (1970-01-01).
MAC_EPOCH_UNIX_OFFSET = 2082844800
_MAC_EPOCH_UTC = datetime(1904, 1, 1, tzinfo=timezone.utc)
# Cross-tool cap on listed damaged frames in the AlacBroken tag (am-hook / Hiro / AMDL).
MAX_ALAC_BROKEN_FRAMES = 50
ALAC_VERDICT_NO_END = "noEnd"
ALAC_VERDICT_HIDDEN = "hidden"
ALAC_VERDICT_OVERSIZE = "oversize"
_TAG_VALUE_SANITIZE_MAP = str.maketrans({";": " ", "=": " ", "\r": " ", "\n": " "})


@dataclass(frozen=True)
class ALACPackageInfo:
    """Source container packaging metadata extracted from ``moov/mvhd`` and ``moov/udta/swre``."""

    packaged_at: str = ""
    packager: str = ""


@dataclass(frozen=True)
class ALACConfig:
    """Parsed 24-byte ALACSpecificConfig from the ``alac`` magic cookie."""

    frame_length: int
    compatible_version: int
    bit_depth: int
    pb: int
    mb: int
    kb: int
    channels: int
    max_run: int
    max_frame_bytes: int
    avg_bit_rate: int
    sample_rate: int


@dataclass(frozen=True)
class PacketLocation:
    """Byte location of one ALAC packet inside an MP4/fMP4 byte stream."""

    index: int
    offset: int
    size: int


@dataclass(frozen=True)
class DamagedFrame:
    """Diagnostic record for one damaged ALAC escape frame."""

    frame_index: int
    offset: int
    size: int
    bit_depth: int
    channels: int
    sample_rate: int
    sample_count: int
    tail4: bytes
    tail4_le32: int
    escape_ok: bool
    chunk_size_match: bool
    invisible_to_end_check: bool
    corrupted_l: int | None
    corrupted_r: int | None
    l_anchor_range: tuple[int, int] | None
    r_sign_bit: int | None

    @property
    def verdict(self) -> str:
        """Return the cross-tool tail-damage verdict (``hidden`` or ``noEnd``)."""
        return ALAC_VERDICT_HIDDEN if self.invisible_to_end_check else ALAC_VERDICT_NO_END


@dataclass(frozen=True)
class ScanResult:
    """Result of scanning an ALAC MP4/fMP4 file for damaged escape frames."""

    config: ALACConfig
    container_kind: str
    total_frames: int
    escape_frames: int
    damaged_frames: tuple[DamagedFrame, ...]
    packaged_at: str = ""
    packager: str = ""


@dataclass(frozen=True)
class FrameRepairRecord:
    """Before/after details for one repaired escape frame."""

    frame_index: int
    offset: int
    size: int
    bit_depth: int
    method: str
    bit_perfect: bool
    corrupted_l: int
    corrupted_r: int | None
    repaired_l: int
    repaired_r: int | None
    old_tail4: bytes
    new_tail4: bytes
    channel_correlation: float
    candidates_evaluated: int
    cost_before: float
    cost_after: float
    elapsed_ms: float


@dataclass(frozen=True)
class RepairReport:
    """Summary of repairing an ALAC MP4/fMP4 payload."""

    config: ALACConfig
    container_kind: str
    total_frames: int
    escape_frames: int
    damaged_count: int
    repaired_count: int
    records: tuple[FrameRepairRecord, ...]
    damaged_frames: tuple[DamagedFrame, ...] = ()
    packaged_at: str = ""
    packager: str = ""


def _sign_extend(val: int, bits: int) -> int:
    mask = (1 << bits) - 1
    val &= mask
    if val & (1 << (bits - 1)):
        val -= 1 << bits
    return val


def escape_frame_ok(pkt: bytes, frame_len: int, channels: int, bits: int) -> bool | None:
    """Strict check for ALAC escape (uncompressed) frames.

    Returns:
        ``None`` if ``pkt`` is a compressed frame (not affected by the tail bug).
        ``True`` if ``pkt`` is an escape frame ending strictly in ``111`` + zero padding.
        ``False`` if ``pkt`` is an escape frame with malformed or non-zero trailing bits.
    """
    if len(pkt) < 3:
        return None
    total = len(pkt) * 8
    hdr = int.from_bytes(pkt[:3], "big") >> 1  # top 23 bits
    if not (hdr & 1):
        return None
    n = frame_len
    body = 23
    if (hdr >> 3) & 1:
        if total < 55:
            return False
        hdr55 = int.from_bytes(pkt[:7], "big") >> 1
        n = hdr55 & 0xFFFFFFFF
        body = 55
    end = body + n * channels * bits
    rest = total - end
    if rest < 3:
        return False
    need_bytes = (rest + 7) // 8
    tail = int.from_bytes(pkt[-need_bytes:], "big") & ((1 << rest) - 1)
    return tail == (0b111 << (rest - 3))


def is_chunk_size_signature(tail4: bytes, bit_depth: int | None = None) -> bool:
    """Return ``True`` if ``tail4`` matches known glibc heap chunk-size LE32 constants."""
    if len(tail4) != 4:
        return False
    le32 = int.from_bytes(tail4, "little")
    if bit_depth == 16:
        return le32 in {0x4010, 0x6010, 0x8050}
    if bit_depth == 24:
        return le32 in {0x6010, 0x8010}
    return le32 in KNOWN_CHUNK_SIZE_LE32


def _escape_tail_bits(pkt: bytes, frame_len: int, channels: int, bits: int) -> tuple[int, int, int]:
    """Return ``(sample_count, rest_bits, tail_value)`` for an escape packet."""
    total = len(pkt) * 8
    hdr = int.from_bytes(pkt[:3], "big") >> 1
    n = frame_len
    body = 23
    if (hdr >> 3) & 1 and total >= 55:
        hdr55 = int.from_bytes(pkt[:7], "big") >> 1
        n = hdr55 & 0xFFFFFFFF
        body = 55
    rest = total - (body + n * channels * bits)
    if rest <= 0:
        return n, rest, 0
    need_bytes = (rest + 7) // 8
    tail = int.from_bytes(pkt[-need_bytes:], "big") & ((1 << rest) - 1)
    return n, rest, tail


def _parse_alac_config_from_stsd(data: bytes, stsd_start: int, stsd_end: int) -> ALACConfig | None:
    if stsd_start + 8 > stsd_end:
        return None
    for entry in iter_boxes(data, stsd_start + 8, stsd_end):
        if entry.type != "alac":
            continue
        child_start = _sample_entry_child_start(data, entry.type, entry.payload_start, entry.end)
        if child_start + 8 > entry.end:
            continue
        alac_boxes: list[Box] = []
        for sub in iter_boxes(data, child_start, entry.end):
            if sub.type == "alac":
                alac_boxes.append(sub)
            elif sub.type == "wave":
                for nested in iter_boxes(data, sub.payload_start, sub.end):
                    if nested.type == "alac":
                        alac_boxes.append(nested)
        for sub in alac_boxes:
            pl = data[sub.payload_start:sub.end]
            if len(pl) >= 28:
                cfg_bytes = pl[4:28]
            elif len(pl) == 24:
                cfg_bytes = pl
            else:
                continue
            fl, cv, bd, pb, mb, kb, ch, mr, mfb, abr, sr = struct.unpack(">IBBBBBBHIII", cfg_bytes)
            return ALACConfig(
                frame_length=fl,
                compatible_version=cv,
                bit_depth=bd,
                pb=pb,
                mb=mb,
                kb=kb,
                channels=ch,
                max_run=mr,
                max_frame_bytes=mfb,
                avg_bit_rate=abr,
                sample_rate=sr,
            )
    return None


def _parse_tkhd_track_id(data: bytes, trak_start: int, trak_end: int) -> int | None:
    for box in iter_boxes(data, trak_start, trak_end):
        if box.type == "tkhd":
            pl = data[box.payload_start:box.end]
            if len(pl) < 20:
                return None
            version = pl[0]
            off = 20 if version == 1 else 12
            if len(pl) >= off + 4:
                return int.from_bytes(pl[off:off + 4], "big")
    return None


def _find_alac_track(data: bytes) -> tuple[ALACConfig, int | None, tuple[int, int], tuple[int, int]]:
    """Locate the ALAC track inside ``moov`` (skipping ``free``/``skip`` boxes)."""
    moov_box: Box | None = None
    for box in iter_boxes(data):
        if box.type == "moov":
            moov_box = box
            break
    if moov_box is None:
        raise MediaError("no moov box found in ALAC container")

    for trak in iter_boxes(data, moov_box.payload_start, moov_box.end):
        if trak.type != "trak":
            continue
        stbl_spans = find_path(data[trak.start:trak.end], ["trak", "mdia", "minf", "stbl"])
        if not stbl_spans:
            continue
        stbl_start = trak.start + stbl_spans[0][0]
        stbl_end = trak.start + stbl_spans[0][1]
        for child in iter_boxes(data, stbl_start, stbl_end):
            if child.type == "stsd":
                cfg = _parse_alac_config_from_stsd(data, child.payload_start, child.end)
                if cfg is not None:
                    track_id = _parse_tkhd_track_id(data, trak.payload_start, trak.end)
                    return cfg, track_id, (moov_box.payload_start, moov_box.end), (stbl_start, stbl_end)
    raise MediaError("no ALAC sample entry found in moov")


def _parse_stbl_packets(data: bytes, stbl_start: int, stbl_end: int) -> list[PacketLocation]:
    """Parse sample offsets and sizes from a classic MP4 ``stbl``."""
    stsz_pl: bytes | None = None
    stsc_pl: bytes | None = None
    chunk_offsets: list[int] = []
    for box in iter_boxes(data, stbl_start, stbl_end):
        pl = data[box.payload_start:box.end]
        if box.type == "stsz":
            stsz_pl = pl
        elif box.type == "stsc":
            stsc_pl = pl
        elif box.type == "stco":
            count = int.from_bytes(pl[4:8], "big")
            chunk_offsets = [int.from_bytes(pl[8 + 4 * i:12 + 4 * i], "big") for i in range(count)]
        elif box.type == "co64":
            count = int.from_bytes(pl[4:8], "big")
            chunk_offsets = [int.from_bytes(pl[8 + 8 * i:16 + 8 * i], "big") for i in range(count)]

    if stsz_pl is None or stsc_pl is None or not chunk_offsets:
        return []
    sample_size_const = int.from_bytes(stsz_pl[4:8], "big")
    sample_count = int.from_bytes(stsz_pl[8:12], "big")
    if sample_count == 0:
        return []
    if sample_size_const != 0:
        sizes = [sample_size_const] * sample_count
    else:
        sizes = [int.from_bytes(stsz_pl[12 + 4 * i:16 + 4 * i], "big") for i in range(sample_count)]

    stsc_count = int.from_bytes(stsc_pl[4:8], "big")
    stsc_entries: list[tuple[int, int]] = []
    for i in range(stsc_count):
        base = 8 + 12 * i
        first_chunk = int.from_bytes(stsc_pl[base:base + 4], "big")
        samples_per_chunk = int.from_bytes(stsc_pl[base + 4:base + 8], "big")
        stsc_entries.append((first_chunk, samples_per_chunk))

    packets: list[PacketLocation] = []
    sample_idx = 0
    num_chunks = len(chunk_offsets)
    for idx_e, (first_chunk, spc) in enumerate(stsc_entries):
        next_chunk = stsc_entries[idx_e + 1][0] if idx_e + 1 < len(stsc_entries) else num_chunks + 1
        for chunk_1based in range(first_chunk, min(next_chunk, num_chunks + 1)):
            cursor = chunk_offsets[chunk_1based - 1]
            for _ in range(spc):
                if sample_idx >= sample_count:
                    return packets
                sz = sizes[sample_idx]
                packets.append(PacketLocation(index=sample_idx, offset=cursor, size=sz))
                cursor += sz
                sample_idx += 1
    return packets


def _trex_default_sizes(data: bytes, moov_span: tuple[int, int]) -> dict[int, int]:
    """Return per-track default sample sizes declared by ``mvex/trex``."""
    sizes: dict[int, int] = {}
    for box in iter_boxes(data, moov_span[0], moov_span[1]):
        if box.type != "mvex":
            continue
        for sub in iter_boxes(data, box.payload_start, box.end):
            if sub.type != "trex":
                continue
            pl = data[sub.payload_start:sub.end]
            if len(pl) >= 20:
                sizes[int.from_bytes(pl[4:8], "big")] = int.from_bytes(pl[16:20], "big")
    return sizes


def _next_mdat_payload_start(top_boxes: list[Box], moof_index: int) -> int | None:
    """Return the payload offset of the ``mdat`` that follows ``top_boxes[moof_index]``."""
    for j in range(moof_index + 1, len(top_boxes)):
        if top_boxes[j].type == "mdat":
            return top_boxes[j].payload_start
        if top_boxes[j].type == "moof":
            return None
    return None


def _packets_from_moof(
    moof_bytes: bytes,
    *,
    moof_start: int,
    trex_sizes: dict[int, int],
    target_track_id: int | None,
    mdat_payload_start: int | None,
    file_size: int,
    first_index: int,
) -> list[PacketLocation]:
    """Parse the ``traf/trun`` sample table of one ``moof`` into absolute packet locations."""
    packets: list[PacketLocation] = []
    pkt_index = first_index
    for traf_start, traf_end in find_path(moof_bytes, ["moof", "traf"]):
        children = list(iter_boxes(moof_bytes, traf_start, traf_end))
        tfhds = [c for c in children if c.type == "tfhd"]
        truns = [c for c in children if c.type == "trun"]
        if not truns:
            continue
        track_id = target_track_id or 1
        default_size = trex_sizes.get(track_id, 0)
        base_data_offset = moof_start
        if tfhds:
            pl = moof_bytes[tfhds[0].payload_start:tfhds[0].end]
            flags = int.from_bytes(pl[1:4], "big")
            track_id = int.from_bytes(pl[4:8], "big")
            if target_track_id is not None and track_id != target_track_id:
                continue
            default_size = trex_sizes.get(track_id, 0)
            pos = 8
            if flags & 0x000001:
                base_data_offset = int.from_bytes(pl[pos:pos + 8], "big")
                pos += 8
            if flags & 0x000002:
                pos += 4
            if flags & 0x000008:
                pos += 4
            if flags & 0x000010:
                default_size = int.from_bytes(pl[pos:pos + 4], "big")
                pos += 4
        cursor: int | None = None
        for trun in truns:
            pl = moof_bytes[trun.payload_start:trun.end]
            flags = int.from_bytes(pl[1:4], "big")
            count = int.from_bytes(pl[4:8], "big")
            pos = 8
            if flags & 0x000001:
                data_off = int.from_bytes(pl[pos:pos + 4], "big", signed=True)
                pos += 4
                cursor = base_data_offset + data_off
            elif cursor is None:
                if mdat_payload_start is None:
                    raise MediaError("moof/trun without data_offset or following mdat")
                cursor = mdat_payload_start
            if flags & 0x000004:
                pos += 4
            for _ in range(count):
                if flags & 0x000100:
                    pos += 4
                if flags & 0x000200:
                    sz = int.from_bytes(pl[pos:pos + 4], "big")
                    pos += 4
                else:
                    sz = default_size
                if flags & 0x000400:
                    pos += 4
                if flags & 0x000800:
                    pos += 4
                if cursor < 0 or cursor + sz > file_size:
                    raise MediaError("packet offset out of bounds", offset=cursor, size=sz)
                packets.append(PacketLocation(index=pkt_index, offset=cursor, size=sz))
                cursor += sz
                pkt_index += 1
    return packets


def _parse_fmp4_packets(
    data: bytes,
    moov_span: tuple[int, int],
    target_track_id: int | None,
) -> list[PacketLocation]:
    """Parse sample offsets and sizes from fragmented MP4 moof/trun boxes."""
    trex_sizes = _trex_default_sizes(data, moov_span)
    top_boxes = list(iter_boxes(data))
    packets: list[PacketLocation] = []
    for idx_b, box in enumerate(top_boxes):
        if box.type != "moof":
            continue
        packets.extend(
            _packets_from_moof(
                data[box.start:box.end],
                moof_start=box.start,
                trex_sizes=trex_sizes,
                target_track_id=target_track_id,
                mdat_payload_start=_next_mdat_payload_start(top_boxes, idx_b),
                file_size=len(data),
                first_index=len(packets),
            )
        )
    return packets


def parse_alac_packets(data: bytes) -> tuple[ALACConfig, str, list[PacketLocation]]:
    """Parse ALAC codec config and all packet locations from an MP4 or fMP4 buffer."""
    cfg, track_id, moov_span, stbl_span = _find_alac_track(data)
    fmp4_packets = _parse_fmp4_packets(data, moov_span, track_id)
    if fmp4_packets:
        return cfg, "fmp4", fmp4_packets
    mp4_packets = _parse_stbl_packets(data, stbl_span[0], stbl_span[1])
    return cfg, "mp4", mp4_packets


# ---------------------------------------------------------------------------
# Pure-Python bit-exact ALAC packet decoder (mono/stereo, 16/24-bit)
# ---------------------------------------------------------------------------

class _BitReader:
    __slots__ = ("data", "pos", "total")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.total = len(data) * 8

    def read(self, n: int) -> int:
        if n == 0:
            return 0
        byte_idx = self.pos >> 3
        bit_off = self.pos & 7
        need_bytes = (bit_off + n + 7) >> 3
        chunk = int.from_bytes(self.data[byte_idx:byte_idx + need_bytes], "big")
        self.pos += n
        return (chunk >> (need_bytes * 8 - bit_off - n)) & ((1 << n) - 1)

    def read_signed(self, n: int) -> int:
        v = self.read(n)
        return v - (1 << n) if v >= (1 << (n - 1)) else v

    def count_leading_ones(self, max_ones: int) -> int:
        c = 0
        data = self.data
        pos = self.pos
        total = self.total
        while c < max_ones and pos < total:
            bit = (data[pos >> 3] >> (7 - (pos & 7))) & 1
            pos += 1
            if bit:
                c += 1
            else:
                break
        self.pos = pos
        return c


def _decode_scalar(br: _BitReader, k: int, bps: int) -> int:
    q = br.count_leading_ones(9)
    if q > 8:
        return br.read(bps)
    if k == 0:
        return 0
    if k == 1:
        return q
    b = br.read(k - 1)
    if b > 0:
        b = ((b << 1) | br.read(1)) - 1
    return q * ((1 << k) - 1) + b


def _decode_rice_block(br: _BitReader, num_samples: int, bps: int, rice_mod: int, kb: int, history_init: int = 128) -> list[int]:
    out = [0] * num_samples
    history = history_init
    sign_mod = 0
    i = 0
    while i < num_samples:
        k = ((history >> 9) + 3).bit_length() - 1
        if k > kb:
            k = kb
        coded = _decode_scalar(br, k, bps)
        val = coded + sign_mod
        sign_mod = 0
        s = -((val + 1) >> 1) if (val & 1) else (val >> 1)
        out[i] = _sign_extend(s, bps)
        if coded > 0xFFFF:
            history = 0xFFFF
        else:
            history += val * rice_mod - ((history * rice_mod) >> 9)
        i += 1
        if history < 128 and i < num_samples:
            clz = 32 - history.bit_length() if history > 0 else 32
            k_z = clz - 24 + ((history + 16) >> 6)
            if k_z > kb:
                k_z = kb
            elif k_z < 0:
                k_z = 0
            zrun = _decode_scalar(br, k_z, 16)
            if zrun > num_samples - i:
                zrun = num_samples - i
            i += zrun
            if zrun < 0xFFFF:
                sign_mod = 1
            history = 0
    return out


def _lpc_unpredict(err: list[int], bps: int, order: int, qshift: int, coefs: list[int]) -> list[int]:
    n = len(err)
    if n == 0:
        return []
    if order == 0:
        return err[:]
    out = [0] * n
    out[0] = err[0]
    if order == 31:
        for i in range(1, n):
            out[i] = _sign_extend(out[i - 1] + err[i], bps)
        return out
    c = coefs[:]
    for i in range(1, min(order + 1, n)):
        out[i] = _sign_extend(out[i - 1] + err[i], bps)
    half = 1 << (qshift - 1) if qshift > 0 else 0
    for i in range(order + 1, n):
        val0 = out[i - order - 1]
        pred = half
        for j in range(order):
            pred += (out[i - 1 - j] - val0) * c[j]
        pred >>= qshift
        ev = err[i]
        out[i] = _sign_extend(val0 + pred + ev, bps)
        if ev != 0:
            err_sgn = 1 if ev > 0 else -1
            for j in range(order):
                d = val0 - out[i - order + j]
                if d == 0:
                    continue
                d_sgn = 1 if d > 0 else -1
                c[order - 1 - j] -= err_sgn * d_sgn
                val = d * d_sgn * err_sgn
                ev -= (val >> qshift) * (j + 1)
                if ev * err_sgn <= 0:
                    break
    return out


def _decode_payload(br: _BitReader, cfg: ALACConfig) -> tuple[list[int], list[int]]:
    """Decode one ALAC packet body (compressed or escape) into signed PCM channel lists."""
    tag = br.read(3)
    if (cfg.channels == 2 and tag != 1) or (cfg.channels == 1 and tag != 0):
        raise MediaError("unsupported ALAC channel element tag", tag=tag, channels=cfg.channels)
    _inst = br.read(4)
    _unused = br.read(12)
    has_size = br.read(1)
    extra_bytes = br.read(2)
    is_uncompressed = br.read(1)
    n = br.read(32) if has_size else cfg.frame_length
    bits = cfg.bit_depth
    channels = cfg.channels

    if is_uncompressed:
        if channels == 2:
            left = [0] * n
            right = [0] * n
            for i in range(n):
                left[i] = br.read_signed(bits)
                right[i] = br.read_signed(bits)
            return left, right
        return [br.read_signed(bits) for _ in range(n)], []

    extra_bits = extra_bytes * 8
    # The two interlacing bytes (shift + left weight) are present for *every*
    # ALAC element, not only stereo CPEs: a mono SCE also carries them (its
    # left weight is simply unused).  They must be consumed unconditionally so
    # the per-channel predictor header stays byte-aligned; skipping them for
    # mono desynchronises the bitstream and corrupts the whole frame.
    mix_bits = br.read(8)
    mix_res = br.read(8)
    bps = bits - extra_bits + (1 if channels == 2 else 0)
    preds: list[tuple[int, int, int, int, list[int]]] = []
    for _ in range(channels):
        pt = br.read(4)
        qs = br.read(4)
        rm = br.read(3)
        od = br.read(5)
        cs = [br.read_signed(16) for _ in range(od)]
        preds.append((pt, qs, rm, od, cs))
    extra: list[list[int]] | None = None
    if extra_bits > 0:
        extra = [[0] * n for _ in range(channels)]
        for i in range(n):
            for ch_i in range(channels):
                extra[ch_i][i] = br.read(extra_bits)
    ch_data: list[list[int]] = []
    for ch_i in range(channels):
        _pt, qs, rm, od, cs = preds[ch_i]
        err = _decode_rice_block(br, n, bps, (rm * cfg.pb) // 4, cfg.kb, cfg.mb)
        ch_data.append(_lpc_unpredict(err, bps, od, qs, cs))
    if channels == 2:
        u_ch, v_ch = ch_data[0], ch_data[1]
        if mix_res != 0:
            left = [0] * n
            right = [0] * n
            for i in range(n):
                r_val = u_ch[i] - ((v_ch[i] * mix_res) >> mix_bits)
                l_val = r_val + v_ch[i]
                left[i] = _sign_extend(l_val, bits - extra_bits)
                right[i] = _sign_extend(r_val, bits - extra_bits)
        else:
            left = [_sign_extend(u, bits - extra_bits) for u in u_ch]
            right = [_sign_extend(v, bits - extra_bits) for v in v_ch]
        if extra is not None:
            left = [(left[i] << extra_bits) | extra[0][i] for i in range(n)]
            right = [(right[i] << extra_bits) | extra[1][i] for i in range(n)]
        return left, right
    mono = ch_data[0]
    if extra is not None:
        mono = [(mono[i] << extra_bits) | extra[0][i] for i in range(n)]
    return mono, []


def _decode_packet_bits(pkt: bytes, cfg: ALACConfig) -> tuple[list[int], list[int], int]:
    """Decode one packet and return the PCM plus the bit offset of the trailing END tag."""
    br = _BitReader(pkt)
    left, right = _decode_payload(br, cfg)
    return left, right, br.pos


def decode_alac_packet(pkt: bytes, cfg: ALACConfig) -> tuple[list[int], list[int]]:
    """Decode one mono or stereo ALAC packet (compressed or escape) to signed PCM lists."""
    left, right, _end_bit = _decode_packet_bits(pkt, cfg)
    return left, right


def _extract_last_sample_and_anchors(
    pkt: bytes,
    cfg: ALACConfig,
    sample_count: int,
    rest_bits: int,
) -> tuple[int | None, int | None, tuple[int, int] | None, int | None]:
    """Extract raw last sample (L, R) and surviving bit anchors for stereo 16/24-bit."""
    if rest_bits < 3 or len(pkt) < 8:
        return None, None, None, None
    tail_window = int.from_bytes(pkt[-8:], "big")
    if cfg.channels == 2 and cfg.bit_depth == 16 and rest_bits == 9:
        r_raw = _sign_extend((tail_window >> 9) & 0xFFFF, 16)
        l_raw = _sign_extend((tail_window >> 25) & 0xFFFF, 16)
        l_base = _sign_extend((tail_window >> 25) & 0xFF80, 16)
        return l_raw, r_raw, (l_base, l_base + 127), None
    if cfg.channels == 2 and cfg.bit_depth == 24 and rest_bits == 9:
        r_raw = _sign_extend((tail_window >> 9) & 0xFFFFFF, 24)
        l_raw = _sign_extend((tail_window >> 33) & 0xFFFFFF, 24)
        r_sign = (tail_window >> 32) & 1
        return l_raw, r_raw, None, r_sign
    if cfg.channels == 1 and cfg.bit_depth in (16, 24):
        mask = (1 << cfg.bit_depth) - 1
        l_raw = _sign_extend((tail_window >> rest_bits) & mask, cfg.bit_depth)
        return l_raw, None, None, None
    return None, None, None, None


_MAX_MOOV_BYTES = 64 * 1024 * 1024


def _file_size(fp) -> int:
    return fp.seek(0, os.SEEK_END)


def _read_span(fp, offset: int, size: int) -> bytes:
    fp.seek(offset)
    data = fp.read(size)
    if len(data) != size:
        raise MediaError("unexpected EOF while reading box", offset=offset, size=size)
    return data


def _iter_file_boxes(fp, file_size: int) -> Iterator[Box]:
    """Yield top-level boxes of an open file without loading their payloads."""
    offset = 0
    while offset + 8 <= file_size:
        fp.seek(offset)
        head = fp.read(16)
        if len(head) < 8:
            return
        size = int.from_bytes(head[0:4], "big")
        box_type = head[4:8].decode("latin-1")
        header = 8
        if size == 1:
            if len(head) < 16:
                raise MediaError("truncated 64-bit box header", offset=offset)
            size = int.from_bytes(head[8:16], "big")
            header = 16
        elif size == 0:
            size = file_size - offset
        if size < header or offset + size > file_size:
            raise MediaError("malformed box", box=box_type, offset=offset, size=size)
        yield Box(type=box_type, start=offset, size=size)
        offset += size


def _is_non_ascii_packed_iso639(b0: int, b1: int) -> bool:
    if 0x20 <= b0 <= 0x7E and 0x20 <= b1 <= 0x7E:
        return False
    val = (b0 << 8) | b1
    if val & 0x8000:
        return False
    c1 = (val >> 10) & 0x1F
    c2 = (val >> 5) & 0x1F
    c3 = val & 0x1F
    return 1 <= c1 <= 26 and 1 <= c2 <= 26 and 1 <= c3 <= 26


def _decode_swre_payload(payload: bytes) -> str:
    if not payload:
        return ""
    if len(payload) >= 6 and payload[:4] == b"\x00\x00\x00\x00":
        text = payload[6:]
    elif len(payload) >= 2 and _is_non_ascii_packed_iso639(payload[0], payload[1]):
        text = payload[2:]
    else:
        text = payload
    nul = text.find(b"\x00")
    if nul >= 0:
        text = text[:nul]
    try:
        return text.decode("utf-8").strip()
    except UnicodeDecodeError:
        return ""


def _parse_mvhd_creation_time(payload: bytes) -> str:
    if len(payload) < 8:
        return ""
    version = payload[0]
    if version == 0:
        secs = int.from_bytes(payload[4:8], "big")
    elif version == 1:
        if len(payload) < 12:
            return ""
        secs = int.from_bytes(payload[4:12], "big")
    else:
        return ""
    if secs == 0 or secs > 0x7FFFFFFFFFFFFFFF:
        return ""
    try:
        dt = _MAC_EPOCH_UTC + timedelta(seconds=secs)
    except (OverflowError, ValueError, OSError):
        return ""
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_package_info(moov_bytes: bytes) -> ALACPackageInfo:
    """Parse ``mvhd`` creation time and ``udta/swre`` packager string from a raw ``moov`` box."""
    try:
        top = list(_iter_raw_boxes(moov_bytes))
    except MediaError:
        return ALACPackageInfo()
    if len(top) != 1 or top[0][0] != b"moov":
        return ALACPackageInfo()
    _, _, moov_payload, moov_end = top[0]
    packaged_at = ""
    packager = ""
    try:
        children = list(_iter_raw_boxes(moov_bytes, moov_payload, moov_end))
    except MediaError:
        return ALACPackageInfo()
    for c_type, _c_start, c_payload, c_end in children:
        if c_type == b"mvhd" and not packaged_at:
            packaged_at = _parse_mvhd_creation_time(moov_bytes[c_payload:c_end])
        elif c_type == b"udta" and not packager:
            try:
                udta_children = list(_iter_raw_boxes(moov_bytes, c_payload, c_end))
            except MediaError:
                continue
            for u_type, _u_start, u_payload, u_end in udta_children:
                if u_type == b"swre":
                    sw = _decode_swre_payload(moov_bytes[u_payload:u_end])
                    if sw:
                        packager = sw
                        break
    return ALACPackageInfo(packaged_at=packaged_at, packager=packager)


def _extract_moov_bytes(data: bytes) -> bytes:
    for box in iter_boxes(data):
        if box.type == "moov":
            return data[box.start:box.end]
    return b""


def _sanitize_alac_tag_value(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    return text.translate(_TAG_VALUE_SANITIZE_MAP).strip()


def format_alac_broken_tag(
    result: ScanResult | RepairReport | None,
    *,
    end_tag_repaired: bool | None = None,
    concealed: bool | None = None,
    checked_at: datetime | None = None,
    by: str = "hiro",
) -> str:
    """Format an AMDL/am-hook-compatible ``AlacBroken`` diagnostic tag string.

    Returns ``""`` for clean tracks (no damaged or repaired frames) so clean
    files receive no ``----:com.apple.iTunes:AlacBroken`` tag. Frame indices in
    ``bad=`` are 0-based with frame-start timestamps in seconds to 3 decimals.
    """
    if result is None:
        return ""

    if isinstance(result, RepairReport):
        damaged_frames = result.damaged_frames
        total_affected = max(result.damaged_count, len(damaged_frames))
        if total_affected == 0 and result.repaired_count == 0:
            return ""
        total_affected = max(total_affected, result.repaired_count)
        if end_tag_repaired is None:
            end_tag_repaired = result.repaired_count > 0
        if concealed is None:
            concealed = any(rec.method != "end_tag_only" for rec in result.records)
        fallback_indices = (
            tuple((rec.frame_index, ALAC_VERDICT_NO_END) for rec in result.records)
            if not damaged_frames and result.records
            else ()
        )
    else:
        damaged_frames = result.damaged_frames
        total_affected = len(damaged_frames)
        if total_affected == 0:
            return ""
        if end_tag_repaired is None:
            end_tag_repaired = False
        if concealed is None:
            concealed = False
        fallback_indices = ()

    hidden = sum(1 for frame in damaged_frames if frame.verdict == ALAC_VERDICT_HIDDEN)
    oversize = sum(1 for frame in damaged_frames if frame.verdict == ALAC_VERDICT_OVERSIZE)
    no_end = max(0, total_affected - hidden - oversize)

    spf = result.config.frame_length if result.config.frame_length > 0 else 4096
    bit_depth = result.config.bit_depth
    sample_rate = result.config.sample_rate

    frame_entries: list[tuple[int, str]] = (
        [(frame.frame_index, frame.verdict or ALAC_VERDICT_NO_END) for frame in damaged_frames]
        if damaged_frames
        else list(fallback_indices)
    )
    bad_parts: list[str] = []
    for frame0, verdict in frame_entries[:MAX_ALAC_BROKEN_FRAMES]:
        if frame0 < 0:
            continue
        if sample_rate > 0:
            sec = (frame0 * spf) / float(sample_rate)
            bad_parts.append(f"#{frame0}@{sec:.3f}:{verdict}")
        else:
            bad_parts.append(f"#{frame0}:{verdict}")
    bad = ",".join(bad_parts)
    if bad and total_affected > len(bad_parts):
        bad += ",\u2026"

    fields: list[str] = []

    def add(key: str, val: str) -> None:
        if val:
            fields.append(f"{key}={val}")

    add("result", "damaged")
    add("noEnd", str(no_end))
    add("hidden", str(hidden))
    add("oversize", str(oversize))
    if result.total_frames > 0:
        add("frames", str(result.total_frames))
    if result.escape_frames > 0:
        add("escapes", str(result.escape_frames))
    if bit_depth > 0 and sample_rate > 0:
        add("format", f"{bit_depth}/{sample_rate}")
    add("bad", bad)
    add("packaged", (result.packaged_at or "").strip())
    add("packager", _sanitize_alac_tag_value(result.packager))
    add("endTagRepair", "on" if end_tag_repaired else "off")
    if concealed:
        add("conceal", "on")
    if checked_at is not None:
        utc_dt = (
            checked_at.replace(tzinfo=timezone.utc)
            if checked_at.tzinfo is None
            else checked_at.astimezone(timezone.utc)
        )
        add("checked", utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"))
    add("by", _sanitize_alac_tag_value(by))
    return "; ".join(fields)


def write_alac_broken_tag(
    path: str | Path,
    tag: str,
    *,
    fsync: bool = True,
) -> Path:
    """Embed ``----:com.apple.iTunes:AlacBroken`` into an MP4/M4A file (no-op when ``tag`` is empty)."""
    from .media_pipeline import write_mp4_freeform_tag

    target = Path(path)
    clean_tag = (tag or "").strip()
    if not clean_tag:
        return target
    return write_mp4_freeform_tag(target, MP4_ALAC_BROKEN_KEY, clean_tag, fsync=fsync)


def _stream_layout(fp, file_size: int) -> tuple[ALACConfig, str, list[PacketLocation], ALACPackageInfo]:
    """Resolve the ALAC codec config, packet table, and packaging metadata using bounded reads only."""
    top = list(_iter_file_boxes(fp, file_size))
    moov_box = next((box for box in top if box.type == "moov"), None)
    if moov_box is None:
        raise MediaError("no moov box found in ALAC container")
    if moov_box.size > _MAX_MOOV_BYTES:
        raise MediaError(
            "moov box exceeds the bounded ALAC scan limit",
            size=moov_box.size,
            limit=_MAX_MOOV_BYTES,
        )
    moov_bytes = _read_span(fp, moov_box.start, moov_box.size)
    pkg = extract_package_info(moov_bytes)
    cfg, track_id, moov_span, stbl_span = _find_alac_track(moov_bytes)
    trex_sizes = _trex_default_sizes(moov_bytes, moov_span)
    packets: list[PacketLocation] = []
    for idx_b, box in enumerate(top):
        if box.type != "moof":
            continue
        packets.extend(
            _packets_from_moof(
                _read_span(fp, box.start, box.size),
                moof_start=box.start,
                trex_sizes=trex_sizes,
                target_track_id=track_id,
                mdat_payload_start=_next_mdat_payload_start(top, idx_b),
                file_size=file_size,
                first_index=len(packets),
            )
        )
    if packets:
        return cfg, "fmp4", packets, pkg
    return cfg, "mp4", _parse_stbl_packets(moov_bytes, stbl_span[0], stbl_span[1]), pkg


def _scan_packets(
    cfg: ALACConfig,
    container_kind: str,
    packets: list[PacketLocation],
    read_packet: Callable[[PacketLocation], bytes],
    *,
    package_info: ALACPackageInfo | None = None,
) -> ScanResult:
    """Classify every packet and collect damaged escape frames."""
    escape_frames = 0
    damaged: list[DamagedFrame] = []
    for loc in packets:
        pkt = read_packet(loc)
        ok = escape_frame_ok(pkt, cfg.frame_length, cfg.channels, cfg.bit_depth)
        if ok is None:
            continue
        escape_frames += 1
        tail4 = pkt[-4:] if len(pkt) >= 4 else pkt
        tail4_le32 = int.from_bytes(tail4, "little") if len(tail4) == 4 else 0
        chunk_match = is_chunk_size_signature(tail4, cfg.bit_depth)
        if ok and not chunk_match:
            continue
        sample_count, rest_bits, tail_val = _escape_tail_bits(
            pkt, cfg.frame_length, cfg.channels, cfg.bit_depth
        )
        has_end_tag = rest_bits >= 3 and ((tail_val >> (rest_bits - 3)) == 0b111)
        invisible = (not ok) and has_end_tag
        l_raw, r_raw, l_anchor, r_sign = _extract_last_sample_and_anchors(
            pkt, cfg, sample_count, rest_bits
        )
        damaged.append(
            DamagedFrame(
                frame_index=loc.index,
                offset=loc.offset,
                size=loc.size,
                bit_depth=cfg.bit_depth,
                channels=cfg.channels,
                sample_rate=cfg.sample_rate,
                sample_count=sample_count,
                tail4=tail4,
                tail4_le32=tail4_le32,
                escape_ok=ok,
                chunk_size_match=chunk_match,
                invisible_to_end_check=invisible,
                corrupted_l=l_raw,
                corrupted_r=r_raw,
                l_anchor_range=l_anchor,
                r_sign_bit=r_sign,
            )
        )
    pkg = package_info or ALACPackageInfo()
    return ScanResult(
        config=cfg,
        container_kind=container_kind,
        total_frames=len(packets),
        escape_frames=escape_frames,
        damaged_frames=tuple(damaged),
        packaged_at=pkg.packaged_at,
        packager=pkg.packager,
    )


def scan_alac_bytes(data: bytes) -> ScanResult:
    """Scan an ALAC MP4/fMP4 byte stream and report all damaged escape frames."""
    cfg, container_kind, packets = parse_alac_packets(data)
    pkg = extract_package_info(_extract_moov_bytes(data))
    return _scan_packets(
        cfg,
        container_kind,
        packets,
        lambda loc: data[loc.offset:loc.offset + loc.size],
        package_info=pkg,
    )


def scan_alac_file(path: str | Path) -> ScanResult:
    """Scan an ALAC MP4/fMP4 file using bounded reads (one packet at a time).

    Only the ``moov`` box, one ``moof`` box and a single packet are resident at any
    moment, so multi-gigabyte lossless files no longer require a full-file buffer.
    """
    with Path(path).open("rb") as fp:
        file_size = _file_size(fp)
        cfg, container_kind, packets, pkg = _stream_layout(fp, file_size)
        return _scan_packets(
            cfg,
            container_kind,
            packets,
            lambda loc: _read_span(fp, loc.offset, loc.size),
            package_info=pkg,
        )


# ---------------------------------------------------------------------------
# Linear algebra & bilateral VAR(p) constrained sample solver
# ---------------------------------------------------------------------------

def _solve_linear_system(matrix: list[list[float]], rhs: list[float]) -> list[float]:
    n = len(rhs)
    aug = [matrix[i][:] + [rhs[i]] for i in range(n)]
    for col in range(n):
        piv = max(range(col, n), key=lambda r: abs(aug[r][col]))
        if abs(aug[piv][col]) < 1e-12:
            continue
        if piv != col:
            aug[col], aug[piv] = aug[piv], aug[col]
        div = aug[col][col]
        row_c = aug[col]
        for j in range(col, n + 1):
            row_c[j] /= div
        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            if factor != 0.0:
                row_r = aug[r]
                for j in range(col, n + 1):
                    row_r[j] -= factor * row_c[j]
    return [aug[i][n] for i in range(n)]


def _local_correlation(left: list[int], right: list[int], t: int, half_window: int = 64) -> float:
    lo = max(0, t - half_window)
    hi = min(len(left), t + half_window + 1)
    xs = [float(left[i]) for i in range(lo, hi) if i != t]
    ys = [float(right[i]) for i in range(lo, hi) if i != t]
    if len(xs) < 2:
        return 0.0
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    cov = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    vx = sum((x - mx) ** 2 for x in xs)
    vy = sum((y - my) ** 2 for y in ys)
    if vx <= 0.0 or vy <= 0.0:
        return 0.0
    return cov / math.sqrt(vx * vy)


def _fit_bilateral_var2_quadratic(
    left: list[int],
    right: list[int],
    t: int,
    order: int = 16,
    half_window: int = 512,
    reg: float = 1e-4,
) -> tuple[float, float, float, float, float]:
    """Fit 2x2 VAR(p) around sample ``t`` and return quadratic form ``(H00, H01, H11, g0, g1)``.

    Minimizing ``Q(xL, xR) = H00*xL^2 + 2*H01*xL*xR + H11*xR^2 + 2*g0*xL + 2*g1*xR``
    minimizes the sum of Mahalanobis-weighted VAR residuals across all ``p + 1``
    equations involving the missing sample ``(L[t], R[t])``.
    """
    n_total = len(left)
    lo = max(order, t - half_window)
    hi = min(n_total - 1, t + half_window)
    clean_n = [n for n in range(lo, hi + 1) if not (n - order <= t <= n)]
    # Adapt order downward if context is very short (e.g. unit tests / very short clips).
    p = order
    while p > 2 and len(clean_n) < 4 * p:
        p //= 2
        lo = max(p, t - half_window)
        hi = min(n_total - 1, t + half_window)
        clean_n = [n for n in range(lo, hi + 1) if not (n - p <= t <= n)]
    if len(clean_n) < 4:
        # Degenerate fallback: simple midpoint quadratic.
        l_est = 0.5 * (left[max(0, t - 1)] + left[min(n_total - 1, t + 1)])
        r_est = 0.5 * (right[max(0, t - 1)] + right[min(n_total - 1, t + 1)])
        return 1.0, 0.0, 1.0, -l_est, -r_est

    d = 2 * p
    xtx = [[0.0] * d for _ in range(d)]
    xtyl = [0.0] * d
    xtyr = [0.0] * d
    for n in clean_n:
        row = [0.0] * d
        for k in range(p):
            idx = n - 1 - k
            row[2 * k] = float(left[idx])
            row[2 * k + 1] = float(right[idx])
        yl = float(left[n])
        yr = float(right[n])
        for i in range(d):
            ri = row[i]
            xtyl[i] += ri * yl
            xtyr[i] += ri * yr
            xtx_i = xtx[i]
            for j in range(i, d):
                xtx_i[j] += ri * row[j]
    for i in range(d):
        for j in range(i):
            xtx[i][j] = xtx[j][i]
    diag_avg = sum(xtx[i][i] for i in range(d)) / d
    lam = reg * max(1.0, diag_avg)
    for i in range(d):
        xtx[i][i] += lam
    wl = _solve_linear_system(xtx, xtyl)
    wr = _solve_linear_system(xtx, xtyr)

    # Estimate 2x2 residual covariance Sigma (captures zero-lag L/R correlation).
    s_ll = 0.0
    s_lr = 0.0
    s_rr = 0.0
    for n in clean_n:
        pl = 0.0
        pr = 0.0
        for k in range(p):
            idx = n - 1 - k
            lk = float(left[idx])
            rk = float(right[idx])
            pl += wl[2 * k] * lk + wl[2 * k + 1] * rk
            pr += wr[2 * k] * lk + wr[2 * k + 1] * rk
        el = float(left[n]) - pl
        er = float(right[n]) - pr
        s_ll += el * el
        s_lr += el * er
        s_rr += er * er
    dof = max(1, len(clean_n) - d)
    s_ll /= dof
    s_lr /= dof
    s_rr /= dof
    eps = 1e-6 * max(1.0, s_ll + s_rr)
    s_ll += eps
    s_rr += eps
    det = s_ll * s_rr - s_lr * s_lr
    if det <= 1e-18:
        inv00, inv01, inv11 = 1.0, 0.0, 1.0
    else:
        inv00 = s_rr / det
        inv01 = -s_lr / det
        inv11 = s_ll / det

    h00 = 0.0
    h01 = 0.0
    h11 = 0.0
    g0 = 0.0
    g1 = 0.0
    for j in range(p + 1):
        if t + j >= n_total or t + j - p < 0:
            continue
        rl = 0.0 if j == 0 else float(left[t + j])
        rr = 0.0 if j == 0 else float(right[t + j])
        for k in range(p):
            idx = t + j - 1 - k
            if idx == t:
                continue
            lk = float(left[idx])
            rk = float(right[idx])
            rl -= wl[2 * k] * lk + wl[2 * k + 1] * rk
            rr -= wr[2 * k] * lk + wr[2 * k + 1] * rk
        if j == 0:
            c00, c01, c10, c11 = 1.0, 0.0, 0.0, 1.0
        else:
            c00 = -wl[2 * (j - 1)]
            c01 = -wl[2 * (j - 1) + 1]
            c10 = -wr[2 * (j - 1)]
            c11 = -wr[2 * (j - 1) + 1]
        t00 = c00 * inv00 + c10 * inv01
        t01 = c00 * inv01 + c10 * inv11
        t10 = c01 * inv00 + c11 * inv01
        t11 = c01 * inv01 + c11 * inv11
        h00 += t00 * c00 + t01 * c10
        h01 += t00 * c01 + t01 * c11
        h11 += t10 * c01 + t11 * c11
        g0 += t00 * rl + t01 * rr
        g1 += t10 * rl + t11 * rr
    if h00 <= 0.0 or h11 <= 0.0:
        l_est = 0.5 * (left[max(0, t - 1)] + left[min(n_total - 1, t + 1)])
        r_est = 0.5 * (right[max(0, t - 1)] + right[min(n_total - 1, t + 1)])
        return 1.0, 0.0, 1.0, -l_est, -r_est
    return h00, h01, h11, g0, g1


def _eval_quad(h00: float, h01: float, h11: float, g0: float, g1: float, xl: int, xr: int) -> float:
    return h00 * xl * xl + 2.0 * h01 * xl * xr + h11 * xr * xr + 2.0 * g0 * xl + 2.0 * g1 * xr


def recover_16bit_stereo_sample(
    left_ctx: list[int],
    right_ctx: list[int],
    target_index: int,
    l_anchor_range: tuple[int, int],
    *,
    order: int = 16,
    half_window: int = 512,
    r_search_radius: int = 16,
) -> tuple[int, int, int, float, float]:
    """Recover 16-bit stereo last sample via L-anchored constrained search + bilateral VAR.

    Searches all 128 integers allowed by the surviving upper 9 bits of L, and for each
    candidate L evaluates R in a channel-correlated residual window around the conditional
    minimum ``R*(L) = -(H01*L + g1) / H11``.

    Returns ``(best_l, best_r, candidates_evaluated, cost_corrupted, cost_best)``.
    """
    h00, h01, h11, g0, g1 = _fit_bilateral_var2_quadratic(
        left_ctx, right_ctx, target_index, order=order, half_window=half_window
    )
    lo_l, hi_l = l_anchor_range
    lo_r, hi_r = -32768, 32767
    best_cost = math.inf
    best_l = lo_l
    best_r = 0
    evaluated = 0
    for xl in range(lo_l, hi_l + 1):
        r_center = int(round(-(h01 * xl + g1) / h11))
        r_lo = max(lo_r, r_center - r_search_radius)
        r_hi = min(hi_r, r_center + r_search_radius)
        for xr in range(r_lo, r_hi + 1):
            cost = _eval_quad(h00, h01, h11, g0, g1, xl, xr)
            evaluated += 1
            if cost < best_cost:
                best_cost = cost
                best_l = xl
                best_r = xr
    cost_corrupted = _eval_quad(
        h00, h01, h11, g0, g1, left_ctx[target_index], right_ctx[target_index]
    )
    return best_l, best_r, evaluated, cost_corrupted, best_cost


def recover_24bit_stereo_sample(
    left_ctx: list[int],
    right_ctx: list[int],
    target_index: int,
    exact_l: int,
    r_sign_bit: int,
    *,
    order: int = 16,
    half_window: int = 512,
) -> tuple[int, int, int, float, float]:
    """Recover 24-bit stereo last R sample using exact surviving L + R sign bit + bilateral VAR.

    Because the bilateral VAR objective is strictly convex quadratic in R, the closed-form
    integer minimum clamped to the surviving sign-bit half-range is mathematically identical
    to an exhaustive 2^23 scan of the same objective while running ~50-100x faster.
    """
    h00, h01, h11, g0, g1 = _fit_bilateral_var2_quadratic(
        left_ctx, right_ctx, target_index, order=order, half_window=half_window
    )
    lo_r, hi_r = (-8388608, -1) if r_sign_bit else (0, 8388607)
    r_opt = -(h01 * exact_l + g1) / h11
    r_center = max(lo_r, min(hi_r, int(round(r_opt))))
    best_cost = math.inf
    best_r = r_center
    evaluated = 0
    for xr in range(max(lo_r, r_center - 2), min(hi_r, r_center + 2) + 1):
        cost = _eval_quad(h00, h01, h11, g0, g1, exact_l, xr)
        evaluated += 1
        if cost < best_cost:
            best_cost = cost
            best_r = xr
    cost_corrupted = _eval_quad(h00, h01, h11, g0, g1, exact_l, right_ctx[target_index])
    return exact_l, best_r, evaluated, cost_corrupted, best_cost


def _patch_escape_packet_tail(
    pkt: bytes,
    cfg: ALACConfig,
    repaired_l: int,
    repaired_r: int | None,
) -> bytes:
    """Write recovered last sample and valid ``END(111) + zero padding`` into an escape packet."""
    sample_count, rest_bits, _ = _escape_tail_bits(pkt, cfg.frame_length, cfg.channels, cfg.bit_depth)
    if rest_bits < 3 or len(pkt) < 8:
        raise MediaError("escape packet too short to patch tail", size=len(pkt), rest_bits=rest_bits)
    out = bytearray(pkt)
    if cfg.channels == 2 and cfg.bit_depth == 16 and rest_bits == 9:
        if repaired_r is None:
            raise MediaError("stereo 16-bit repair requires both L and R samples")
        l_u16 = repaired_l & 0xFFFF
        r_u16 = repaired_r & 0xFFFF
        # Byte -4: L low 7 bits (bits 6..0) in bits 7..1, R bit 15 in bit 0
        # Byte -3: R bits 14..7
        # Byte -2: R bits 6..0 in bits 7..1, END bit 2 (=1) in bit 0
        # Byte -1: END bits 1..0 (=11) in bits 7..6, padding (=000000) in bits 5..0 -> 0xC0
        out[-4] = ((l_u16 & 0x7F) << 1) | ((r_u16 >> 15) & 1)
        out[-3] = (r_u16 >> 7) & 0xFF
        out[-2] = ((r_u16 & 0x7F) << 1) | 0x01
        out[-1] = 0xC0
    elif cfg.channels == 2 and cfg.bit_depth == 24 and rest_bits == 9:
        if repaired_r is None:
            raise MediaError("stereo 24-bit repair requires R sample")
        r_u24 = repaired_r & 0xFFFFFF
        # Surviving R bit 23 stays untouched in byte -5 bit 0.
        # Byte -4: R bits 22..15
        # Byte -3: R bits 14..7
        # Byte -2: R bits 6..0 in bits 7..1, END bit 2 (=1) in bit 0
        # Byte -1: 0xC0
        out[-4] = (r_u24 >> 15) & 0xFF
        out[-3] = (r_u24 >> 7) & 0xFF
        out[-2] = ((r_u24 & 0x7F) << 1) | 0x01
        out[-1] = 0xC0
    else:
        # Generic fallback: restore strict END=111 + zero padding bits only.
        need_bytes = (rest_bits + 7) // 8
        tail_mask = (1 << rest_bits) - 1
        valid_tail = 0b111 << (rest_bits - 3)
        val = int.from_bytes(out[-need_bytes:], "big")
        val = (val & ~tail_mask) | valid_tail
        out[-need_bytes:] = val.to_bytes(need_bytes, "big")

    patched = bytes(out)
    if escape_frame_ok(patched, cfg.frame_length, cfg.channels, cfg.bit_depth) is not True:
        raise MediaError("patched escape frame failed strict escape_frame_ok self-check")
    return patched


def _copy_file(src: Path, dst: Path) -> None:
    """Copy ``src`` to ``dst`` in bounded chunks."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as reader, dst.open("wb") as writer:
        shutil.copyfileobj(reader, writer, 1024 * 1024)


def _write_packet_tail(fp, offset: int, old: bytes, new: bytes) -> None:
    """Write back only the byte range that actually changed in a patched packet."""
    limit = min(len(old), len(new))
    first = 0
    while first < limit and old[first] == new[first]:
        first += 1
    if first == len(new):
        return
    last = len(new)
    while last > first and old[last - 1] == new[last - 1]:
        last -= 1
    fp.seek(offset + first)
    fp.write(new[first:last])


def _repair_escape_frames(
    cfg: ALACConfig,
    packets: list[PacketLocation],
    scan: ScanResult,
    read_packet: Callable[[PacketLocation], bytes],
    write_packet: Callable[[PacketLocation, bytes], None],
    *,
    order: int,
    half_window: int,
    r_search_radius: int,
) -> list[FrameRepairRecord]:
    """Recover the overwritten last sample of every damaged escape frame."""
    records: list[FrameRepairRecord] = []
    decoded_cache: dict[int, tuple[list[int], list[int]]] = {}

    def get_frame_pcm(frame_idx: int) -> tuple[list[int], list[int]]:
        cached = decoded_cache.get(frame_idx)
        if cached is not None:
            return cached
        loc = packets[frame_idx]
        pcm = decode_alac_packet(read_packet(loc), cfg)
        decoded_cache[frame_idx] = pcm
        return pcm

    for dmg in scan.damaged_frames:
        t0 = time.perf_counter()
        idx = dmg.frame_index
        loc = packets[idx]
        pkt = read_packet(loc)
        cur_l, cur_r = get_frame_pcm(idx)
        if idx + 1 < len(packets):
            nxt_l, nxt_r = get_frame_pcm(idx + 1)
        else:
            nxt_l, nxt_r = [], []

        # Assemble local bilateral context centered on the damaged last sample.
        left_slice_start = max(0, len(cur_l) - half_window - order - 4)
        right_slice_end = min(len(nxt_l), half_window + order + 4)
        ctx_l = cur_l[left_slice_start:] + nxt_l[:right_slice_end]
        ctx_r = cur_r[left_slice_start:] + nxt_r[:right_slice_end]
        target_pos = len(cur_l) - 1 - left_slice_start
        corr = _local_correlation(ctx_l, ctx_r, target_pos) if cfg.channels == 2 else 0.0

        rep_l: int
        rep_r: int | None
        if cfg.channels == 2 and cfg.bit_depth == 16 and dmg.l_anchor_range is not None:
            rep_l, rep_r, n_eval, c_before, c_after = recover_16bit_stereo_sample(
                ctx_l,
                ctx_r,
                target_pos,
                dmg.l_anchor_range,
                order=order,
                half_window=half_window,
                r_search_radius=r_search_radius,
            )
            method = "16bit_anchored_bruteforce_var2"
            patched = _patch_escape_packet_tail(pkt, cfg, rep_l, rep_r)
        elif cfg.channels == 2 and cfg.bit_depth == 24 and dmg.r_sign_bit is not None and dmg.corrupted_l is not None:
            rep_l, rep_r, n_eval, c_before, c_after = recover_24bit_stereo_sample(
                ctx_l,
                ctx_r,
                target_pos,
                dmg.corrupted_l,
                dmg.r_sign_bit,
                order=order,
                half_window=half_window,
            )
            method = "24bit_var2_ar_interpolation"
            patched = _patch_escape_packet_tail(pkt, cfg, rep_l, rep_r)
        else:
            rep_l = dmg.corrupted_l if dmg.corrupted_l is not None else 0
            rep_r = dmg.corrupted_r
            n_eval = 0
            c_before = 0.0
            c_after = 0.0
            method = "end_tag_only"
            patched = _patch_escape_packet_tail(pkt, cfg, rep_l, rep_r)

        write_packet(loc, patched)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        records.append(
            FrameRepairRecord(
                frame_index=idx,
                offset=loc.offset,
                size=loc.size,
                bit_depth=cfg.bit_depth,
                method=method,
                bit_perfect=False,
                corrupted_l=dmg.corrupted_l if dmg.corrupted_l is not None else 0,
                corrupted_r=dmg.corrupted_r,
                repaired_l=rep_l,
                repaired_r=rep_r,
                old_tail4=dmg.tail4,
                new_tail4=patched[-4:],
                channel_correlation=corr,
                candidates_evaluated=n_eval,
                cost_before=c_before,
                cost_after=c_after,
                elapsed_ms=elapsed_ms,
            )
        )
    return records


def repair_alac_bytes(
    data: bytes,
    *,
    order: int = 16,
    half_window: int = 512,
    r_search_radius: int = 16,
) -> tuple[bytes, RepairReport]:
    """Detect and repair damaged ALAC escape frames in an MP4/fMP4 byte buffer.

    Only the trailing bytes of damaged escape packets change; all other frames and
    container boxes remain bit-identical.
    """
    cfg, container_kind, packets = parse_alac_packets(data)
    scan = scan_alac_bytes(data)
    if not scan.damaged_frames:
        return data, RepairReport(
            config=cfg,
            container_kind=container_kind,
            total_frames=scan.total_frames,
            escape_frames=scan.escape_frames,
            damaged_count=0,
            repaired_count=0,
            records=(),
            damaged_frames=(),
            packaged_at=scan.packaged_at,
            packager=scan.packager,
        )

    out = bytearray(data)

    def read_packet(loc: PacketLocation) -> bytes:
        return bytes(out[loc.offset:loc.offset + loc.size])

    def write_packet(loc: PacketLocation, patched: bytes) -> None:
        out[loc.offset:loc.offset + loc.size] = patched

    records = _repair_escape_frames(
        cfg, packets, scan, read_packet, write_packet,
        order=order, half_window=half_window, r_search_radius=r_search_radius,
    )
    return bytes(out), RepairReport(
        config=cfg,
        container_kind=container_kind,
        total_frames=scan.total_frames,
        escape_frames=scan.escape_frames,
        damaged_count=len(scan.damaged_frames),
        repaired_count=len(records),
        records=tuple(records),
        damaged_frames=scan.damaged_frames,
        packaged_at=scan.packaged_at,
        packager=scan.packager,
    )


def repair_alac_file(
    src: str | Path,
    dst: str | Path | None = None,
    *,
    order: int = 16,
    half_window: int = 512,
    r_search_radius: int = 16,
) -> RepairReport:
    """Repair damaged ALAC escape frames in ``src`` and write the result to ``dst`` (or in place).

    The file is processed with bounded reads: only ``moov``/``moof`` headers and one
    packet are resident at a time, and only the repaired packet bytes are written
    back, so Hi-Res lossless tracks no longer need a full-file buffer.
    """
    src_path = Path(src)
    dst_path = src_path if dst is None else Path(dst)
    if dst_path != src_path:
        _copy_file(src_path, dst_path)
    with dst_path.open("r+b") as fp:
        file_size = _file_size(fp)
        cfg, container_kind, packets, pkg = _stream_layout(fp, file_size)

        def read_packet(loc: PacketLocation) -> bytes:
            return _read_span(fp, loc.offset, loc.size)

        pending_patches: list[tuple[int, bytes]] = []

        def stage_packet(loc: PacketLocation, patched: bytes) -> None:
            old = read_packet(loc)
            limit = min(len(old), len(patched))
            first = 0
            while first < limit and old[first] == patched[first]:
                first += 1
            if first == len(patched):
                return
            last = len(patched)
            while last > first and old[last - 1] == patched[last - 1]:
                last -= 1
            pending_patches.append((loc.offset + first, patched[first:last]))

        scan = _scan_packets(cfg, container_kind, packets, read_packet, package_info=pkg)
        records = _repair_escape_frames(
            cfg, packets, scan, read_packet, stage_packet,
            order=order, half_window=half_window, r_search_radius=r_search_radius,
        )
        for patch_offset, patch_bytes in pending_patches:
            fp.seek(patch_offset)
            fp.write(patch_bytes)
        fp.flush()
        os.fsync(fp.fileno())
    return RepairReport(
        config=cfg,
        container_kind=container_kind,
        total_frames=scan.total_frames,
        escape_frames=scan.escape_frames,
        damaged_count=len(scan.damaged_frames),
        repaired_count=len(records),
        records=tuple(records),
        damaged_frames=scan.damaged_frames,
        packaged_at=pkg.packaged_at,
        packager=pkg.packager,
    )
