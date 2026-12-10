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
import math
from pathlib import Path
import struct
import time

from .errors import MediaError
from .media import Box, find_path, iter_boxes

# Known little-endian uint32 glibc heap chunk-size signatures seen in damaged escape tails.
KNOWN_CHUNK_SIZE_LE32: frozenset[int] = frozenset({0x4010, 0x6010, 0x8010, 0x8050})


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


@dataclass(frozen=True)
class ScanResult:
    """Result of scanning an ALAC MP4/fMP4 file for damaged escape frames."""

    config: ALACConfig
    container_kind: str
    total_frames: int
    escape_frames: int
    damaged_frames: tuple[DamagedFrame, ...]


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
        # AudioSampleEntry has 28 fixed bytes before child boxes.
        child_start = entry.payload_start + 28
        if child_start + 8 > entry.end:
            continue
        for sub in iter_boxes(data, child_start, entry.end):
            if sub.type != "alac":
                continue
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


def _parse_fmp4_packets(
    data: bytes,
    moov_span: tuple[int, int],
    target_track_id: int | None,
) -> list[PacketLocation]:
    """Parse sample offsets and sizes from fragmented MP4 ``moof``/``trun`` boxes."""
    trex_default_sizes: dict[int, int] = {}
    for box in iter_boxes(data, moov_span[0], moov_span[1]):
        if box.type == "mvex":
            for sub in iter_boxes(data, box.payload_start, box.end):
                if sub.type == "trex":
                    pl = data[sub.payload_start:sub.end]
                    if len(pl) >= 20:
                        tid = int.from_bytes(pl[4:8], "big")
                        trex_default_sizes[tid] = int.from_bytes(pl[16:20], "big")

    top_boxes = list(iter_boxes(data))
    packets: list[PacketLocation] = []
    pkt_index = 0
    for idx_b, box in enumerate(top_boxes):
        if box.type != "moof":
            continue
        moof_start = box.start
        moof_bytes = data[box.start:box.end]
        mdat_box: Box | None = None
        for j in range(idx_b + 1, len(top_boxes)):
            if top_boxes[j].type == "mdat":
                mdat_box = top_boxes[j]
                break
            if top_boxes[j].type == "moof":
                break
        for traf_start, traf_end in find_path(moof_bytes, ["moof", "traf"]):
            children = list(iter_boxes(moof_bytes, traf_start, traf_end))
            tfhds = [c for c in children if c.type == "tfhd"]
            truns = [c for c in children if c.type == "trun"]
            if not truns:
                continue
            track_id = target_track_id or 1
            default_size = trex_default_sizes.get(track_id, 0)
            base_data_offset = moof_start
            if tfhds:
                pl = moof_bytes[tfhds[0].payload_start:tfhds[0].end]
                flags = int.from_bytes(pl[1:4], "big")
                track_id = int.from_bytes(pl[4:8], "big")
                if target_track_id is not None and track_id != target_track_id:
                    continue
                default_size = trex_default_sizes.get(track_id, 0)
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
                    if mdat_box is None:
                        raise MediaError("moof/trun without data_offset or following mdat")
                    cursor = mdat_box.payload_start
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
                    if cursor < 0 or cursor + sz > len(data):
                        raise MediaError("packet offset out of bounds", offset=cursor, size=sz)
                    packets.append(PacketLocation(index=pkt_index, offset=cursor, size=sz))
                    cursor += sz
                    pkt_index += 1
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


def _decode_rice_block(br: _BitReader, num_samples: int, bps: int, rice_mod: int, kb: int) -> list[int]:
    out = [0] * num_samples
    history = 128
    sign_mod = 0
    i = 0
    while i < num_samples:
        k = ((history >> 9) + 3).bit_length() - 1
        if k > kb:
            k = kb
        val = _decode_scalar(br, k, bps) + sign_mod
        sign_mod = 0
        s = -((val + 1) >> 1) if (val & 1) else (val >> 1)
        out[i] = _sign_extend(s, bps)
        if val > 0xFFFF:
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


def decode_alac_packet(pkt: bytes, cfg: ALACConfig) -> tuple[list[int], list[int]]:
    """Decode one mono or stereo ALAC packet (compressed or escape) to signed PCM lists."""
    br = _BitReader(pkt)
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
    mix_bits = br.read(8) if channels == 2 else 0
    mix_res = br.read(8) if channels == 2 else 0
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
        err = _decode_rice_block(br, n, bps, (rm * cfg.pb) // 4, cfg.kb)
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


def scan_alac_bytes(data: bytes) -> ScanResult:
    """Scan an ALAC MP4/fMP4 byte stream and report all damaged escape frames."""
    cfg, container_kind, packets = parse_alac_packets(data)
    escape_frames = 0
    damaged: list[DamagedFrame] = []
    for loc in packets:
        pkt = data[loc.offset:loc.offset + loc.size]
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
    return ScanResult(
        config=cfg,
        container_kind=container_kind,
        total_frames=len(packets),
        escape_frames=escape_frames,
        damaged_frames=tuple(damaged),
    )


def scan_alac_file(path: str | Path) -> ScanResult:
    """Read an ALAC MP4/fMP4 file from disk and scan for damaged escape frames."""
    return scan_alac_bytes(Path(path).read_bytes())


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


def repair_alac_bytes(
    data: bytes,
    *,
    order: int = 16,
    half_window: int = 512,
    r_search_radius: int = 16,
) -> tuple[bytes, RepairReport]:
    """Detect and repair all damaged ALAC escape frames in an MP4/fMP4 byte buffer.

    Modifies only the trailing 4 bytes of damaged escape packets; all other frames
    and container boxes remain bit-identical.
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
        )

    out = bytearray(data)
    records: list[FrameRepairRecord] = []
    decoded_cache: dict[int, tuple[list[int], list[int]]] = {}

    def get_frame_pcm(frame_idx: int) -> tuple[list[int], list[int]]:
        cached = decoded_cache.get(frame_idx)
        if cached is not None:
            return cached
        loc = packets[frame_idx]
        pcm = decode_alac_packet(data[loc.offset:loc.offset + loc.size], cfg)
        decoded_cache[frame_idx] = pcm
        return pcm

    for dmg in scan.damaged_frames:
        t0 = time.perf_counter()
        idx = dmg.frame_index
        loc = packets[idx]
        pkt = bytes(out[loc.offset:loc.offset + loc.size])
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

        out[loc.offset:loc.offset + loc.size] = patched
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

    return bytes(out), RepairReport(
        config=cfg,
        container_kind=container_kind,
        total_frames=scan.total_frames,
        escape_frames=scan.escape_frames,
        damaged_count=len(scan.damaged_frames),
        repaired_count=len(records),
        records=tuple(records),
    )


def repair_alac_file(
    src: str | Path,
    dst: str | Path | None = None,
    *,
    order: int = 16,
    half_window: int = 512,
    r_search_radius: int = 16,
) -> RepairReport:
    """Repair damaged ALAC escape frames in ``src`` and write result to ``dst`` (or in-place)."""
    src_path = Path(src)
    dst_path = src_path if dst is None else Path(dst)
    repaired_bytes, report = repair_alac_bytes(
        src_path.read_bytes(),
        order=order,
        half_window=half_window,
        r_search_radius=r_search_radius,
    )
    if report.repaired_count > 0 or dst_path != src_path:
        tmp_path = dst_path.with_suffix(dst_path.suffix + ".tmp")
        tmp_path.write_bytes(repaired_bytes)
        tmp_path.replace(dst_path)
    return report
