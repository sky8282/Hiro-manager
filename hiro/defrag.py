"""Pure-Python fragmented MP4 to progressive M4A/MP4 conversion (bounded memory).

Rebuild stts/stsc/stsz/stco (or co64) sample tables from fragmented moof/trun
(and any initial moov/stbl) metadata, drop mvex and encryption sample groups
(seig/seam), clean and collapse identical stsd sample entries, normalize ALAC
v0/v1 sample-entry headers, rewrite audio ftyp to ``M4A ``, preserve tfdt
timeline offsets, and emit canonical faststart layout
(``ftyp -> moov -> free(16 KiB) -> mdat``) with bit-identical media samples,
no re-encode, and no external binaries.
"""

from __future__ import annotations

import mmap
import os
import struct
from pathlib import Path
from typing import Any, Callable

from .errors import MediaError
from .media import (
    TrackMetadata,
    _boxes_fill_exactly,
    _iter_raw_boxes,
    _pack_box,
    _sample_entry_child_start,
    upsert_moov_metadata,
)

# Keep every emitted mdat payload below 2 GiB so the 8-byte header path stays valid.
_MAX_MDAT_PAYLOAD = 0x7FFFFF00
_MAX_SINGLE_SAMPLE = 0xFFFFFFFF - 16
# Tag padding so downstream taggers can update tags in place without shifting
# mdat. With metadata it sits inside moov/udta/meta right after ilst, where
# iTunes keeps it and TagLib / Mutagen use it (they ignore a top-level free);
# without metadata it trails moov (ftyp -> moov -> free -> mdat).
FASTSTART_FREE_PADDING_BYTES = 16 * 1024
_MIN_FREE_BOX_BYTES = 8
_U32_MAX = 0xFFFFFFFF
_I32_MIN = -(1 << 31)
_I32_MAX = (1 << 31) - 1
_ENCRYPTION_GROUPING_TYPES = frozenset({b"seig", b"seam"})
_FRAGMENTED_MAJOR_BRANDS = frozenset({b"iso5", b"iso6", b"cmfc", b"dash", b"hlsf"})
_SAMPLE_ENTRY_DROP_CHILDREN = frozenset({b"sinf", b"free", b"pssh"})

AudioFallback = dict


def _u16(value: int) -> bytes:
    return struct.pack(">H", value)


def _u32(value: int) -> bytes:
    return struct.pack(">I", value)


def _u64(value: int) -> bytes:
    return struct.pack(">Q", value)


def _full_box(box_type: bytes, version: int, flags: int, payload: bytes) -> bytes:
    return _pack_box(box_type, struct.pack(">I", (version << 24) | (flags & 0xFFFFFF)) + payload)


def _read_uint(data: Any, offset: int, width: int) -> int:
    return int.from_bytes(bytes(data[offset:offset + width]), "big")


def _mul_div_round(val: int, num: int, den: int) -> int:
    if den <= 0 or num == den:
        return val
    return (val * num + den // 2) // den


def iter_children(container: bytes) -> list[tuple[bytes, int, int, int]]:
    """Yield (type, start, payload_start, end) for the direct children of one box."""
    boxes = list(_iter_raw_boxes(container, 0, len(container)))
    if not boxes:
        return []
    _box_type, _start, payload_start, end = boxes[0]
    return list(_iter_raw_boxes(container, payload_start, end))


def find_child(container: bytes, box_type: bytes):
    """Return the first direct child box span of the requested type, or None."""
    for child in iter_children(container):
        if child[0] == box_type:
            return child
    return None


def _child_bytes(container: bytes, span: tuple[bytes, int, int, int]) -> bytes:
    return bytes(container[span[1]:span[3]])


def trak_track_id(trak: bytes) -> int:
    """Return the track_ID field from a trak tkhd box."""
    span = find_child(trak, b"tkhd")
    if span is None:
        return 0
    payload = trak[span[2]:span[3]]
    version = payload[0]
    off = 20 if version == 1 else 12
    if len(payload) < off + 4:
        return 0
    return _read_uint(payload, off, 4)


def _trak_mdhd_payload(trak: bytes) -> bytes | None:
    mdia_span = find_child(trak, b"mdia")
    if mdia_span is None:
        return None
    mdia = bytes(trak[mdia_span[1]:mdia_span[3]])
    mdhd_span = find_child(mdia, b"mdhd")
    if mdhd_span is None:
        return None
    return bytes(mdia[mdhd_span[2]:mdhd_span[3]])


def trak_handler_type(trak: bytes) -> bytes:
    """Return the 4-byte handler type from a trak mdia/hdlr box (e.g. b'soun')."""
    mdia_span = find_child(trak, b"mdia")
    if mdia_span is None:
        return b""
    mdia = bytes(trak[mdia_span[1]:mdia_span[3]])
    hdlr_span = find_child(mdia, b"hdlr")
    if hdlr_span is None:
        return b""
    payload = mdia[hdlr_span[2]:hdlr_span[3]]
    if len(payload) < 12:
        return b""
    return bytes(payload[8:12])


def trak_timescale(trak: bytes) -> int:
    """Return the media timescale from a trak mdhd box (handling 32- and 64-bit box headers)."""
    payload = _trak_mdhd_payload(trak)
    if payload is None or not payload:
        return 0
    version = payload[0]
    off = 20 if version == 1 else 12
    if len(payload) < off + 4:
        return 0
    return _read_uint(payload, off, 4)


def parse_mvhd(moov: bytes) -> tuple[int, int]:
    """Return (timescale, duration) from a moov mvhd box."""
    span = find_child(moov, b"mvhd")
    if span is None:
        raise MediaError("moov has no mvhd")
    payload = moov[span[2]:span[3]]
    version = payload[0]
    if version == 1:
        return _read_uint(payload, 20, 4), _read_uint(payload, 24, 8)
    return _read_uint(payload, 12, 4), _read_uint(payload, 16, 4)


def parse_trex_defaults(moov: bytes) -> dict[int, tuple[int, int, int, int]]:
    """Return per-track (default_desc_index, default_duration, default_size, default_flags) from mvex trex boxes."""
    defaults: dict[int, tuple[int, int, int, int]] = {}
    span = find_child(moov, b"mvex")
    if span is None:
        return defaults
    mvex = bytes(moov[span[1]:span[3]])
    for child in iter_children(mvex):
        if child[0] != b"trex":
            continue
        payload = mvex[child[2]:child[3]]
        if len(payload) < 24:
            continue
        track_id = _read_uint(payload, 4, 4)
        desc_index = _read_uint(payload, 8, 4)
        duration = _read_uint(payload, 12, 4)
        size = _read_uint(payload, 16, 4)
        flags = _read_uint(payload, 20, 4)
        defaults[track_id] = (desc_index, duration, size, flags)
    return defaults


_SAMPLE_ENTRY_FALLBACK = {
    b"mp4a": 1024,
    b"enca": 1024,
    b"ac-3": 1536,
    b"ec-3": 1536,
    b"alac": 4096,
}


def trak_sample_fallback(trak: bytes) -> int:
    """Return a codec-derived sample duration fallback for a trak (0 when unknown)."""
    mdia_span = find_child(trak, b"mdia")
    if mdia_span is None:
        return 0
    mdia = bytes(trak[mdia_span[1]:mdia_span[3]])
    minf_span = find_child(mdia, b"minf")
    if minf_span is None:
        return 0
    minf = mdia[minf_span[1]:minf_span[3]]
    stbl_span = find_child(minf, b"stbl")
    if stbl_span is None:
        return 0
    stbl = minf[stbl_span[1]:stbl_span[3]]
    stsd_span = find_child(stbl, b"stsd")
    if stsd_span is None:
        return 0
    payload = stbl[stsd_span[2]:stsd_span[3]]
    if len(payload) < 16:
        return 0
    entry_type = bytes(payload[12:16])
    return _SAMPLE_ENTRY_FALLBACK.get(entry_type, 0)


def _build_progressive_ftyp(orig_ftyp: bytes, tracks: list[_Track]) -> bytes:
    """Normalize ftyp for progressive output (M4A for audio-only, mp42 for fragmented video)."""
    active = [track for track in tracks if track.samples] or tracks
    handlers = [track.handler for track in active if track.handler]
    if handlers and all(handler == b"soun" for handler in handlers):
        return _pack_box(b"ftyp", b"M4A " + _u32(0) + b"M4A " + b"isom" + b"iso2")
    top = list(_iter_raw_boxes(orig_ftyp, 0, len(orig_ftyp)))
    if top and top[0][3] - top[0][2] >= 4:
        major = bytes(orig_ftyp[top[0][2]:top[0][2] + 4])
        if major in _FRAGMENTED_MAJOR_BRANDS:
            return _pack_box(b"ftyp", b"mp42" + _u32(0) + b"mp42" + b"isom" + b"iso2")
    return orig_ftyp


def _patch_mvhd_duration(box: bytes, duration: int) -> bytes:
    data = bytearray(box)
    top = list(_iter_raw_boxes(data, 0, len(data)))
    if not top:
        return box
    ps = top[0][2]
    version = data[ps]
    if version == 1:
        struct.pack_into(">Q", data, ps + 24, duration)
    else:
        struct.pack_into(">I", data, ps + 16, duration)
    return bytes(data)


def _patch_mvhd(box: bytes, timescale: int, duration: int, min_next_track_id: int) -> bytes:
    top = list(_iter_raw_boxes(box, 0, len(box)))
    if not top:
        return box
    payload = bytes(box[top[0][2]:top[0][3]])
    if len(payload) < 24:
        return box
    version = payload[0]
    flags = _read_uint(payload, 1, 3)
    if version == 1:
        if len(payload) < 112:
            return box
        creation = _read_uint(payload, 4, 8)
        modification = _read_uint(payload, 12, 8)
        tail = bytearray(payload[32:])
    else:
        if len(payload) < 100:
            return box
        creation = _read_uint(payload, 4, 4)
        modification = _read_uint(payload, 8, 4)
        tail = bytearray(payload[20:])
    if len(tail) >= 80:
        if _read_uint(tail, 0, 4) == 0:
            struct.pack_into(">I", tail, 0, 0x00010000)
        if _read_uint(tail, 4, 2) == 0:
            struct.pack_into(">H", tail, 4, 0x0100)
        next_tid = _read_uint(tail, len(tail) - 4, 4)
        if next_tid < min_next_track_id:
            struct.pack_into(">I", tail, len(tail) - 4, min_next_track_id)
    use64 = creation > _U32_MAX or modification > _U32_MAX or duration > _U32_MAX
    if use64:
        head = _u64(creation) + _u64(modification) + _u32(timescale) + _u64(duration)
        return _full_box(b"mvhd", 1, flags, head + bytes(tail))
    head = _u32(creation) + _u32(modification) + _u32(timescale) + _u32(duration)
    return _full_box(b"mvhd", 0, flags, head + bytes(tail))


def _patch_tkhd(box: bytes, duration: int, *, is_audio: bool) -> bytes:
    top = list(_iter_raw_boxes(box, 0, len(box)))
    if not top:
        return box
    payload = bytes(box[top[0][2]:top[0][3]])
    if len(payload) < 24:
        return box
    version = payload[0]
    if version == 1:
        if len(payload) < 96:
            return box
        creation = _read_uint(payload, 4, 8)
        modification = _read_uint(payload, 12, 8)
        track_id = _read_uint(payload, 20, 4)
        reserved = payload[24:28]
        tail = bytearray(payload[36:])
    else:
        if len(payload) < 84:
            return box
        creation = _read_uint(payload, 4, 4)
        modification = _read_uint(payload, 8, 4)
        track_id = _read_uint(payload, 12, 4)
        reserved = payload[16:20]
        tail = bytearray(payload[24:])
    # Canonical progressive flags: track_enabled (0x1) | track_in_movie (0x2).
    flags = 0x000003
    if is_audio and len(tail) >= 14 and _read_uint(tail, 12, 2) == 0:
        struct.pack_into(">H", tail, 12, 0x0100)
    use64 = creation > _U32_MAX or modification > _U32_MAX or duration > _U32_MAX
    if use64:
        head = _u64(creation) + _u64(modification) + _u32(track_id) + reserved + _u64(duration)
        return _full_box(b"tkhd", 1, flags, head + bytes(tail))
    head = _u32(creation) + _u32(modification) + _u32(track_id) + reserved + _u32(duration)
    return _full_box(b"tkhd", 0, flags, head + bytes(tail))


def _patch_mdhd(box: bytes, duration: int) -> bytes:
    top = list(_iter_raw_boxes(box, 0, len(box)))
    if not top:
        return box
    payload = bytes(box[top[0][2]:top[0][3]])
    if len(payload) < 24:
        return box
    version = payload[0]
    flags = _read_uint(payload, 1, 3)
    if version == 1:
        if len(payload) < 36:
            return box
        creation = _read_uint(payload, 4, 8)
        modification = _read_uint(payload, 12, 8)
        timescale = _read_uint(payload, 20, 4)
        tail = payload[32:]
    else:
        creation = _read_uint(payload, 4, 4)
        modification = _read_uint(payload, 8, 4)
        timescale = _read_uint(payload, 12, 4)
        tail = payload[20:]
    use64 = creation > _U32_MAX or modification > _U32_MAX or duration > _U32_MAX
    if use64:
        head = _u64(creation) + _u64(modification) + _u32(timescale) + _u64(duration)
        return _full_box(b"mdhd", 1, flags, head + tail)
    head = _u32(creation) + _u32(modification) + _u32(timescale) + _u32(duration)
    return _full_box(b"mdhd", 0, flags, head + tail)


def _parse_elst(edts: bytes) -> tuple[int, list[tuple[int, int, int, int]]] | None:
    elst_span = find_child(edts, b"elst")
    if elst_span is None:
        return None
    payload = edts[elst_span[2]:elst_span[3]]
    if len(payload) < 8:
        return None
    version = payload[0]
    flags = _read_uint(payload, 1, 3)
    count = _read_uint(payload, 4, 4)
    pos = 8
    entries: list[tuple[int, int, int, int]] = []
    for _ in range(count):
        if version == 1:
            if pos + 20 > len(payload):
                break
            seg_dur = _read_uint(payload, pos, 8)
            media_time = int.from_bytes(payload[pos + 8:pos + 16], "big", signed=True)
            rate_int = int.from_bytes(payload[pos + 16:pos + 18], "big", signed=True)
            rate_frac = int.from_bytes(payload[pos + 18:pos + 20], "big", signed=True)
            pos += 20
        else:
            if pos + 12 > len(payload):
                break
            seg_dur = _read_uint(payload, pos, 4)
            media_time = int.from_bytes(payload[pos + 4:pos + 8], "big", signed=True)
            rate_int = int.from_bytes(payload[pos + 8:pos + 10], "big", signed=True)
            rate_frac = int.from_bytes(payload[pos + 10:pos + 12], "big", signed=True)
            pos += 12
        entries.append((seg_dur, media_time, rate_int, rate_frac))
    return flags, entries


def _encode_edts(flags: int, entries: list[tuple[int, int, int, int]]) -> bytes:
    need_v1 = any(
        seg_dur > _U32_MAX or media_time < _I32_MIN or media_time > _I32_MAX
        for seg_dur, media_time, _ri, _rf in entries
    )
    body = bytearray(_u32(len(entries)))
    for seg_dur, media_time, rate_int, rate_frac in entries:
        if need_v1:
            body += struct.pack(">Qqhh", seg_dur, media_time, rate_int, rate_frac)
        else:
            body += struct.pack(">Iihh", seg_dur, media_time, rate_int, rate_frac)
    elst = _full_box(b"elst", 1 if need_v1 else 0, flags, bytes(body))
    return _pack_box(b"edts", elst)


def _resolve_edts(
    trak: bytes,
    media_duration: int,
    media_timescale: int,
    in_movie_timescale: int,
    out_movie_timescale: int,
    *,
    initial_tfdt: int = 0,
) -> tuple[bytes | None, int | None]:
    edts_span = find_child(trak, b"edts")
    start_movie_ticks = (
        _mul_div_round(initial_tfdt, out_movie_timescale, media_timescale)
        if initial_tfdt > 0 and media_timescale > 0 and out_movie_timescale > 0
        else 0
    )
    media_movie_dur = (
        _mul_div_round(media_duration, out_movie_timescale, media_timescale)
        if media_timescale > 0 and out_movie_timescale > 0
        else media_duration
    )
    if edts_span is None:
        if start_movie_ticks > 0:
            entries = [
                (start_movie_ticks, -1, 1, 0),
                (media_movie_dur, 0, 1, 0),
            ]
            return _encode_edts(0, entries), start_movie_ticks + media_movie_dur
        return None, None
    edts = bytes(trak[edts_span[1]:edts_span[3]])
    parsed = _parse_elst(edts)
    if parsed is None:
        return edts, None
    flags, entries = parsed
    if not entries:
        if start_movie_ticks > 0:
            synth = [
                (start_movie_ticks, -1, 1, 0),
                (media_movie_dur, 0, 1, 0),
            ]
            return _encode_edts(flags, synth), start_movie_ticks + media_movie_dur
        return edts, None
    resolved: list[tuple[int, int, int, int]] = []
    total_edit = 0
    if start_movie_ticks > 0 and entries[0][1] != -1:
        resolved.append((start_movie_ticks, -1, 1, 0))
        total_edit += start_movie_ticks
    for seg_dur, media_time, rate_int, rate_frac in entries:
        if media_time >= 0 and seg_dur == 0:
            pres_media = max(0, media_duration - media_time)
            seg_dur = _mul_div_round(pres_media, out_movie_timescale, media_timescale) if media_timescale else pres_media
        elif out_movie_timescale != in_movie_timescale and in_movie_timescale > 0:
            seg_dur = _mul_div_round(seg_dur, out_movie_timescale, in_movie_timescale)
        resolved.append((seg_dur, media_time, rate_int, rate_frac))
        total_edit += seg_dur
    return _encode_edts(flags, resolved), total_edit


def _normalize_alac_entry_header(entry_payload: bytearray, child_start: int) -> None:
    """Align ALAC v0/v1 AudioSampleEntry sample_size and sample_rate with the alac cookie."""
    if len(entry_payload) < 28 or child_start >= len(entry_payload):
        return
    # QuickTime SoundDescription v2 mandates legacy sampleSize=16 and sampleRate=1.0
    # in the fixed v0 prefix; modifying them violates the v2 format specification.
    version = _read_uint(entry_payload, 8, 2)
    if version == 2:
        return
    cookie: bytes | None = None
    try:
        for bt, _s, ps, e in _iter_raw_boxes(entry_payload, child_start, len(entry_payload)):
            if bt == b"alac":
                cookie = bytes(entry_payload[ps:e])
                break
            if bt == b"wave":
                for wbt, _ws, wps, we in _iter_raw_boxes(entry_payload, ps, e):
                    if wbt == b"alac":
                        cookie = bytes(entry_payload[wps:we])
                        break
                if cookie is not None:
                    break
    except MediaError:
        return
    if cookie is None or len(cookie) < 24:
        return
    off = 4 if len(cookie) >= 28 and _read_uint(cookie, 0, 4) == 0 else 0
    if len(cookie) < off + 24:
        return
    bit_depth = cookie[off + 5]
    sample_rate = _read_uint(cookie, off + 20, 4)
    if bit_depth > 0:
        struct.pack_into(">H", entry_payload, 18, bit_depth)
    if sample_rate > 0:
        while sample_rate > 0xFFFF:
            sample_rate //= 2
        struct.pack_into(">HH", entry_payload, 24, sample_rate, 0)


def _clean_sample_entry(entry_bytes: bytes) -> bytes:
    """Strip stray sinf/free/pssh child boxes from a sample entry and normalize ALAC v0/v1 headers."""
    top = list(_iter_raw_boxes(entry_bytes, 0, len(entry_bytes)))
    if not top:
        return entry_bytes
    bt, _start, payload_start, end = top[0]
    entry_type = bt.decode("latin-1")
    child_start = _sample_entry_child_start(entry_bytes, entry_type, payload_start, end)
    # Only rewrite child boxes when the tail parses as an exact run of complete boxes;
    # otherwise leave non-AV sample entries (e.g. mett NUL-terminated MIME) verbatim.
    if child_start >= end or not _boxes_fill_exactly(entry_bytes, child_start, end):
        return entry_bytes
    fixed = bytearray(entry_bytes[payload_start:child_start])
    children = bytearray()
    for cbt, cs, cps, ce in _iter_raw_boxes(entry_bytes, child_start, end):
        if cbt in _SAMPLE_ENTRY_DROP_CHILDREN:
            continue
        if cbt == b"wave" and _boxes_fill_exactly(entry_bytes, cps, ce):
            wave_kids = bytearray()
            for wbt, ws, _wps, we in _iter_raw_boxes(entry_bytes, cps, ce):
                if wbt in _SAMPLE_ENTRY_DROP_CHILDREN:
                    continue
                wave_kids += entry_bytes[ws:we]
            children += _pack_box(b"wave", bytes(wave_kids))
        else:
            children += entry_bytes[cs:ce]
    rebuilt_payload = bytearray(fixed) + children
    if bt == b"alac":
        _normalize_alac_entry_header(rebuilt_payload, len(fixed))
    return _pack_box(bt, bytes(rebuilt_payload))


def _clean_and_collapse_stsd(stsd: bytes) -> tuple[bytes, bool]:
    """Clean sample entries and collapse identical entries down to one."""
    top = list(_iter_raw_boxes(stsd, 0, len(stsd)))
    if not top:
        return stsd, False
    _bt, _s, ps, end = top[0]
    if ps + 8 > end:
        return stsd, False
    version_flags = bytes(stsd[ps:ps + 4])
    raw_entries = [bytes(stsd[es:ee]) for _ebt, es, _eps, ee in _iter_raw_boxes(stsd, ps + 8, end)]
    if not raw_entries:
        return stsd, False
    cleaned = [_clean_sample_entry(entry) for entry in raw_entries]
    collapsed = len(cleaned) == 1
    if len(cleaned) > 1 and all(entry == cleaned[0] for entry in cleaned):
        cleaned = [cleaned[0]]
        collapsed = True
    payload = version_flags + _u32(len(cleaned)) + b"".join(cleaned)
    return _pack_box(b"stsd", payload), collapsed


def _is_encryption_sample_group(container: bytes, span: tuple[bytes, int, int, int]) -> bool:
    if span[0] not in (b"sbgp", b"sgpd"):
        return False
    if span[3] - span[2] < 8:
        return False
    return bytes(container[span[2] + 4:span[2] + 8]) in _ENCRYPTION_GROUPING_TYPES


def _runs(values: list[int]) -> list[tuple[int, int]]:
    runs: list[tuple[int, int]] = []
    for value in values:
        if runs and runs[-1][1] == value:
            runs[-1] = (runs[-1][0] + 1, value)
        else:
            runs.append((1, value))
    return runs


def _make_stts(runs: list[tuple[int, int]]) -> bytes:
    payload = _u32(len(runs))
    for count, delta in runs:
        payload += _u32(count) + _u32(delta)
    return _full_box(b"stts", 0, 0, payload)


def _make_stsz(sizes: list[int]) -> bytes:
    if not sizes:
        uniform = 0
    else:
        uniform = sizes[0] if all(size == sizes[0] for size in sizes) else 0
    payload = _u32(uniform) + _u32(len(sizes))
    if not uniform:
        payload += b"".join(_u32(size) for size in sizes)
    return _full_box(b"stsz", 0, 0, payload)


def _make_ctts(offsets: list[int]) -> bytes:
    runs: list[tuple[int, int]] = []
    for value in offsets:
        if runs and runs[-1][1] == value:
            runs[-1] = (runs[-1][0] + 1, value)
        else:
            runs.append((1, value))
    version = 1 if any(value < 0 for value in offsets) else 0
    payload = _u32(len(runs))
    for count, value in runs:
        payload += _u32(count) + (value & 0xFFFFFFFF).to_bytes(4, "big")
    return _full_box(b"ctts", version, 0, payload)


def _make_stsc(chunks: list[dict[str, int]], force_desc_index: int | None = None) -> bytes:
    entries: list[tuple[int, int, int]] = []
    for index, chunk in enumerate(chunks, start=1):
        desc = force_desc_index if force_desc_index is not None else chunk.get("desc_index", 1)
        if not entries or entries[-1][1] != chunk["count"] or entries[-1][2] != desc:
            entries.append((index, chunk["count"], desc))
    payload = _u32(len(entries))
    for first, count, desc in entries:
        payload += _u32(first) + _u32(count) + _u32(desc)
    return _full_box(b"stsc", 0, 0, payload)


def _make_stss(sample_numbers: list[int]) -> bytes:
    payload = _u32(len(sample_numbers))
    payload += b"".join(_u32(number) for number in sample_numbers)
    return _full_box(b"stss", 0, 0, payload)


def _make_chunk_offsets(chunks: list[dict[str, int]], co64: bool) -> bytes:
    if co64:
        payload = _u32(len(chunks)) + b"".join(_u64(chunk["offset"]) for chunk in chunks)
        return _full_box(b"co64", 0, 0, payload)
    payload = _u32(len(chunks)) + b"".join(_u32(chunk["offset"]) for chunk in chunks)
    return _full_box(b"stco", 0, 0, payload)


class _Track:
    def __init__(self, track_id: int, trak: bytes, timescale: int, fallback_duration: int, handler: bytes) -> None:
        self.id = track_id
        self.trak = trak
        self.timescale = timescale
        self.fallback_duration = fallback_duration
        self.handler = handler
        # Each sample: (offset, size, duration, cto, sync, frag_index, desc_index)
        self.samples: list[tuple[int, int, int, int, bool, int, int]] = []
        self.rels: list[int] = []
        self.media_duration = 0
        self.movie_duration = 0
        self.edts_box: bytes | None = None
        self.initial_moov_samples = 0
        self.initial_tfdt: int | None = None
        self.sync = True


def _collect_initial_moov_samples(buf: Any, track: _Track, next_frag_index: int) -> int:
    """Collect any samples already stored in a hybrid MP4's initial moov/stbl."""
    mdia_span = find_child(track.trak, b"mdia")
    if mdia_span is None:
        return next_frag_index
    mdia = bytes(track.trak[mdia_span[1]:mdia_span[3]])
    minf_span = find_child(mdia, b"minf")
    if minf_span is None:
        return next_frag_index
    minf = bytes(mdia[minf_span[1]:minf_span[3]])
    stbl_span = find_child(minf, b"stbl")
    if stbl_span is None:
        return next_frag_index
    stbl = bytes(minf[stbl_span[1]:stbl_span[3]])

    stsz_span = find_child(stbl, b"stsz")
    stsc_span = find_child(stbl, b"stsc")
    stco_span = find_child(stbl, b"stco")
    co64_span = find_child(stbl, b"co64")
    if not (stsz_span and stsc_span and (stco_span or co64_span)):
        return next_frag_index

    stsz_pl = stbl[stsz_span[2]:stsz_span[3]]
    if len(stsz_pl) < 12:
        return next_frag_index
    uniform_size, sample_count = struct.unpack_from(">II", stsz_pl, 4)
    if sample_count == 0:
        return next_frag_index
    if uniform_size:
        sizes = [uniform_size] * sample_count
    else:
        if 12 + sample_count * 4 > len(stsz_pl):
            raise MediaError("truncated initial stsz table", count=sample_count)
        sizes = list(struct.unpack_from(f">{sample_count}I", stsz_pl, 12))

    # stts durations
    durations: list[int] = []
    stts_span = find_child(stbl, b"stts")
    if stts_span is not None:
        stts_pl = stbl[stts_span[2]:stts_span[3]]
        if len(stts_pl) >= 8:
            run_count = _read_uint(stts_pl, 4, 4)
            pos = 8
            for _ in range(run_count):
                if pos + 8 > len(stts_pl):
                    break
                rc, rd = struct.unpack_from(">II", stts_pl, pos)
                pos += 8
                durations.extend([rd] * rc)
    while len(durations) < sample_count:
        durations.append(track.fallback_duration)

    # optional ctts
    ctos = [0] * sample_count
    ctts_span = find_child(stbl, b"ctts")
    if ctts_span is not None:
        ctts_pl = stbl[ctts_span[2]:ctts_span[3]]
        if len(ctts_pl) >= 8:
            cver = ctts_pl[0]
            ccount = _read_uint(ctts_pl, 4, 4)
            pos = 8
            idx = 0
            for _ in range(ccount):
                if pos + 8 > len(ctts_pl):
                    break
                rc = _read_uint(ctts_pl, pos, 4)
                off_val = int.from_bytes(ctts_pl[pos + 4:pos + 8], "big", signed=(cver == 1))
                pos += 8
                for _ in range(rc):
                    if idx >= sample_count:
                        break
                    ctos[idx] = off_val
                    idx += 1

    # optional stss
    sync_set: set[int] | None = None
    stss_span = find_child(stbl, b"stss")
    if stss_span is not None:
        stss_pl = stbl[stss_span[2]:stss_span[3]]
        if len(stss_pl) >= 8:
            scount = _read_uint(stss_pl, 4, 4)
            if 8 + scount * 4 <= len(stss_pl):
                sync_set = set(struct.unpack_from(f">{scount}I", stss_pl, 8))

    # stco / co64 chunk offsets
    if stco_span is not None:
        co_pl = stbl[stco_span[2]:stco_span[3]]
        chunk_count = _read_uint(co_pl, 4, 4)
        chunk_offsets = list(struct.unpack_from(f">{chunk_count}I", co_pl, 8))
    else:
        assert co64_span is not None
        co_pl = stbl[co64_span[2]:co64_span[3]]
        chunk_count = _read_uint(co_pl, 4, 4)
        chunk_offsets = list(struct.unpack_from(f">{chunk_count}Q", co_pl, 8))

    stsc_pl = stbl[stsc_span[2]:stsc_span[3]]
    stsc_count = _read_uint(stsc_pl, 4, 4)
    if stsc_count <= 0:
        return next_frag_index
    stsc_entries = [struct.unpack_from(">III", stsc_pl, 8 + 12 * i) for i in range(stsc_count)]

    buf_len = len(buf)
    sample_idx = 0
    ent_idx = 0
    for chunk_idx, chunk_off in enumerate(chunk_offsets):
        chunk_num = chunk_idx + 1
        while ent_idx + 1 < len(stsc_entries) and chunk_num >= stsc_entries[ent_idx + 1][0]:
            ent_idx += 1
        spc = stsc_entries[ent_idx][1]
        desc_index = stsc_entries[ent_idx][2] or 1
        off = chunk_off
        chunk_frag = next_frag_index
        next_frag_index += 1
        for _ in range(spc):
            if sample_idx >= sample_count:
                break
            sz = sizes[sample_idx]
            if sz <= 0 or off < 0 or off + sz > buf_len:
                raise MediaError("initial moov sample out of container bounds", offset=off, size=sz)
            sync = True if sync_set is None else ((sample_idx + 1) in sync_set)
            if not sync:
                track.sync = False
            track.samples.append((off, sz, durations[sample_idx], ctos[sample_idx], sync, chunk_frag, desc_index))
            off += sz
            sample_idx += 1
    track.initial_moov_samples = len(track.samples)
    return next_frag_index


def _parse_tfhd(payload: bytes) -> dict[str, Any]:
    flags = _read_uint(payload, 1, 3)
    result: dict[str, Any] = {
        "track_id": _read_uint(payload, 4, 4),
        "base_data_offset": None,
        "sample_desc_index": None,
        "default_sample_duration": 0,
        "default_sample_size": 0,
        "default_sample_flags": 0,
        "flags": flags,
    }
    pos = 8
    if flags & 0x000001:
        result["base_data_offset"] = _read_uint(payload, pos, 8)
        pos += 8
    if flags & 0x000002:
        result["sample_desc_index"] = _read_uint(payload, pos, 4)
        pos += 4
    if flags & 0x000008:
        result["default_sample_duration"] = _read_uint(payload, pos, 4)
        pos += 4
    if flags & 0x000010:
        result["default_sample_size"] = _read_uint(payload, pos, 4)
        pos += 4
    if flags & 0x000020:
        result["default_sample_flags"] = _read_uint(payload, pos, 4)
        pos += 4
    return result


def _parse_tfdt(payload: bytes) -> int | None:
    if len(payload) < 8:
        return None
    version = payload[0]
    if version == 1:
        if len(payload) < 12:
            return None
        return _read_uint(payload, 4, 8)
    return _read_uint(payload, 4, 4)


def _trun_header(payload: bytes) -> tuple[int, int, int, int | None, int | None, int]:
    version = payload[0]
    flags = _read_uint(payload, 1, 3)
    count = _read_uint(payload, 4, 4)
    pos = 8
    data_offset: int | None = None
    first_sample_flags: int | None = None
    if flags & 0x000001:
        data_offset = int.from_bytes(bytes(payload[pos:pos + 4]), "big", signed=True)
        pos += 4
    if flags & 0x000004:
        first_sample_flags = _read_uint(payload, pos, 4)
        pos += 4
    return version, flags, count, data_offset, first_sample_flags, pos


def _collect(buf: Any) -> tuple[bytes, bytes, list[_Track], int]:
    buf_len = len(buf)
    top = list(_iter_raw_boxes(buf, 0, buf_len))
    ftyp = b""
    moov = b""
    for box_type, start, _payload_start, end in top:
        if box_type == b"ftyp" and not ftyp:
            ftyp = bytes(buf[start:end])
        elif box_type == b"moov" and not moov:
            moov = bytes(buf[start:end])
    if not ftyp:
        raise MediaError("no ftyp box found in fragmented MP4")
    if not moov:
        raise MediaError("no moov box found in fragmented MP4")
    in_mvhd_timescale, _mvhd_duration = parse_mvhd(moov)
    trex = parse_trex_defaults(moov)
    tracks: list[_Track] = []
    by_id: dict[int, _Track] = {}
    frag_counter = 0
    for child in iter_children(moov):
        if child[0] != b"trak":
            continue
        trak = bytes(moov[child[1]:child[3]])
        track_id = trak_track_id(trak)
        track = _Track(
            track_id,
            trak,
            trak_timescale(trak),
            trak_sample_fallback(trak),
            trak_handler_type(trak),
        )
        frag_counter = _collect_initial_moov_samples(buf, track, frag_counter)
        tracks.append(track)
        by_id[track_id] = track

    for box_type, start, _payload_start, end in top:
        if box_type != b"moof":
            continue
        frag_index = frag_counter
        frag_counter += 1
        moof = bytes(buf[start:end])
        moof_size = end - start
        prev_traf_end: int | None = None
        for traf_span in iter_children(moof):
            if traf_span[0] != b"traf":
                continue
            traf = bytes(moof[traf_span[1]:traf_span[3]])
            tfhd_span = find_child(traf, b"tfhd")
            if tfhd_span is None:
                continue
            tfhd = _parse_tfhd(traf[tfhd_span[2]:tfhd_span[3]])
            fragment_track = by_id.get(tfhd["track_id"])
            if fragment_track is None:
                continue
            if fragment_track.initial_moov_samples == 0 and fragment_track.initial_tfdt is None:
                tfdt_span = find_child(traf, b"tfdt")
                if tfdt_span is not None:
                    fragment_track.initial_tfdt = _parse_tfdt(traf[tfdt_span[2]:tfdt_span[3]])
            trex_desc, trex_dur, trex_size, trex_flags = trex.get(tfhd["track_id"], (1, 0, 0, 0))
            default_duration = tfhd["default_sample_duration"] or trex_dur or fragment_track.fallback_duration
            default_size = tfhd["default_sample_size"] or trex_size
            default_flags = tfhd["default_sample_flags"] or trex_flags
            desc_index = tfhd["sample_desc_index"] or trex_desc or 1

            # ISO/IEC 14496-12 §8.8.7: base_data_offset resolution.
            if tfhd["base_data_offset"] is not None:
                base = tfhd["base_data_offset"]
            elif tfhd["flags"] & 0x020000:
                base = start
            elif prev_traf_end is not None:
                base = prev_traf_end
            else:
                base = start

            cursor: int | None = None
            truns = [child for child in iter_children(traf) if child[0] == b"trun"]
            for trun_span in truns:
                tpayload = traf[trun_span[2]:trun_span[3]]
                version, flags, count, data_offset, first_flags, pos = _trun_header(tpayload)
                if data_offset is not None:
                    cursor = base + data_offset
                elif cursor is None:
                    cursor = base if (tfhd["base_data_offset"] is not None or prev_traf_end is not None) else (start + moof_size)
                offset = cursor
                for sample_index in range(count):
                    duration = default_duration
                    size = default_size
                    sample_flags = first_flags if (sample_index == 0 and first_flags is not None) else default_flags
                    cto = 0
                    if flags & 0x000100:
                        duration = _read_uint(tpayload, pos, 4)
                        pos += 4
                    if flags & 0x000200:
                        size = _read_uint(tpayload, pos, 4)
                        pos += 4
                    if flags & 0x000400:
                        sample_flags = _read_uint(tpayload, pos, 4)
                        pos += 4
                    if flags & 0x000800:
                        if version == 1:
                            cto = int.from_bytes(bytes(tpayload[pos:pos + 4]), "big", signed=True)
                        else:
                            cto = _read_uint(tpayload, pos, 4)
                        pos += 4
                    if size <= 0:
                        raise MediaError("fragment sample has non-positive size")
                    if offset < 0 or offset + size > buf_len:
                        raise MediaError("fragment sample out of container bounds", offset=offset, size=size)
                    sync = (sample_flags & 0x00010000) == 0
                    fragment_track.samples.append((offset, size, duration, cto, sync, frag_index, desc_index))
                    if not sync:
                        fragment_track.sync = False
                    offset += size
                cursor = offset
            if cursor is not None:
                prev_traf_end = cursor

    if not any(track.samples for track in tracks):
        raise MediaError("no samples found in fragmented MP4")

    active_tracks = [track for track in tracks if track.samples]
    out_mvhd_timescale = in_mvhd_timescale or (active_tracks[0].timescale if active_tracks else 0)
    if len(active_tracks) == 1 and active_tracks[0].timescale:
        edts_span = find_child(active_tracks[0].trak, b"edts")
        if edts_span is not None:
            parsed = _parse_elst(bytes(active_tracks[0].trak[edts_span[1]:edts_span[3]]))
            if parsed and any(mt >= 0 and sd == 0 for sd, mt, _ri, _rf in parsed[1]):
                out_mvhd_timescale = active_tracks[0].timescale

    for track in tracks:
        track.media_duration = sum(sample[2] for sample in track.samples)
        init_tfdt = track.initial_tfdt or 0
        resolved_edts, edit_movie_dur = _resolve_edts(
            track.trak,
            track.media_duration,
            track.timescale,
            in_mvhd_timescale,
            out_mvhd_timescale,
            initial_tfdt=init_tfdt,
        )
        track.edts_box = resolved_edts
        if edit_movie_dur is not None:
            track.movie_duration = edit_movie_dur
        elif track.timescale and out_mvhd_timescale:
            track.movie_duration = _mul_div_round(track.media_duration, out_mvhd_timescale, track.timescale)
        else:
            track.movie_duration = track.media_duration
    return ftyp, moov, tracks, out_mvhd_timescale


def _layout(tracks: list[_Track], payload_limit: int) -> tuple[list[dict[str, Any]], dict[int, list[dict[str, int]]]]:
    mdats: list[dict[str, Any]] = []
    current: list[tuple[int, int]] = []
    current_len = 0
    for track_index, track in enumerate(tracks):
        for sample_index, sample in enumerate(track.samples):
            size = sample[1]
            if size > _MAX_SINGLE_SAMPLE:
                raise MediaError("sample too large for one mdat", size=size)
            if current and current_len + size > payload_limit:
                mdats.append({"samples": current, "payload_len": current_len})
                current = []
                current_len = 0
            current.append((track_index, sample_index))
            current_len += size
    if current:
        mdats.append({"samples": current, "payload_len": current_len})
    chunks: dict[int, list[dict[str, int]]] = {track.id: [] for track in tracks}
    relative = 0
    for mdat in mdats:
        payload_start = relative + 8
        offset = payload_start
        samples = mdat["samples"]
        index = 0
        while index < len(samples):
            track_index, first_sample_idx = samples[index]
            first_sample = tracks[track_index].samples[first_sample_idx]
            frag_index = first_sample[5]
            desc_index = first_sample[6]
            first_offset = offset
            count = 0
            while (
                index < len(samples)
                and samples[index][0] == track_index
                and tracks[track_index].samples[samples[index][1]][5] == frag_index
                and tracks[track_index].samples[samples[index][1]][6] == desc_index
            ):
                _ti, sample_index = samples[index]
                tracks[track_index].rels[sample_index] = offset
                offset += tracks[track_index].samples[sample_index][1]
                count += 1
                index += 1
            chunks[tracks[track_index].id].append({"offset": first_offset, "count": count, "desc_index": desc_index})
        mdat["payload_len"] = offset - payload_start
        relative = offset
    return mdats, chunks


def _track_table_boxes(
    track: _Track,
    chunks: list[dict[str, int]],
    co64: bool,
    force_desc_index: int | None,
) -> list[bytes]:
    sizes = [sample[1] for sample in track.samples]
    durations = [sample[2] for sample in track.samples]
    offsets = [sample[3] for sample in track.samples]
    boxes: list[bytes] = [_make_stts(_runs(durations))]
    if any(value != 0 for value in offsets):
        boxes.append(_make_ctts(offsets))
    boxes.append(_make_stsc(chunks, force_desc_index=force_desc_index))
    boxes.append(_make_stsz(sizes))
    boxes.append(_make_chunk_offsets(chunks, co64))
    if not track.sync:
        sync_numbers = [index + 1 for index, sample in enumerate(track.samples) if sample[4]]
        boxes.append(_make_stss(sync_numbers))
    return boxes


def _patch_stbl(stbl: bytes, track: _Track, chunks: list[dict[str, int]], co64: bool) -> bytes:
    drop = {b"stts", b"stsc", b"stsz", b"stco", b"co64", b"ctts", b"stss", b"sdtp"}
    stsd_box = b""
    preserved_extra: list[bytes] = []
    force_desc_index: int | None = None
    for span in iter_children(stbl):
        box_type = span[0]
        if box_type in drop or _is_encryption_sample_group(stbl, span):
            continue
        if box_type == b"stsd":
            stsd_box, collapsed = _clean_and_collapse_stsd(bytes(stbl[span[1]:span[3]]))
            if collapsed:
                force_desc_index = 1
        else:
            preserved_extra.append(bytes(stbl[span[1]:span[3]]))
    body = bytearray()
    if stsd_box:
        body += stsd_box
    for box in _track_table_boxes(track, chunks, co64, force_desc_index):
        body += box
    for box in preserved_extra:
        body += box
    return _pack_box(b"stbl", bytes(body))


def _patch_minf(minf: bytes, track: _Track, chunks: list[dict[str, int]], co64: bool) -> bytes:
    body = bytearray()
    for span in iter_children(minf):
        if span[0] == b"stbl":
            body += _patch_stbl(bytes(minf[span[1]:span[3]]), track, chunks, co64)
        else:
            body += minf[span[1]:span[3]]
    return _pack_box(b"minf", bytes(body))


def _patch_mdia(mdia: bytes, track: _Track, chunks: list[dict[str, int]], co64: bool) -> bytes:
    body = bytearray()
    for span in iter_children(mdia):
        if span[0] == b"mdhd":
            body += _patch_mdhd(bytes(mdia[span[1]:span[3]]), track.media_duration)
        elif span[0] == b"minf":
            body += _patch_minf(bytes(mdia[span[1]:span[3]]), track, chunks, co64)
        else:
            body += mdia[span[1]:span[3]]
    return _pack_box(b"mdia", bytes(body))


def _patch_trak(track: _Track, chunks: list[dict[str, int]], co64: bool) -> bytes:
    trak = track.trak
    body = bytearray()
    is_audio = track.handler == b"soun"
    had_edts = False
    edts_inserted = False
    for span in iter_children(trak):
        if span[0] == b"tkhd":
            body += _patch_tkhd(bytes(trak[span[1]:span[3]]), track.movie_duration, is_audio=is_audio)
            if track.edts_box is not None and find_child(trak, b"edts") is None:
                body += track.edts_box
                edts_inserted = True
        elif span[0] == b"edts":
            had_edts = True
            body += track.edts_box if track.edts_box is not None else trak[span[1]:span[3]]
        elif span[0] == b"mdia":
            body += _patch_mdia(bytes(trak[span[1]:span[3]]), track, chunks, co64)
        else:
            body += trak[span[1]:span[3]]
    if track.edts_box is not None and not had_edts and not edts_inserted:
        body = bytearray(track.edts_box) + body
    return _pack_box(b"trak", bytes(body))


def _build_moov(
    moov: bytes,
    tracks: list[_Track],
    chunks: dict[int, list[dict[str, int]]],
    co64: bool,
    mvhd_timescale: int,
    metadata: TrackMetadata | None = None,
    meta_padding: int = 0,
) -> bytes:
    mvhd_duration = max((track.movie_duration for track in tracks if track.samples), default=0)
    min_next_track_id = max((track.id for track in tracks), default=0) + 1
    body = bytearray()
    for span in iter_children(moov):
        box_type = span[0]
        if box_type in (b"mvex", b"pssh"):
            continue
        if box_type == b"mvhd":
            body += _patch_mvhd(bytes(moov[span[1]:span[3]]), mvhd_timescale, mvhd_duration, min_next_track_id)
            continue
        if box_type == b"trak":
            raw = bytes(moov[span[1]:span[3]])
            track_id = trak_track_id(raw)
            track = next((candidate for candidate in tracks if candidate.id == track_id), None)
            if track is not None and track.samples:
                body += _patch_trak(track, chunks.get(track_id, []), co64)
            else:
                body += raw
            continue
        body += moov[span[1]:span[3]]
    built = _pack_box(b"moov", bytes(body))
    if metadata is not None and not metadata.is_empty():
        built = upsert_moov_metadata(built, metadata, padding=meta_padding)
    return built


def _make_free_box(total_size: int) -> bytes:
    if total_size < _MIN_FREE_BOX_BYTES:
        return b""
    return _pack_box(b"free", bytes(total_size - 8))


def _assemble(
    ftyp: bytes,
    moov: bytes,
    tracks: list[_Track],
    mvhd_timescale: int,
    chunks: dict[int, list[dict[str, int]]],
    *,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
    free_box_len: int = 0,
    meta_padding: int = 0,
) -> bytes:
    empty_chunks = {
        track_id: [
            {"offset": 0, "count": chunk["count"], "desc_index": chunk.get("desc_index", 1)}
            for chunk in track_chunks
        ]
        for track_id, track_chunks in chunks.items()
    }
    probe = _build_moov(moov, tracks, empty_chunks, False, mvhd_timescale, metadata=metadata, meta_padding=meta_padding)
    base = (len(ftyp) + len(probe) + free_box_len) if faststart else len(ftyp)
    need_co64 = False
    for track_chunks in chunks.values():
        if any(base + chunk["offset"] > _U32_MAX for chunk in track_chunks):
            need_co64 = True
            break
    if need_co64:
        probe = _build_moov(moov, tracks, empty_chunks, True, mvhd_timescale, metadata=metadata, meta_padding=meta_padding)
        base = (len(ftyp) + len(probe) + free_box_len) if faststart else len(ftyp)
    resolved: dict[int, list[dict[str, int]]] = {}
    for track_id, track_chunks in chunks.items():
        resolved[track_id] = [
            {"offset": base + chunk["offset"], "count": chunk["count"], "desc_index": chunk.get("desc_index", 1)}
            for chunk in track_chunks
        ]
    return _build_moov(moov, tracks, resolved, need_co64, mvhd_timescale, metadata=metadata, meta_padding=meta_padding)


def _emit_mdats(buf: Any, write: Callable[[bytes], Any], mdats: list[dict[str, Any]], tracks: list[_Track]) -> None:
    for mdat in mdats:
        payload_len = mdat["payload_len"]
        total = 8 + payload_len
        if total <= _U32_MAX:
            write(struct.pack(">I", total) + b"mdat")
        else:
            write(struct.pack(">I", 1) + b"mdat" + _u64(16 + payload_len))
        for track_index, sample_index in mdat["samples"]:
            source_offset, size = tracks[track_index].samples[sample_index][0], tracks[track_index].samples[sample_index][1]
            chunk = bytes(buf[source_offset:source_offset + size])
            if len(chunk) != size:
                raise MediaError("fragment sample truncated during emit", offset=source_offset, expected=size, actual=len(chunk))
            write(chunk)


def _emit(
    buf: Any,
    write: Callable[[bytes], Any],
    ftyp: bytes,
    moov: bytes,
    mdats: list[dict[str, Any]],
    tracks: list[_Track],
    *,
    faststart: bool = True,
    free_box: bytes = b"",
) -> None:
    write(ftyp)
    if faststart:
        write(moov)
        if free_box:
            write(free_box)
        _emit_mdats(buf, write, mdats, tracks)
    else:
        _emit_mdats(buf, write, mdats, tracks)
        write(moov)


def _defragment(
    buf: Any,
    write: Callable[[bytes], Any],
    *,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
    free_padding: int = FASTSTART_FREE_PADDING_BYTES,
) -> int:
    orig_ftyp, moov, tracks, mvhd_timescale = _collect(buf)
    ftyp = _build_progressive_ftyp(orig_ftyp, tracks)
    for track in tracks:
        track.rels = [0 for _sample in track.samples]
    mdats, chunks = _layout(tracks, _MAX_MDAT_PAYLOAD)
    padded = faststart and free_padding >= _MIN_FREE_BOX_BYTES
    pad_in_meta = padded and metadata is not None and not metadata.is_empty()
    free_box = _make_free_box(free_padding) if padded and not pad_in_meta else b""
    final_moov = _assemble(
        ftyp,
        moov,
        tracks,
        mvhd_timescale,
        chunks,
        metadata=metadata,
        faststart=faststart,
        free_box_len=len(free_box),
        meta_padding=free_padding if pad_in_meta else 0,
    )
    _emit(buf, write, ftyp, final_moov, mdats, tracks, faststart=faststart, free_box=free_box)
    return sum(len(track.samples) for track in tracks)


def defragment_bytes(
    data: bytes,
    *,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
    free_padding: int = FASTSTART_FREE_PADDING_BYTES,
) -> bytes:
    """Convert fragmented MP4 bytes to progressive M4A/MP4 bytes (in memory)."""
    out = bytearray()

    def _sink(chunk: bytes) -> None:
        out.extend(chunk)

    _defragment(data, _sink, metadata=metadata, faststart=faststart, free_padding=free_padding)
    return bytes(out)


def defragment_file(
    src,
    dst,
    *,
    overwrite: bool = False,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
    free_padding: int = FASTSTART_FREE_PADDING_BYTES,
    fsync: bool = True,
) -> int:
    """Convert the fragmented MP4 at src into a progressive M4A/MP4 at dst.

    Two passes over an mmap keep memory bounded by per-sample metadata instead
    of the file payload. Returns the number of samples written.
    """
    source_path = Path(src)
    target = Path(dst)
    if target.exists() and not overwrite:
        raise MediaError("refusing to overwrite existing output", path=str(target))
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".part")
    try:
        with source_path.open("rb") as handle:
            with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
                with temporary.open("wb") as out:
                    count = _defragment(
                        mapped,
                        out.write,
                        metadata=metadata,
                        faststart=faststart,
                        free_padding=free_padding,
                    )
                    out.flush()
                    if fsync:
                        os.fsync(out.fileno())
        os.replace(temporary, target)
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise
    return count


__all__ = ["FASTSTART_FREE_PADDING_BYTES", "defragment_bytes", "defragment_file"]
