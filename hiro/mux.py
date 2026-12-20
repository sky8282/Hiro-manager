"""Pure-Python dual-track (video + audio) fragmented MP4 muxer for MV output.

Both inputs are already-decrypted fragmented MP4s (init segment plus
moof/mdat fragments). The merged output keeps every fragment intact except
for the traf tfhd track_ID, which is renumbered (video to 1, audio to 2);
fragments are interleaved by decode time and each stream tfdt is rebased to
start at zero. No ffmpeg, no re-encode. Ported from amdecrypt-ref mux.py onto
hiro.media / hiro.defrag ISO-BMFF primitives.
"""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path
from typing import Any, Iterator

from .defrag import (
    _patch_mvhd_duration,
    _read_uint,
    find_child,
    iter_children,
    parse_mvhd,
    trak_timescale,
    trak_track_id,
)
from .errors import MediaError
from .media import _iter_raw_boxes, _pack_box


def _split_moov(moov: bytes) -> tuple[bytes | None, list[bytes], bytes | None, list[bytes]]:
    mvhd: bytes | None = None
    traks: list[bytes] = []
    mvex: bytes | None = None
    rest: list[bytes] = []
    for span in iter_children(moov):
        raw = bytes(moov[span[1]:span[3]])
        if span[0] == b"mvhd":
            mvhd = raw
        elif span[0] == b"trak":
            traks.append(raw)
        elif span[0] == b"mvex":
            mvex = raw
        else:
            rest.append(raw)
    return mvhd, traks, mvex, rest


def _patch_tkhd_track_id(trak: bytes, new_id: int) -> bytes:
    span = find_child(trak, b"tkhd")
    if span is None:
        return trak
    data = bytearray(trak)
    payload = span[2]
    version = data[payload]
    off = payload + (20 if version == 1 else 12)
    struct.pack_into(">I", data, off, new_id)
    return bytes(data)


def _patch_trex_track_id(mvex: bytes, old_id: int, new_id: int) -> bytes:
    data = bytearray(mvex)
    for span in iter_children(mvex):
        if span[0] != b"trex":
            continue
        payload = span[2]
        track_id = _read_uint(data, payload + 4, 4)
        if track_id == old_id:
            struct.pack_into(">I", data, payload + 4, new_id)
    return bytes(data)


def _trex_boxes(mvex: bytes) -> list[bytes]:
    return [bytes(mvex[span[1]:span[3]]) for span in iter_children(mvex) if span[0] == b"trex"]


def _patch_moof_track_id(moof: bytes, old_id: int, new_id: int) -> bytes:
    data = bytearray(moof)
    for traf_span in iter_children(moof):
        if traf_span[0] != b"traf":
            continue
        traf_start = traf_span[1]
        traf = bytes(moof[traf_start:traf_span[3]])
        for child in iter_children(traf):
            if child[0] != b"tfhd":
                continue
            absolute = traf_start + child[2]
            track_id = _read_uint(data, absolute + 4, 4)
            if track_id == old_id:
                struct.pack_into(">I", data, absolute + 4, new_id)
    return bytes(data)


def _fragment_tfdt(fragment: bytes) -> int | None:
    moof_span = find_child(fragment, b"moof")
    if moof_span is None:
        return None
    moof = bytes(fragment[moof_span[1]:moof_span[3]])
    for traf_span in iter_children(moof):
        if traf_span[0] != b"traf":
            continue
        traf = bytes(moof[traf_span[1]:traf_span[3]])
        for child in iter_children(traf):
            if child[0] != b"tfdt":
                continue
            payload = traf[child[2]:child[3]]
            version = payload[0]
            if version == 1:
                return _read_uint(payload, 4, 8)
            return _read_uint(payload, 4, 4)
    return None


def split_init_fragments(data: bytes) -> tuple[bytes, list[bytes]]:
    """Split a fragmented MP4 into its init segment and its moof+mdat fragments."""
    boxes = list(_iter_raw_boxes(data, 0, len(data)))
    moov_end: int | None = None
    for box_type, _start, _payload_start, end in boxes:
        if box_type == b"moov":
            moov_end = end
            break
    if moov_end is None:
        raise MediaError("fragmented input has no moov box")
    init = bytes(data[0:moov_end])
    fragments: list[bytes] = []
    index = 0
    while index < len(boxes):
        box_type, start, _payload_start, end = boxes[index]
        if box_type == b"moof":
            fragment_end = end
            if index + 1 < len(boxes) and boxes[index + 1][0] == b"mdat":
                fragment_end = boxes[index + 1][3]
                index += 2
            else:
                index += 1
            fragments.append(bytes(data[start:fragment_end]))
            continue
        index += 1
    if not fragments:
        raise MediaError("fragmented input has no moof/mdat fragments")
    return init, fragments


def _find_moov(data: bytes) -> bytes:
    for box_type, start, _payload_start, end in _iter_raw_boxes(data, 0, len(data)):
        if box_type == b"moov":
            return bytes(data[start:end])
    raise MediaError("fragmented input has no moov box")


def build_merged_moov(video_init: bytes, audio_init: bytes, video_track_id: int = 1, audio_track_id: int = 2):
    """Merge video/audio init moov boxes; return (ftyp, moov, v_old, a_old, v_ts, a_ts)."""
    ftyp = b""
    for box_type, start, _payload_start, end in _iter_raw_boxes(video_init, 0, len(video_init)):
        if box_type == b"ftyp" and not ftyp:
            ftyp = bytes(video_init[start:end])
            break
    if not ftyp:
        raise MediaError("video init has no ftyp box")
    vmoov = _find_moov(video_init)
    amoov = _find_moov(audio_init)
    v_mvhd, v_traks, v_mvex, v_rest = _split_moov(vmoov)
    _a_mvhd, a_traks, a_mvex, _a_rest = _split_moov(amoov)
    if v_mvhd is None or not v_traks or not a_traks:
        raise MediaError("mux needs one video trak, one audio trak and a video mvhd")
    v_old = trak_track_id(v_traks[0])
    a_old = trak_track_id(a_traks[0])
    trak_v = _patch_tkhd_track_id(v_traks[0], video_track_id)
    trak_a = _patch_tkhd_track_id(a_traks[0], audio_track_id)
    mvex: bytes | None = None
    if v_mvex is not None:
        v_patched = _patch_trex_track_id(v_mvex, v_old, video_track_id)
        trex_children = _trex_boxes(v_patched)
        if a_mvex is not None:
            a_patched = _patch_trex_track_id(a_mvex, a_old, audio_track_id)
            trex_children += _trex_boxes(a_patched)
        mvex = _pack_box(b"mvex", b"".join(trex_children))
    elif a_mvex is not None:
        mvex = _patch_trex_track_id(a_mvex, a_old, audio_track_id)
    v_ts, v_dur = parse_mvhd(vmoov)
    a_ts, a_dur = parse_mvhd(amoov)
    new_dur = v_dur
    if v_ts and a_ts:
        new_dur = max(v_dur, int(a_dur * v_ts / a_ts))
    mvhd = _patch_mvhd_duration(v_mvhd, new_dur)
    payload = mvhd + trak_v + trak_a
    if mvex is not None:
        payload += mvex
    for child in v_rest:
        payload += child
    moov = _pack_box(b"moov", payload)
    return ftyp, moov, v_old, a_old, (trak_timescale(trak_v) or 90000), (trak_timescale(trak_a) or 48000)


class FragmentStore:
    """Disk-backed store of renumbered fragments, sorted by decode time on read."""

    def __init__(self, temp_path) -> None:
        self._handle = open(temp_path, "w+b")
        self._entries: list[tuple[float, int, int, int, int]] = []

    def add(self, kind: int, fragment: bytes, time_sec: float, timescale: int = 90000) -> None:
        """Append a renumbered fragment with its decode time and timescale to the store."""
        offset = self._handle.tell()
        self._handle.write(fragment)
        self._entries.append((time_sec, kind, offset, len(fragment), timescale))

    def _read(self, offset: int, length: int) -> bytes:
        self._handle.seek(offset)
        return self._handle.read(length)

    def normalize_timestamps(self) -> None:
        """Rebase every stored fragment tfdt so each stream starts at zero."""
        from .radio import rebase_fragment_timestamps

        minima: dict[int, int | None] = {0: None, 1: None}
        for _time, kind, offset, length, _ts in list(self._entries):
            tfdt = _fragment_tfdt(self._read(offset, length))
            if tfdt is None:
                continue
            current = minima.get(kind)
            if current is None or tfdt < current:
                minima[kind] = tfdt
        updated: list[tuple[float, int, int, int, int]] = []
        for time_sec, kind, offset, length, timescale in self._entries:
            base = minima.get(kind)
            data = self._read(offset, length)
            if base:
                rebased, _resolved = rebase_fragment_timestamps(data, base)
                data = rebased
                length = len(data)
                tfdt = _fragment_tfdt(data)
                if tfdt is not None and timescale:
                    time_sec = tfdt / timescale
                self._handle.seek(offset)
                self._handle.write(data)
            updated.append((time_sec, kind, offset, length, timescale))
        self._entries = updated

    def iter_sorted(self) -> Iterator[tuple[int, bytes]]:
        """Yield (kind, fragment bytes) in decode-time order (video first on ties)."""
        for _time, kind, offset, length, _ts in sorted(self._entries, key=lambda entry: (entry[0], entry[1])):
            yield kind, self._read(offset, length)

    def close(self) -> None:
        """Flush and close the backing temp file."""
        try:
            self._handle.flush()
        except (OSError, ValueError):
            pass
        self._handle.close()


def _write_stream(ftyp: bytes, moov: bytes, store: FragmentStore, out_path) -> None:
    with open(out_path, "wb") as handle:
        handle.write(ftyp)
        handle.write(moov)
        for _kind, fragment in store.iter_sorted():
            handle.write(fragment)


def mux_mv_streamed(video_init: bytes, audio_init: bytes, store: FragmentStore, out_path, video_track_id: int = 1, audio_track_id: int = 2) -> None:
    """Write a merged fragmented MP4 from a pre-populated, renumbered store."""
    ftyp, moov, _v_old, _a_old, _v_ts, _a_ts = build_merged_moov(video_init, audio_init, video_track_id, audio_track_id)
    _write_stream(ftyp, moov, store, out_path)


def mux_mv(video_init: bytes, audio_init: bytes, video_frags: list[bytes], audio_frags: list[bytes], video_track_id: int = 1, audio_track_id: int = 2) -> bytes:
    """In-memory merge (small MVs): return the merged fragmented MP4 bytes."""
    ftyp, moov, v_old, a_old, v_ts, a_ts = build_merged_moov(video_init, audio_init, video_track_id, audio_track_id)
    entries: list[tuple[float, int, bytes]] = []
    for fragment in video_frags:
        renumbered = _patch_moof_track_id(fragment, v_old, video_track_id)
        entries.append(((_fragment_tfdt(renumbered) or 0) / v_ts, 0, renumbered))
    for fragment in audio_frags:
        renumbered = _patch_moof_track_id(fragment, a_old, audio_track_id)
        entries.append(((_fragment_tfdt(renumbered) or 0) / a_ts, 1, renumbered))
    entries.sort(key=lambda entry: (entry[0], entry[1]))
    out = bytearray(ftyp)
    out += moov
    for _time, _kind, fragment in entries:
        out += fragment
    return bytes(out)


def mux_av_fmp4_files(video_path, audio_path, out_path, *, video_track_id: int = 1, audio_track_id: int = 2, temp_dir=None) -> dict[str, int]:
    """Mux two decrypted fragmented MP4 files into one fragmented MP4 on disk."""
    video_data = Path(video_path).read_bytes()
    audio_data = Path(audio_path).read_bytes()
    v_init, v_frags = split_init_fragments(video_data)
    a_init, a_frags = split_init_fragments(audio_data)
    ftyp, moov, v_old, a_old, v_ts, a_ts = build_merged_moov(v_init, a_init, video_track_id, audio_track_id)
    with tempfile.TemporaryDirectory(prefix="hiro_mux_", dir=str(temp_dir) if temp_dir is not None else None) as tmp:
        store = FragmentStore(Path(tmp) / "fragments.bin")
        try:
            for fragment in v_frags:
                renumbered = _patch_moof_track_id(fragment, v_old, video_track_id)
                store.add(0, renumbered, (_fragment_tfdt(renumbered) or 0) / v_ts, v_ts)
            for fragment in a_frags:
                renumbered = _patch_moof_track_id(fragment, a_old, audio_track_id)
                store.add(1, renumbered, (_fragment_tfdt(renumbered) or 0) / a_ts, a_ts)
            store.normalize_timestamps()
            _write_stream(ftyp, moov, store, out_path)
        finally:
            store.close()
    return {"video_fragments": len(v_frags), "audio_fragments": len(a_frags)}


__all__ = [
    "FragmentStore",
    "build_merged_moov",
    "mux_av_fmp4_files",
    "mux_mv",
    "mux_mv_streamed",
    "split_init_fragments",
]