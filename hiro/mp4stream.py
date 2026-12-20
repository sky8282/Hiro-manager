"""Incremental ISO-BMFF (MP4/fMP4) box parser and .part resume helper.

``StreamingMP4Parser`` is a pure, transport-agnostic state machine: feed it
arbitrary byte chunks and it reports each fully received top-level box
(``ftyp``, ``moov``, ``moof``, ``mdat`` and any other 4CC). ``next_box_offset``
always points at the first byte of the next not-yet-complete box, which is the
exact safe restart point for an HTTP ``Range`` resume. ``resume_offset`` applies
the same boundary rule to an already-written ``.part`` file without loading its
payloads into memory.

Chunked feeding is guaranteed equivalent to feeding the whole blob in one call:
the event sequence (type, absolute offset, size, payload) is identical for any
split of the same bytes. All payloads are excluded from the header; large boxes
(``mdat``) can be metadata-only via ``retain_payload=False``.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from .errors import MediaError

BOX_HEADER_SIZE = 8
LARGESIZE_HEADER_SIZE = 16
UUID_USER_TYPE_SIZE = 16


class MP4StreamError(MediaError):
    """Raised when a streamed ISO-BMFF box header or declared size is malformed."""

    stage = 'media'


@dataclass(frozen=True)
class BoxEvent:
    """A single fully received top-level ISO-BMFF box.

    ``payload`` holds the bytes after the header when the parser retains
    payloads, otherwise it is empty; ``size`` always includes the header.
    """

    type: str
    offset: int
    size: int
    header_size: int
    usertype: bytes | None
    payload: bytes

    @property
    def payload_offset(self) -> int:
        """Absolute offset of the first payload byte (immediately after the header)."""
        return self.offset + self.header_size

    @property
    def end_offset(self) -> int:
        """Absolute offset one past the last byte of this box."""
        return self.offset + self.size


@dataclass
class _PendingBox:
    "Internal mutable state for a box whose payload is still streaming in."

    box_type: bytes
    size: int | None
    header_size: int
    usertype: bytes | None
    start_abs: int


def _read_box_header(buf: bytes | bytearray, offset: int) -> tuple[bytes, int | None, int, bytes | None] | None:
    "Decode a box header at ``offset``; return None when more bytes are required."
    available = len(buf) - offset
    if available < BOX_HEADER_SIZE:
        return None
    size32 = int.from_bytes(bytes(buf[offset:offset + 4]), 'big')
    box_type = bytes(buf[offset + 4:offset + 8])
    header_size = BOX_HEADER_SIZE
    if size32 == 1:
        if available < LARGESIZE_HEADER_SIZE:
            return None
        size: int | None = int.from_bytes(bytes(buf[offset + 8:offset + 16]), 'big')
        header_size = LARGESIZE_HEADER_SIZE
    elif size32 == 0:
        size = None
    else:
        size = size32
    usertype = None
    if box_type == b'uuid':
        need = header_size + UUID_USER_TYPE_SIZE
        if available < need:
            return None
        usertype = bytes(buf[offset + header_size:offset + need])
        header_size = need
    return box_type, size, header_size, usertype


class StreamingMP4Parser:
    """Bounded incremental parser that emits each completed top-level box."""

    def __init__(self, *, retain_payload: bool = True) -> None:
        """Create a parser; set ``retain_payload`` to False to emit metadata only."""
        self._retain = retain_payload
        self._buf = bytearray()
        self._abs = 0
        self._cur: _PendingBox | None = None
        self._finished = False
        self._complete = False

    @property
    def next_box_offset(self) -> int:
        """Absolute offset of the next not-yet-complete box (a safe resume point)."""
        if self._cur is not None:
            return self._cur.start_abs
        return self._abs

    @property
    def complete(self) -> bool:
        """True when the stream ended exactly on a box boundary with no leftovers."""
        return self._complete

    def feed(self, chunk: bytes) -> list[BoxEvent]:
        """Feed more bytes and return the top-level boxes completed by this chunk."""
        if self._finished:
            raise MP4StreamError('feed() called after finish()')
        if chunk:
            self._buf.extend(chunk)
        return self._process(final=False)

    def finish(self) -> list[BoxEvent]:
        """Signal end of stream, flush a size-to-EOF box, and return remaining events."""
        if self._finished:
            return []
        self._finished = True
        events = self._process(final=True)
        self._complete = self._cur is None and len(self._buf) == 0
        return events

    def _process(self, *, final: bool) -> list[BoxEvent]:
        events: list[BoxEvent] = []
        while True:
            cur = self._cur
            if cur is None:
                parsed = _read_box_header(self._buf, 0)
                if parsed is None:
                    break
                box_type, size, header_size, usertype = parsed
                if size is not None and size < header_size:
                    raise MP4StreamError(
                        'box %r size %d smaller than header %d'
                        % (box_type, size, header_size)
                    )
                cur = _PendingBox(box_type, size, header_size, usertype, self._abs)
                self._cur = cur
            size = cur.size
            if size is None:
                if not final:
                    break
                size = len(self._buf)
                cur.size = size
            if len(self._buf) < size:
                break
            payload = bytes(self._buf[cur.header_size:size]) if self._retain else b''
            events.append(
                BoxEvent(
                    type=cur.box_type.decode('latin-1'),
                    offset=cur.start_abs,
                    size=size,
                    header_size=cur.header_size,
                    usertype=cur.usertype,
                    payload=payload,
                )
            )
            del self._buf[:size]
            self._abs += size
            self._cur = None
        return events


def parse_boxes(data: bytes, *, retain_payload: bool = True) -> list[BoxEvent]:
    """Parse a complete in-memory ISO-BMFF buffer into its top-level box events."""
    parser = StreamingMP4Parser(retain_payload=retain_payload)
    events = parser.feed(data)
    events.extend(parser.finish())
    return events


def iter_boxes(chunks: Iterable[bytes], *, retain_payload: bool = True) -> Iterator[BoxEvent]:
    """Yield top-level box events as byte chunks are fed, flushing at end of stream."""
    parser = StreamingMP4Parser(retain_payload=retain_payload)
    for chunk in chunks:
        yield from parser.feed(chunk)
    yield from parser.finish()


def resume_offset(part_path: str | os.PathLike[str]) -> int:
    """Return the byte length of complete top-level boxes at the start of ``part_path``.

    A trailing partial box (including a truncated header) is discarded, so the
    returned offset is a safe HTTP ``Range`` restart point that never lands in
    the middle of a half-written box.
    """
    path = Path(part_path)
    file_size = path.stat().st_size
    pos = 0
    with path.open('rb') as handle:
        while pos < file_size:
            remaining = file_size - pos
            if remaining < BOX_HEADER_SIZE:
                break
            handle.seek(pos)
            head = handle.read(BOX_HEADER_SIZE)
            if len(head) < BOX_HEADER_SIZE:
                break
            size32 = int.from_bytes(head[0:4], 'big')
            box_type = head[4:8]
            header_size = BOX_HEADER_SIZE
            if size32 == 1:
                if remaining < LARGESIZE_HEADER_SIZE:
                    break
                handle.seek(pos + 8)
                ext = handle.read(8)
                if len(ext) < 8:
                    break
                size = int.from_bytes(ext, 'big')
                header_size = LARGESIZE_HEADER_SIZE
            elif size32 == 0:
                return file_size
            else:
                size = size32
            if box_type == b'uuid':
                header_size += UUID_USER_TYPE_SIZE
                if remaining < header_size:
                    break
            if size < header_size:
                break
            if pos + size > file_size:
                break
            pos += size
    return pos
