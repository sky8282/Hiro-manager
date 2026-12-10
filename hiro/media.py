"""ISO BMFF box parsing, ``cbcs`` sample decryption, protection stripping, and M4A metadata muxing."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct
from typing import Mapping, Protocol, runtime_checkable

from .crypto import BLOCK, cbc_decrypt
from .errors import MediaError

CONTAINERS = {
    'moov', 'trak', 'mdia', 'minf', 'stbl', 'moof', 'traf', 'mvex', 'sinf', 'schi', 'stsd', 'edts', 'dinf',
}


@dataclass(frozen=True)
class Box:
    """Byte-range descriptor for a parsed ISO BMFF box."""
    type: str
    start: int
    size: int

    @property
    def payload_start(self) -> int:
        """Return the byte offset immediately following the 8-byte box header."""
        return self.start + 8

    @property
    def end(self) -> int:
        """Return the exclusive end byte offset of this box."""
        return self.start + self.size


def iter_boxes(data: bytes, start: int = 0, end: int | None = None):
    """Yield consecutive :class:`Box` headers in ``data[start:end]``."""
    end = len(data) if end is None else end
    offset = start
    while offset + 8 <= end:
        size = int.from_bytes(data[offset:offset + 4], 'big')
        box_type = data[offset + 4:offset + 8].decode('latin-1')
        header = 8
        if size == 1:
            if offset + 16 > end:
                return
            size = int.from_bytes(data[offset + 8:offset + 16], 'big')
            header = 16
        elif size == 0:
            size = end - offset
        if size < header or offset + size > end:
            raise MediaError('malformed box', box=box_type, offset=offset, size=size)
        yield Box(type=box_type, start=offset, size=size)
        offset += size


def find_path(data: bytes, path: list) -> list:
    """Return ``(payload_start, end)`` spans for all boxes matching a nested ``path``."""
    current = [(0, len(data))]
    for name in path:
        found = []
        for start, end in current:
            for box in iter_boxes(data, start, end):
                if box.type == name:
                    found.append((box.payload_start, box.end))
        current = found
        if not current:
            return []
    return current


def _sample_entry_child_start(data: bytes, box_type: str, payload: int, end: int) -> int:
    # ISO/IEC 14496-12 puts 28 fixed bytes on AudioSampleEntry and 78 on
    # VisualSampleEntry; synthetic unit-test fixtures use 8 fixed bytes.
    preferred = 78 if box_type in ('encv', 'avc1') else 28
    for skip in (preferred, 8):
        pos = payload + skip
        if pos + 8 > end:
            continue
        try:
            boxes = list(iter_boxes(data, pos, end))
        except MediaError:
            continue
        if boxes and boxes[-1].end == end:
            return pos
    return payload + preferred


def _decode_tenc_payload(payload: bytes) -> dict:
    if len(payload) < 24:
        raise MediaError('tenc box too short')
    version = payload[0]
    # ISO/IEC 23001-7 s8.2: byte 4 reserved, byte 5 crypt/skip (v1+),
    # byte 6 default_isProtected, byte 7 default_Per_Sample_IV_Size,
    # bytes 8..24 default_KID, followed by optional default_constant_IV.
    pattern = payload[5] if version > 0 else 0
    is_protected = payload[6]
    iv_size = payload[7]
    kid = payload[8:24]
    constant_iv = b''
    if is_protected and iv_size == 0 and len(payload) > 24:
        const_len = payload[24]
        if len(payload) < 25 + const_len:
            raise MediaError('tenc constant IV truncated')
        constant_iv = payload[25:25 + const_len]
    return {
        'version': version,
        'is_protected': bool(is_protected),
        'iv_size': iv_size,
        'kid': kid,
        'crypt_byte_block': (pattern >> 4) & 0x0F,
        'skip_byte_block': pattern & 0x0F,
        'constant_iv': constant_iv,
    }


def parse_tenc_entries(data: bytes) -> dict:
    """Return a 1-based ``sample_description_index -> tenc`` mapping for protected entries."""
    entries = find_path(data, ['moov', 'trak', 'mdia', 'minf', 'stbl', 'stsd'])
    if not entries:
        raise MediaError('no stsd found')
    start, end = entries[0]
    sample_entries = list(iter_boxes(data, start + 8, end))
    found = {}
    for index, entry in enumerate(sample_entries, start=1):
        child_start = _sample_entry_child_start(data, entry.type, entry.payload_start, entry.end)
        for sinf in iter_boxes(data, child_start, entry.end):
            if sinf.type != 'sinf':
                continue
            for child in iter_boxes(data, sinf.payload_start, sinf.end):
                if child.type != 'schi':
                    continue
                for tenc in iter_boxes(data, child.payload_start, child.end):
                    if tenc.type != 'tenc':
                        continue
                    found[index] = _decode_tenc_payload(data[tenc.payload_start:tenc.end])
    return found


def parse_tenc(data: bytes) -> dict:
    """Return the first track encryption (``tenc``) box under ``moov/.../stsd``."""
    # moov/trak/mdia/minf/stbl/stsd/<entry>/sinf/schi/tenc
    found = parse_tenc_entries(data)
    if not found:
        raise MediaError('no tenc box under stsd')
    return found[min(found)]


def decrypt_subsamples(sample: bytes, iv: bytes, key: bytes, subsamples, crypt_blocks: int = 0, skip_blocks: int = 0) -> bytes:
    """Decrypt one media sample using ISO/IEC 23001-7 ``cbcs`` subsample and pattern rules."""
    # ISO/IEC 23001-7 cbcs: each subsample protected range uses a continuous
    # AES-128-CBC chain starting from the sample IV.
    if len(iv) not in (8, 16):
        raise MediaError('sample IV must be 8 or 16 bytes', length=len(iv))
    full_iv = iv + b'\x00' * (BLOCK - len(iv)) if len(iv) == 8 else iv
    out = bytearray()
    if not subsamples:
        subsamples = ((0, len(sample)),)
    cursor = 0
    for clear_bytes, encrypted_bytes in subsamples:
        out += sample[cursor:cursor + clear_bytes]
        cursor += clear_bytes
        region = sample[cursor:cursor + encrypted_bytes]
        cursor += encrypted_bytes
        out += _decrypt_region(region, full_iv, key, crypt_blocks, skip_blocks)
    if cursor < len(sample):
        out += sample[cursor:]
    return bytes(out)


def _decrypt_region(region: bytes, iv: bytes, key: bytes, crypt_blocks: int, skip_blocks: int) -> bytes:
    if crypt_blocks == 0 or skip_blocks == 0:
        aligned = len(region) // BLOCK * BLOCK
        if aligned == 0:
            return region
        return cbc_decrypt(key, iv, region[:aligned]) + region[aligned:]
    out = bytearray()
    index = 0
    chain_iv = iv
    pattern = crypt_blocks * BLOCK + skip_blocks * BLOCK
    while index < len(region):
        crypt_end = min(index + crypt_blocks * BLOCK, len(region))
        crypted = region[index:crypt_end]
        aligned = len(crypted) // BLOCK * BLOCK
        if aligned:
            out += cbc_decrypt(key, chain_iv, crypted[:aligned])
            chain_iv = crypted[aligned - BLOCK:aligned]
        out += crypted[aligned:]
        out += region[crypt_end:min(index + pattern, len(region))]
        index += pattern
    return bytes(out)


def _parse_tfhd(moof: bytes, tfhd: Box) -> tuple:
    payload = moof[tfhd.payload_start:tfhd.end]
    flags = int.from_bytes(payload[1:4], 'big')
    pos = 8
    sample_desc_index = 1
    default_sample_size = 0
    if flags & 0x000001:
        pos += 8
    if flags & 0x000002:
        sample_desc_index = int.from_bytes(payload[pos:pos + 4], 'big')
        pos += 4
    if flags & 0x000008:
        pos += 4
    if flags & 0x000010:
        default_sample_size = int.from_bytes(payload[pos:pos + 4], 'big')
        pos += 4
    return sample_desc_index, default_sample_size


def decrypt_fragment(moof: bytes, mdat: bytes, *, key: bytes, tenc: dict, iv: bytes | None = None) -> bytes:
    """Decrypt all samples in an ``mdat`` payload using ``moof`` metadata and ``tenc`` settings."""
    # Minimal fragmented-MP4 path: trun sample sizes drive the offsets and senc
    # carries per-sample IVs and/or subsample tables. tenc may be a single tenc
    # dict or a 1-based sample_description_index mapping from parse_tenc_entries.
    traf = find_path(moof, ['moof', 'traf'])
    if not traf:
        raise MediaError('moof has no traf')
    tenc_map = tenc if (tenc and all(isinstance(k, int) for k in tenc)) else None
    out = bytearray(mdat)
    for start, end in traf:
        children = list(iter_boxes(moof, start, end))
        truns = [b for b in children if b.type == 'trun']
        sencs = [b for b in children if b.type == 'senc']
        tfhds = [b for b in children if b.type == 'tfhd']
        if not truns:
            continue
        sample_desc_index, default_sample_size = _parse_tfhd(moof, tfhds[0]) if tfhds else (1, 0)
        if tenc_map is not None:
            active_tenc = tenc_map.get(sample_desc_index) or tenc_map[min(tenc_map)]
        else:
            active_tenc = tenc
        iv_size = active_tenc.get('iv_size', 16)
        default_iv = iv or active_tenc.get('constant_iv') or b'\x00' * (iv_size or 16)
        cursor = None
        ivs = _senc_ivs(moof, sencs[0], iv_size=iv_size) if sencs else []
        sample_index = 0
        for trun in truns:
            payload = moof[trun.payload_start:trun.end]
            flags = int.from_bytes(payload[1:4], 'big')
            count = int.from_bytes(payload[4:8], 'big')
            offset = 0
            position = 8
            if flags & 0x000001:
                offset = int.from_bytes(payload[position:position + 4], 'big', signed=True)
                position += 4
            if flags & 0x000004:
                position += 4
            if (flags & 0x000001) or cursor is None:
                # trun data_offset is relative to the moof; the mdat payload starts
                # right after the moof box header.
                cursor = offset - (len(moof) + 8)
                if cursor < 0:
                    raise MediaError('trun data offset points outside the mdat payload')
            for _ in range(count):
                if flags & 0x000100:
                    position += 4
                if flags & 0x000200:
                    size = int.from_bytes(payload[position:position + 4], 'big')
                    position += 4
                elif default_sample_size > 0:
                    size = default_sample_size
                else:
                    raise MediaError('trun without per-sample sizes is unsupported')
                if flags & 0x000400:
                    position += 4
                if flags & 0x000800:
                    position += 4
                sample = bytes(out[cursor:cursor + size])
                if sample_index < len(ivs):
                    raw_iv, subsamples = ivs[sample_index]
                    sample_iv = raw_iv if raw_iv else default_iv
                else:
                    sample_iv, subsamples = default_iv, ()
                out[cursor:cursor + size] = decrypt_subsamples(
                    sample, sample_iv, key, subsamples,
                    active_tenc.get('crypt_byte_block', 0), active_tenc.get('skip_byte_block', 0),
                )
                cursor += size
                sample_index += 1
    return bytes(out)


def _senc_ivs(moof: bytes, senc: Box, *, iv_size: int = 16) -> list:
    # Each entry is (iv, subsamples); iv is empty when iv_size == 0 (constant IV in tenc).
    payload = moof[senc.payload_start:senc.end]
    if len(payload) < 8:
        return []
    flags = int.from_bytes(payload[1:4], 'big')
    count = int.from_bytes(payload[4:8], 'big')
    position = 8
    entries = []
    for _ in range(count):
        if iv_size > 0:
            iv = payload[position:position + iv_size]
            position += iv_size
        else:
            iv = b''
        subsamples: tuple[tuple[int, int], ...] = ()
        if flags & 0x000002:
            subs = int.from_bytes(payload[position:position + 2], 'big')
            position += 2
            pairs = []
            for _ in range(subs):
                clear = int.from_bytes(payload[position:position + 2], 'big')
                encrypted = int.from_bytes(payload[position + 2:position + 6], 'big')
                position += 6
                pairs.append((clear, encrypted))
            subsamples = tuple(pairs)
        entries.append((bytes(iv), subsamples))
    return entries


SAMPLE_ENTRY_ALIAS = {'enca': 'mp4a', 'encv': 'avc1', 'encs': 'mp4a', 'drms': 'mp4a', 'drmi': 'avc1'}


def strip_protection(init: bytes) -> bytes:
    """Rewrite encrypted sample entries and ``sinf`` boxes in an init segment to clear equivalents."""
    # A decrypted track must stop advertising encryption: a demuxer that still sees
    # enca/encv plus sinf treats the plaintext samples as ciphertext. Box types are
    # four bytes wide, so they are renamed in place and every offset stays valid.
    data = bytearray(init)
    _relabel(data, 0, len(data))
    return bytes(data)


def _relabel(data: bytearray, start: int, end: int) -> None:
    offset = start
    while offset + 8 <= end:
        size = int.from_bytes(data[offset:offset + 4], 'big')
        header = 8
        if size == 1:
            if offset + 16 > end:
                return
            size = int.from_bytes(data[offset + 8:offset + 16], 'big')
            header = 16
        elif size == 0:
            size = end - offset
        if size < header or offset + size > end:
            return
        box_type = data[offset + 4:offset + 8].decode('latin-1')
        payload = offset + header
        if box_type in SAMPLE_ENTRY_ALIAS:
            child_start = _sample_entry_child_start(bytes(data), box_type, payload, offset + size)
            original = _frma(bytes(data), child_start, offset + size)
            name = (original or SAMPLE_ENTRY_ALIAS[box_type])[:4]
            data[offset + 4:offset + 8] = name.encode('latin-1')
            _relabel(data, child_start, offset + size)
        elif box_type == 'sinf':
            data[offset + 4:offset + 8] = b'free'
        elif box_type in CONTAINERS:
            child = payload + 8 if box_type == 'stsd' else payload
            _relabel(data, child, offset + size)
        offset += size


def _frma(data: bytes, start: int, end: int) -> str:
    # sinf/frma records the real format of an encrypted sample entry.
    for box in iter_boxes(data, start, end):
        if box.type != 'sinf':
            continue
        for child in iter_boxes(data, box.payload_start, box.end):
            if child.type != 'frma':
                continue
            payload = data[child.payload_start:child.end]
            if len(payload) >= 4:
                return payload[:4].decode('latin-1').strip()
    return ''


IMAGE_TYPE_JPEG = 13
IMAGE_TYPE_PNG = 14
FASTSTART_HEAD_TYPES = (b'ftyp', b'pdin')
_MOOV_OFFSET_CONTAINERS = frozenset({b'moov', b'trak', b'mdia', b'minf', b'stbl'})


@dataclass(frozen=True)
class TrackMetadata:
    """Structured MP4/M4A tags and embedded cover artwork for one track."""
    title: str = ''
    artist: str = ''
    album: str = ''
    album_artist: str = ''
    track_number: int | None = None
    track_total: int | None = None
    disc_number: int | None = None
    disc_total: int | None = None
    year: str = ''
    release_date: str = ''
    genre: str = ''
    composer: str = ''
    lyrics: str = ''
    artwork: bytes | None = None
    artwork_mime: str = ''

    def is_empty(self) -> bool:
        """Return ``True`` if no metadata tags or cover artwork are populated."""
        return not any((
            self.title,
            self.artist,
            self.album,
            self.album_artist,
            self.track_number,
            self.disc_number,
            self.year,
            self.release_date,
            self.genre,
            self.composer,
            self.lyrics,
            self.artwork,
        ))


def _pack_box(box_type: bytes, payload: bytes) -> bytes:
    if len(box_type) != 4:
        raise MediaError('box type must be 4 bytes', box=repr(box_type))
    total = 8 + len(payload)
    if total <= 0xFFFFFFFF:
        return total.to_bytes(4, 'big') + box_type + payload
    return (1).to_bytes(4, 'big') + box_type + (16 + len(payload)).to_bytes(8, 'big') + payload


def _iter_raw_boxes(data: bytes | bytearray | memoryview, start: int = 0, end: int | None = None):
    """Yield (box_type_bytes, start, payload_start, end) handling 32-bit, 64-bit, and EOF boxes."""
    limit = len(data) if end is None else end
    offset = start
    while offset + 8 <= limit:
        size = int.from_bytes(data[offset:offset + 4], 'big')
        box_type = bytes(data[offset + 4:offset + 8])
        header = 8
        if size == 1:
            if offset + 16 > limit:
                raise MediaError('truncated extended box header', box=box_type.decode('latin-1'), offset=offset)
            size = int.from_bytes(data[offset + 8:offset + 16], 'big')
            header = 16
        elif size == 0:
            size = limit - offset
        if size < header or offset + size > limit:
            raise MediaError('malformed box', box=box_type.decode('latin-1'), offset=offset, size=size)
        yield box_type, offset, offset + header, offset + size
        offset += size


def detect_image_type(data: bytes, mime: str = '') -> int | None:
    """Return MP4 covr data-type indicator (13=JPEG, 14=PNG) or None."""
    if not data:
        return None
    if data.startswith(b'\xff\xd8\xff'):
        return IMAGE_TYPE_JPEG
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        return IMAGE_TYPE_PNG
    lower = (mime or '').lower()
    if 'png' in lower:
        return IMAGE_TYPE_PNG
    if 'jpeg' in lower or 'jpg' in lower:
        return IMAGE_TYPE_JPEG
    return None


def _build_data_atom(data_type: int, value: bytes) -> bytes:
    payload = data_type.to_bytes(4, 'big') + (0).to_bytes(4, 'big') + value
    return _pack_box(b'data', payload)


def build_ilst_box(metadata: TrackMetadata) -> bytes:
    """Build an iTunes-compatible MP4 ilst box from TrackMetadata."""
    items: list[bytes] = []
    date_value = (metadata.release_date or metadata.year or '').strip()
    text_fields = (
        (b'\xa9nam', metadata.title),
        (b'\xa9ART', metadata.artist),
        (b'\xa9alb', metadata.album),
        (b'aART', metadata.album_artist),
        (b'\xa9day', date_value),
        (b'\xa9gen', metadata.genre),
        (b'\xa9wrt', metadata.composer),
        (b'\xa9lyr', metadata.lyrics),
    )
    for atom, raw_value in text_fields:
        text = (raw_value or '').strip() if atom != b'\xa9lyr' else (raw_value or '').strip('\r\n')
        if text:
            items.append(_pack_box(atom, _build_data_atom(1, text.encode('utf-8'))))

    if metadata.track_number is not None and metadata.track_number > 0:
        track_num = max(0, min(65535, int(metadata.track_number)))
        track_tot = max(0, min(65535, int(metadata.track_total or 0)))
        items.append(_pack_box(b'trkn', _build_data_atom(0, struct.pack('>HHHH', 0, track_num, track_tot, 0))))

    if metadata.disc_number is not None and metadata.disc_number > 0:
        disc_num = max(0, min(65535, int(metadata.disc_number)))
        disc_tot = max(0, min(65535, int(metadata.disc_total or 0)))
        items.append(_pack_box(b'disk', _build_data_atom(0, struct.pack('>HHH', 0, disc_num, disc_tot))))

    if metadata.artwork:
        img_type = detect_image_type(metadata.artwork, metadata.artwork_mime)
        if img_type is not None:
            items.append(_pack_box(b'covr', _build_data_atom(img_type, bytes(metadata.artwork))))

    return _pack_box(b'ilst', b''.join(items))


def build_meta_box(metadata: TrackMetadata) -> bytes:
    """Build a QuickTime/MP4 meta FullBox containing hdlr(mdir/appl) + ilst."""
    hdlr_payload = (
        b'\x00\x00\x00\x00'
        + b'\x00\x00\x00\x00'
        + b'mdir'
        + b'appl'
        + b'\x00\x00\x00\x00\x00\x00\x00\x00'
        + b'\x00'
    )
    hdlr = _pack_box(b'hdlr', hdlr_payload)
    ilst = build_ilst_box(metadata)
    return _pack_box(b'meta', b'\x00\x00\x00\x00' + hdlr + ilst)


def upsert_moov_metadata(moov_bytes: bytes, metadata: TrackMetadata) -> bytes:
    """Insert or replace udta/meta/ilst inside a moov box."""
    if metadata.is_empty():
        return moov_bytes
    top = list(_iter_raw_boxes(moov_bytes))
    if len(top) != 1 or top[0][0] != b'moov':
        raise MediaError('expected a single moov box')
    _, _, payload_start, end = top[0]
    meta_box = build_meta_box(metadata)
    children: list[bytes] = []
    found_udta = False
    for child_type, c_start, c_payload, c_end in _iter_raw_boxes(moov_bytes, payload_start, end):
        if child_type == b'udta' and not found_udta:
            found_udta = True
            udta_children: list[bytes] = []
            try:
                for u_type, u_start, _u_payload, u_end in _iter_raw_boxes(moov_bytes, c_payload, c_end):
                    if u_type != b'meta':
                        udta_children.append(moov_bytes[u_start:u_end])
            except MediaError:
                pass
            udta_children.append(meta_box)
            children.append(_pack_box(b'udta', b''.join(udta_children)))
        else:
            children.append(moov_bytes[c_start:c_end])
    if not found_udta:
        children.append(_pack_box(b'udta', meta_box))
    return _pack_box(b'moov', b''.join(children))


def is_faststart_boxes(box_types: list[bytes] | tuple[bytes, ...]) -> bool:
    """Return True when moov appears before every mdat and moof box."""
    moov_indices = [i for i, kind in enumerate(box_types) if kind == b'moov']
    if not moov_indices:
        return False
    media_indices = [i for i, kind in enumerate(box_types) if kind in (b'mdat', b'moof')]
    if not media_indices:
        return True
    return max(moov_indices) < min(media_indices)


def list_top_level_boxes(source: bytes | bytearray | Path | str) -> list[tuple[str, int, int]]:
    """Return [(box_type, start, size), ...] for all top-level boxes in bytes or file."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        return [(bt.decode('latin-1'), start, end - start) for bt, start, _, end in _iter_raw_boxes(source)]
    path = Path(source)
    file_size = path.stat().st_size
    boxes: list[tuple[str, int, int]] = []
    offset = 0
    with path.open('rb') as handle:
        while offset + 8 <= file_size:
            handle.seek(offset)
            hdr = handle.read(8)
            if len(hdr) < 8:
                break
            size = int.from_bytes(hdr[:4], 'big')
            box_type = hdr[4:8].decode('latin-1')
            header = 8
            if size == 1:
                ext = handle.read(8)
                if len(ext) < 8:
                    raise MediaError('truncated extended box header', box=box_type, offset=offset)
                size = int.from_bytes(ext, 'big')
                header = 16
            elif size == 0:
                size = file_size - offset
            if size < header or offset + size > file_size:
                raise MediaError('malformed box', box=box_type, offset=offset, size=size)
            boxes.append((box_type, offset, size))
            offset += size
    return boxes


def _translate_offset(old_offset: int, offset_map: list[tuple[int, int, int]]) -> int:
    for old_start, old_end, new_start in offset_map:
        if old_start <= old_offset < old_end:
            return new_start + (old_offset - old_start)
    if offset_map:
        old_start, old_end, new_start = offset_map[-1]
        if old_offset == old_end:
            return new_start + (old_end - old_start)
    return old_offset


def _patch_moov_chunk_offsets(box_bytes: bytes, offset_map: list[tuple[int, int, int]]) -> tuple[bytes, bool]:
    """Rewrite stco/co64 chunk offsets inside a moov box tree; upgrade stco->co64 on 32-bit overflow."""
    top = list(_iter_raw_boxes(box_bytes))
    if len(top) != 1:
        return box_bytes, False
    box_type, _, payload_start, end = top[0]
    if box_type == b'stco':
        payload = box_bytes[payload_start:end]
        if len(payload) < 8:
            return box_bytes, False
        count = int.from_bytes(payload[4:8], 'big')
        if 8 + count * 4 > len(payload):
            raise MediaError('truncated stco table', count=count)
        new_offsets = [
            _translate_offset(int.from_bytes(payload[8 + i * 4:12 + i * 4], 'big'), offset_map)
            for i in range(count)
        ]
        if any(off > 0xFFFFFFFF for off in new_offsets):
            out = bytearray(payload[:8])
            for off in new_offsets:
                out += off.to_bytes(8, 'big')
            return _pack_box(b'co64', bytes(out)), True
        out = bytearray(payload[:8])
        for off in new_offsets:
            out += off.to_bytes(4, 'big')
        out += payload[8 + count * 4:]
        return _pack_box(b'stco', bytes(out)), False
    if box_type == b'co64':
        payload = box_bytes[payload_start:end]
        if len(payload) < 8:
            return box_bytes, False
        count = int.from_bytes(payload[4:8], 'big')
        if 8 + count * 8 > len(payload):
            raise MediaError('truncated co64 table', count=count)
        out = bytearray(payload[:8])
        for i in range(count):
            old_off = int.from_bytes(payload[8 + i * 8:16 + i * 8], 'big')
            out += _translate_offset(old_off, offset_map).to_bytes(8, 'big')
        out += payload[8 + count * 8:]
        return _pack_box(b'co64', bytes(out)), False
    if box_type not in _MOOV_OFFSET_CONTAINERS:
        return box_bytes, False
    changed = False
    resized = False
    children: list[bytes] = []
    for c_type, c_start, _c_payload, c_end in _iter_raw_boxes(box_bytes, payload_start, end):
        raw_child = box_bytes[c_start:c_end]
        if c_type in _MOOV_OFFSET_CONTAINERS or c_type in (b'stco', b'co64'):
            patched, child_resized = _patch_moov_chunk_offsets(raw_child, offset_map)
            if patched != raw_child:
                changed = True
            if child_resized:
                resized = True
            children.append(patched)
        else:
            children.append(raw_child)
    if not changed:
        return box_bytes, False
    return _pack_box(box_type, b''.join(children)), resized


def patch_moof_base_offsets(moof_bytes: bytes, offset_map: list[tuple[int, int, int]]) -> bytes:
    """Update absolute base_data_offset values in moof/traf/tfhd boxes if present."""
    data = bytearray(moof_bytes)
    top = list(_iter_raw_boxes(data))
    if len(top) != 1 or top[0][0] != b'moof':
        return moof_bytes
    _, _, moof_payload, moof_end = top[0]
    for c_type, _c_start, c_payload, c_end in _iter_raw_boxes(data, moof_payload, moof_end):
        if c_type != b'traf':
            continue
        for t_type, _t_start, t_payload, t_end in _iter_raw_boxes(data, c_payload, c_end):
            if t_type != b'tfhd':
                continue
            if t_end - t_payload < 16:
                continue
            flags = int.from_bytes(data[t_payload + 1:t_payload + 4], 'big')
            if flags & 0x000001:
                old_off = int.from_bytes(data[t_payload + 8:t_payload + 16], 'big')
                new_off = _translate_offset(old_off, offset_map)
                data[t_payload + 8:t_payload + 16] = new_off.to_bytes(8, 'big')
    return bytes(data)


def patch_mfra_offsets(mfra_bytes: bytes, offset_map: list[tuple[int, int, int]]) -> bytes:
    """Update moof_offset fields in mfra/tfra boxes when present."""
    data = bytearray(mfra_bytes)
    top = list(_iter_raw_boxes(data))
    if len(top) != 1 or top[0][0] != b'mfra':
        return mfra_bytes
    _, _, mfra_payload, mfra_end = top[0]
    for c_type, _c_start, c_payload, c_end in _iter_raw_boxes(data, mfra_payload, mfra_end):
        if c_type != b'tfra':
            continue
        if c_end - c_payload < 16:
            continue
        version = data[c_payload]
        sizes_word = int.from_bytes(data[c_payload + 8:c_payload + 12], 'big')
        traf_sz = ((sizes_word >> 4) & 0x3) + 1
        trun_sz = ((sizes_word >> 2) & 0x3) + 1
        sample_sz = (sizes_word & 0x3) + 1
        entry_count = int.from_bytes(data[c_payload + 12:c_payload + 16], 'big')
        pos = c_payload + 16
        field_width = 8 if version == 1 else 4
        tail_width = traf_sz + trun_sz + sample_sz
        for _ in range(entry_count):
            if pos + field_width * 2 + tail_width > c_end:
                break
            off_pos = pos + field_width
            old_off = int.from_bytes(data[off_pos:off_pos + field_width], 'big')
            new_off = _translate_offset(old_off, offset_map)
            if field_width == 4 and new_off > 0xFFFFFFFF:
                break
            data[off_pos:off_pos + field_width] = new_off.to_bytes(field_width, 'big')
            pos += field_width * 2 + tail_width
    return bytes(data)

CLASSIC_VIDEO_OFFSET = 16
CLASSIC_VIDEO_STRIDE = 512
CLASSIC_VIDEO_CHUNK = 32
CLASSIC_TRACK_HANDLERS: dict[str, bytes] = {'audio': b'soun', 'video': b'vide', 'subtitle': b'clcp'}


def _find_raw_box(data: bytes | bytearray | memoryview, start: int, end: int, target: bytes) -> tuple[int, int, int] | None:
    for b_type, b_start, b_payload, b_end in _iter_raw_boxes(data, start, end):
        if b_type == target:
            return (b_start, b_payload, b_end)
    return None


def _classic_track_stbl(data: bytes | bytearray | memoryview, trak_payload: int, trak_end: int) -> tuple[bytes, tuple[int, int, int]] | None:
    mdia = _find_raw_box(data, trak_payload, trak_end, b'mdia')
    if mdia is None:
        return None
    hdlr = _find_raw_box(data, mdia[1], mdia[2], b'hdlr')
    if hdlr is None or hdlr[1] + 12 > hdlr[2]:
        return None
    handler = bytes(data[hdlr[1] + 8 : hdlr[1] + 12])
    minf = _find_raw_box(data, mdia[1], mdia[2], b'minf')
    if minf is None:
        return None
    stbl = _find_raw_box(data, minf[1], minf[2], b'stbl')
    if stbl is None:
        return None
    return handler, stbl


def list_classic_track_handlers(data: bytes | bytearray | memoryview) -> list[bytes]:
    """List 4CC media handler types (e.g. ``b'vide'``, ``b'soun'``, ``b'clcp'``) in a non-fragmented MP4."""
    moov = _find_raw_box(data, 0, len(data), b'moov')
    if moov is None:
        raise MediaError('no moov box in classic media container')
    handlers: list[bytes] = []
    for b_type, _s, b_payload, b_end in _iter_raw_boxes(data, moov[1], moov[2]):
        if b_type != b'trak':
            continue
        info = _classic_track_stbl(data, b_payload, b_end)
        if info is not None:
            handlers.append(info[0])
    return handlers


def list_classic_track_samples(data: bytes | bytearray | memoryview, handler: bytes) -> list[tuple[int, int]]:
    """Extract ``(file_offset, byte_size)`` sample entries for one track handler from ``moov/stbl``."""
    moov = _find_raw_box(data, 0, len(data), b'moov')
    if moov is None:
        raise MediaError('no moov box in classic media container')
    for b_type, _s, b_payload, b_end in _iter_raw_boxes(data, moov[1], moov[2]):
        if b_type != b'trak':
            continue
        info = _classic_track_stbl(data, b_payload, b_end)
        if info is None:
            continue
        hd, stbl = info
        if hd != handler:
            continue
        stsz = _find_raw_box(data, stbl[1], stbl[2], b'stsz')
        stsc = _find_raw_box(data, stbl[1], stbl[2], b'stsc')
        stco = _find_raw_box(data, stbl[1], stbl[2], b'stco')
        co64 = _find_raw_box(data, stbl[1], stbl[2], b'co64')
        if not (stsz and stsc and (stco or co64)):
            continue
        sample_size, sample_count = struct.unpack_from('>II', data, stsz[1] + 4)
        if sample_size:
            sizes = [sample_size] * sample_count
        else:
            sizes = list(struct.unpack_from(f'>{sample_count}I', data, stsz[1] + 12))
        if stco is not None:
            chunk_count = struct.unpack_from('>I', data, stco[1] + 4)[0]
            chunks = list(struct.unpack_from(f'>{chunk_count}I', data, stco[1] + 8))
        else:
            assert co64 is not None
            chunk_count = struct.unpack_from('>I', data, co64[1] + 4)[0]
            chunks = list(struct.unpack_from(f'>{chunk_count}Q', data, co64[1] + 8))
        stsc_count = struct.unpack_from('>I', data, stsc[1] + 4)[0]
        if stsc_count <= 0:
            return []
        entries = [struct.unpack_from('>III', data, stsc[1] + 8 + 12 * i) for i in range(stsc_count)]
        samples: list[tuple[int, int]] = []
        sample_idx = 0
        ent_idx = 0
        for chunk_idx, chunk_off in enumerate(chunks):
            chunk_num = chunk_idx + 1
            while ent_idx + 1 < len(entries) and chunk_num >= entries[ent_idx + 1][0]:
                ent_idx += 1
            spc = entries[ent_idx][1]
            off = chunk_off
            for _ in range(spc):
                if sample_idx >= sample_count:
                    break
                sz = sizes[sample_idx]
                samples.append((off, sz))
                off += sz
                sample_idx += 1
        return samples
    return []


def decrypt_classic_audio_samples(buf: bytearray, samples: list[tuple[int, int]], key: bytes, iv: bytes) -> int:
    """Decrypt Classic full-sample AES-128-CBC audio or subtitle samples in place."""
    decrypted = 0
    total_len = len(buf)
    for off, size in samples:
        if off < 0 or off + size > total_len:
            raise MediaError('classic sample offset out of container bounds', offset=off, size=size)
        nblk = (size // BLOCK) * BLOCK
        if nblk <= 0:
            continue
        buf[off : off + nblk] = cbc_decrypt(key, iv, bytes(buf[off : off + nblk]))
        decrypted += 1
    return decrypted


def decrypt_classic_video_samples(buf: bytearray, samples: list[tuple[int, int]], key: bytes, iv: bytes) -> int:
    """Decrypt Classic video samples in place (offset 16, stride 512, 32-byte continuous CBC chunks)."""
    decrypted = 0
    total_len = len(buf)
    for off, size in samples:
        if off < 0 or off + size > total_len:
            raise MediaError('classic video sample offset out of container bounds', offset=off, size=size)
        chunks: list[tuple[int, int]] = []
        pos = CLASSIC_VIDEO_OFFSET
        while pos < size:
            nblk = (min(CLASSIC_VIDEO_CHUNK, size - pos) // BLOCK) * BLOCK
            if nblk > 0:
                chunks.append((pos, nblk))
            pos += CLASSIC_VIDEO_STRIDE
        if not chunks:
            continue
        ciphertext = b''.join(bytes(buf[off + p : off + p + n]) for p, n in chunks)
        plaintext = cbc_decrypt(key, iv, ciphertext)
        cursor = 0
        for p, n in chunks:
            buf[off + p : off + p + n] = plaintext[cursor : cursor + n]
            cursor += n
        decrypted += 1
    return decrypted


def patch_classic_codec_boxes(buf: bytearray) -> dict[str, int]:
    """Patch Classic encrypted codec sample entries (``drms``/``drmi``) and ``sinf`` boxes inside ``moov``."""
    counts = {'mp4a': 0, 'avc1': 0, 'free': 0}
    moov = _find_raw_box(buf, 0, len(buf), b'moov')
    if moov is None:
        return counts
    moov_end = moov[2]
    replacements = ((b'drms', b'mp4a'), (b'drmi', b'avc1'), (b'sinf', b'free'))
    for old_tag, new_tag in replacements:
        key_name = new_tag.decode('ascii')
        start = moov[1]
        while start < moov_end:
            idx = buf.find(old_tag, start, moov_end)
            if idx < 4:
                break
            start = idx + 4
            box_size = int.from_bytes(buf[idx - 4 : idx], 'big')
            if box_size < 8 or idx - 4 + box_size > moov_end:
                continue
            buf[idx : idx + 4] = new_tag
            counts[key_name] += 1
    return counts


@runtime_checkable
class _KeyMaterial(Protocol):
    key: bytes
    iv: bytes


def decrypt_classic_mp4(
    data: bytes | bytearray,
    keys_by_track: Mapping[str, tuple[bytes, bytes] | _KeyMaterial],
    *,
    patch_boxes: bool = True,
) -> tuple[bytes, dict]:
    """Decrypt a non-fragmented Classic MP4/M4V/M4P container across audio, video, and subtitle tracks."""
    buf = bytearray(data)
    present_handlers = set(list_classic_track_handlers(buf))
    tracks_decrypted: dict[str, int] = {}
    for track_name, handler in CLASSIC_TRACK_HANDLERS.items():
        if handler not in present_handlers:
            continue
        material = keys_by_track.get(track_name)
        if material is None:
            continue
        if isinstance(material, _KeyMaterial):
            key, iv = material.key, material.iv
        else:
            key, iv = material
        samples = list_classic_track_samples(buf, handler)
        if not samples:
            tracks_decrypted[track_name] = 0
            continue
        if track_name == 'video':
            tracks_decrypted[track_name] = decrypt_classic_video_samples(buf, samples, key, iv)
        else:
            tracks_decrypted[track_name] = decrypt_classic_audio_samples(buf, samples, key, iv)
    if not tracks_decrypted:
        raise MediaError(
            'no matching encrypted tracks decrypted in classic container',
            handlers=[h.decode('latin-1', 'replace') for h in sorted(present_handlers)],
            provided=sorted(keys_by_track.keys()),
        )
    patched = patch_classic_codec_boxes(buf) if patch_boxes else {'mp4a': 0, 'avc1': 0, 'free': 0}
    stats = {
        'tracks_decrypted': tracks_decrypted,
        'boxes_patched': patched,
        'total_bytes': len(buf),
    }
    return bytes(buf), stats
