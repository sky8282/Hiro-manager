"""Fragmented MP4 decryption pipeline, streaming file writer, and HLS media acquisition."""

from __future__ import annotations

import contextlib
import contextvars
import errno
import os
import subprocess
import tempfile
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from pathlib import Path
from urllib.parse import urljoin

from . import m3u8 as playlist_mod
from .errors import ConfigError, MediaError, NetError, PlaylistError
from .log import format_bytes, get_logger, sanitize_url
from .media import (
    FASTSTART_HEAD_TYPES,
    TrackMetadata,
    _patch_moov_chunk_offsets,
    decrypt_classic_mp4,
    decrypt_fragment,
    is_faststart_boxes,
    iter_boxes,
    list_top_level_boxes,
    parse_tenc_entries,
    patch_mfra_offsets,
    patch_moof_base_offsets,
    strip_protection,
    upsert_moov_metadata,
)

_log = get_logger('media')
_STREAM_TOTAL_SEGMENTS: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    'hiro_stream_total_segments',
    default=None,
)


@contextlib.contextmanager
def segment_progress_context(total_segments: int | None):
    """Provide total segment count to write_plaintext_stream without changing caller signatures."""
    token = _STREAM_TOTAL_SEGMENTS.set(total_segments)
    try:
        yield
    finally:
        _STREAM_TOTAL_SEGMENTS.reset(token)

def parse_segment_fragments(segment: bytes) -> list[tuple[bytes, int, bytes]]:
    """Extract all sequential ``(moof_bytes, mdat_payload_offset, mdat_bytes)`` pairs from an fMP4 segment."""
    boxes = list(iter_boxes(segment))
    fragments: list[tuple[bytes, int, bytes]] = []
    pending_moof: bytes | None = None
    for box in boxes:
        if box.type == 'moof':
            pending_moof = segment[box.start:box.end]
        elif box.type == 'mdat' and pending_moof is not None:
            mdat_offset = box.payload_start
            mdat_size = box.end - box.payload_start
            fragments.append((pending_moof, mdat_offset, segment[mdat_offset:mdat_offset + mdat_size]))
            pending_moof = None
    if not fragments:
        raise MediaError('segment needs both moof and mdat')
    return fragments


def parse_segment(segment: bytes):
    """Extract ``(moof_bytes, mdat_payload_offset, mdat_bytes)`` from one fMP4 media segment."""
    return parse_segment_fragments(segment)[-1]


def decrypt_segment(segment: bytes, key: bytes, tenc: dict, iv: bytes | None = None) -> bytes:
    """Decrypt all ``(moof, mdat)`` fragments in one fMP4 media segment and return plaintext bytes."""
    fragments = parse_segment_fragments(segment)
    out = bytearray(segment)
    for moof, offset, mdat in fragments:
        plain = decrypt_fragment(moof, mdat, key=key, tenc=tenc, iv=iv)
        out[offset:offset + len(mdat)] = plain
    return bytes(out)


def _require_tenc_entries(init: bytes) -> dict:
    entries = parse_tenc_entries(init)
    if not entries:
        raise MediaError('no tenc box under stsd')
    if not any(entry.get('is_protected') for entry in entries.values()):
        raise MediaError('init segment does not declare protected samples')
    return entries


def part_path_for(path) -> Path:
    """Return the temporary .part path co-located with the target output file."""
    target = Path(path)
    return target.with_name(target.name + '.part')


def _refuse_overwrite(target: Path) -> MediaError:
    return MediaError(
        'output file already exists; refusing to overwrite '
        '(remove the existing file, choose another output path, or pass overwrite=True)',
        path=str(target),
    )


def _check_output_target(target: Path, *, overwrite: bool) -> None:
    if target.is_dir():
        raise MediaError('output path is a directory', path=str(target))
    if not overwrite and (target.exists() or target.is_symlink()):
        raise _refuse_overwrite(target)


def _cleanup_part(part: Path) -> None:
    try:
        part.unlink()
    except OSError:
        pass


def _commit_part(part: Path, target: Path, *, overwrite: bool) -> None:
    if overwrite:
        os.replace(part, target)
        return
    if target.exists() or target.is_symlink():
        raise _refuse_overwrite(target)
    if os.name == 'nt':
        try:
            os.rename(part, target)
            return
        except FileExistsError as exc:
            raise _refuse_overwrite(target) from exc
    try:
        os.link(part, target)
    except FileExistsError as exc:
        raise _refuse_overwrite(target) from exc
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.EXDEV, errno.EMLINK):
            raise
        if target.exists() or target.is_symlink():
            raise _refuse_overwrite(target) from exc
        os.replace(part, target)
        return
    _cleanup_part(part)


_STREAM_COPY_CHUNK = 1024 * 1024


def finalize_m4a_file(
    path,
    *,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
) -> Path:
    """Stream-remux an MP4/M4A file in place with faststart (moov first) and/or metadata tags."""
    target = Path(path)
    top = list_top_level_boxes(target)
    if not top:
        return target
    moov_indices = [idx for idx, entry in enumerate(top) if entry[0] == 'moov']
    if not moov_indices:
        return target
    has_meta = metadata is not None and not metadata.is_empty()
    already_faststart = is_faststart_boxes([entry[0].encode('latin-1') for entry in top])
    if not has_meta and (not faststart or already_faststart):
        return target

    moov_idx = moov_indices[0]
    _, moov_start, moov_size = top[moov_idx]
    with target.open('rb') as src:
        src.seek(moov_start)
        new_moov = src.read(moov_size)
    if has_meta and metadata is not None:
        new_moov = upsert_moov_metadata(new_moov, metadata)

    if faststart:
        head = [
            i for i, e in enumerate(top)
            if e[0].encode('latin-1') in FASTSTART_HEAD_TYPES and i != moov_idx
        ]
        tail = [i for i in range(len(top)) if i != moov_idx and i not in head]
        order = head + [moov_idx] + tail
    else:
        order = list(range(len(top)))

    def _build_offset_map(moov_len: int) -> list[tuple[int, int, int]]:
        cursor = 0
        mapping: list[tuple[int, int, int]] = []
        for idx in order:
            _bt, b_start, b_size = top[idx]
            b_len = moov_len if idx == moov_idx else b_size
            mapping.append((b_start, b_start + b_size, cursor))
            cursor += b_len
        return mapping

    offset_map = _build_offset_map(len(new_moov))
    patched_moov, resized = _patch_moov_chunk_offsets(new_moov, offset_map)
    if resized:
        offset_map = _build_offset_map(len(patched_moov))
        patched_moov, _ = _patch_moov_chunk_offsets(patched_moov, offset_map)

    tmp = target.with_name(target.name + '.mux.part')
    try:
        with target.open('rb') as src, tmp.open('wb') as dst:
            for idx in order:
                if idx == moov_idx:
                    dst.write(patched_moov)
                    continue
                b_type, b_start, b_size = top[idx]
                src.seek(b_start)
                if b_type in ('moof', 'mfra'):
                    raw = src.read(b_size)
                    if b_type == 'moof':
                        raw = patch_moof_base_offsets(raw, offset_map)
                    else:
                        raw = patch_mfra_offsets(raw, offset_map)
                    dst.write(raw)
                else:
                    remaining = b_size
                    while remaining > 0:
                        chunk = src.read(min(_STREAM_COPY_CHUNK, remaining))
                        if not chunk:
                            raise MediaError('unexpected EOF while remuxing box', box=b_type)
                        dst.write(chunk)
                        remaining -= len(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp, target)
    except BaseException:
        _cleanup_part(tmp)
        raise
    return target


def write_plaintext_stream(
    path,
    init: bytes,
    segments,
    key: bytes,
    iv: bytes | None = None,
    *,
    strip: bool = True,
    segment_keys=None,
    total_segments: int | None = None,
    overwrite: bool = False,
    keep_part_on_error: bool = False,
    metadata: TrackMetadata | None = None,
    faststart: bool = False,
) -> Path:
    """Stream-decrypt media segments to disk with optional key rotation and M4A finalization."""
    # Same output as write_plaintext, but one segment is held in memory at a time,
    # which matters for full-length lossless tracks. When segment_keys is given,
    # it yields one (key, iv) pair per segment for playlists with key rotation.
    target = Path(path)
    _check_output_target(target, overwrite=overwrite)
    tencs = _require_tenc_entries(init)
    target.parent.mkdir(parents=True, exist_ok=True)
    part = part_path_for(target)
    key_iter = iter(segment_keys) if segment_keys is not None else None
    total = total_segments if total_segments is not None else _STREAM_TOTAL_SEGMENTS.get()
    if total is None and hasattr(segments, '__len__'):
        try:
            total = len(segments)
        except TypeError:
            total = None
    step = max(1, (total + 3) // 4) if (total is not None and total > 0) else 5
    init_out = strip_protection(init) if strip else init
    written_bytes = len(init_out)
    count = 0
    last_logged = 0
    try:
        with part.open('wb') as handle:
            handle.write(init_out)
            handle.flush()
            for segment in segments:
                count += 1
                if key_iter is not None:
                    seg_key, seg_iv = next(key_iter)
                else:
                    seg_key, seg_iv = key, iv
                plain = decrypt_segment(segment, seg_key, tencs, seg_iv)
                handle.write(plain)
                handle.flush()
                written_bytes += len(plain)
                if total is not None and total > 0:
                    if count % step == 0 or count == total:
                        pct = min(100, int(round(count * 100.0 / total)))
                        _log.info('segments: %d/%d (%d%%, %s)', count, total, pct, format_bytes(written_bytes))
                        last_logged = count
                elif count % step == 0:
                    _log.info('segments: %d downloaded/decrypted (%s)', count, format_bytes(written_bytes))
                    last_logged = count
            handle.flush()
            os.fsync(handle.fileno())
        if faststart or (metadata is not None and not metadata.is_empty()):
            finalize_m4a_file(part, metadata=metadata, faststart=faststart)
        _commit_part(part, target, overwrite=overwrite)
    except BaseException:
        if not keep_part_on_error:
            _cleanup_part(part)
        raise
    if count > 0 and count != last_logged:
        if total is not None and total > 0:
            pct = min(100, int(round(count * 100.0 / total)))
            _log.info('segments: %d/%d (%d%%, %s)', count, total, pct, format_bytes(written_bytes))
        else:
            _log.info('segments: %d downloaded/decrypted (%s)', count, format_bytes(written_bytes))
    return target


DEFAULT_CONCURRENCY = 4
MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 8
DEFAULT_SEGMENT_RETRIES = 2
DEFAULT_SEGMENT_BACKOFF = 0.5
RETRYABLE_SEGMENT_STATUSES = frozenset({408, 429, 500, 502, 503, 504})


def validate_concurrency(value: int) -> int:
    """Validate segment download concurrency (1..8)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(
            f'concurrency must be an integer between {MIN_CONCURRENCY} and {MAX_CONCURRENCY}',
            concurrency=value,
        )
    if value < MIN_CONCURRENCY or value > MAX_CONCURRENCY:
        raise ConfigError(
            f'concurrency must be between {MIN_CONCURRENCY} and {MAX_CONCURRENCY}',
            concurrency=value,
        )
    return value


def _is_ssl_error_text(error: BaseException) -> bool:
    text = str(error).lower()
    return (
        'certificate_verify_failed' in text
        or 'certificate verify failed' in text
        or 'unable to get local issuer certificate' in text
        or 'self-signed certificate' in text
        or 'self signed certificate' in text
        or 'ssl:' in text
    )


def _fetch_range_with_retry(
    http,
    url: str,
    headers: dict | None,
    byte_range: tuple[int, int] | None = None,
    *,
    label: str = 'segment',
    retries: int = DEFAULT_SEGMENT_RETRIES,
    backoff_base: float = DEFAULT_SEGMENT_BACKOFF,
    sleep_fn=time.sleep,
) -> bytes:
    """Fetch an idempotent GET/Range media resource with bounded retry on transient failures."""
    req_headers = dict(headers or {})
    if byte_range is not None:
        start, length = byte_range
        req_headers['Range'] = 'bytes=%d-%d' % (start, start + length - 1)
    max_retries = max(0, int(retries))
    attempt = 0
    while True:
        try:
            response = http(url, b'', req_headers, 'GET')
        except (NetError, OSError) as exc:
            if attempt < max_retries and not _is_ssl_error_text(exc):
                delay = float(backoff_base) * (2 ** attempt)
                attempt += 1
                _log.debug(
                    'segment retry %d/%d after %.2fs for %s %s (%s)',
                    attempt,
                    max_retries,
                    delay,
                    label,
                    sanitize_url(url),
                    type(exc).__name__,
                )
                if delay > 0:
                    sleep_fn(delay)
                continue
            raise
        status = int(getattr(response, 'status', 0) or 0)
        if status in (200, 206):
            return response.body
        if status in RETRYABLE_SEGMENT_STATUSES and attempt < max_retries:
            delay = float(backoff_base) * (2 ** attempt)
            attempt += 1
            _log.debug(
                'segment retry %d/%d after %.2fs for %s %s (HTTP %d)',
                attempt,
                max_retries,
                delay,
                label,
                sanitize_url(url),
                status,
            )
            if delay > 0:
                sleep_fn(delay)
            continue
        raise PlaylistError(f'{label} HTTP {status}', status=status)


def iter_segments_concurrent(
    parts,
    fetch_part,
    *,
    concurrency: int = DEFAULT_CONCURRENCY,
):
    """Fetch segments concurrently via ThreadPoolExecutor and yield bodies strictly in part index order."""
    workers = validate_concurrency(concurrency)
    items = list(parts)
    total = len(items)
    if total == 0:
        return
    if workers == 1 or total == 1:
        for idx, part in enumerate(items):
            yield fetch_part(idx, part)
        return

    max_workers = min(workers, total)
    max_window = max(max_workers * 2, max_workers)
    pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix='hiro-seg')
    in_flight: dict[Future, int] = {}
    ready: dict[int, bytes] = {}
    next_submit = 0
    next_emit = 0
    failed = False
    try:
        while next_emit < total:
            while (
                next_submit < total
                and len(in_flight) < max_workers
                and (next_submit - next_emit) < max_window
            ):
                idx = next_submit
                fut = pool.submit(fetch_part, idx, items[idx])
                in_flight[fut] = idx
                next_submit += 1
            done, _ = wait(in_flight, return_when=FIRST_COMPLETED)
            for fut in done:
                idx = in_flight.pop(fut)
                ready[idx] = fut.result()
            while next_emit in ready:
                yield ready.pop(next_emit)
                next_emit += 1
    except BaseException:
        failed = True
        for fut in in_flight:
            fut.cancel()
        raise
    finally:
        pool.shutdown(wait=not failed, cancel_futures=failed)


def _join_media_url(base_url: str, uri: str) -> str:
    if uri.startswith(('http://', 'https://')):
        return uri
    return urljoin(base_url, uri)


def download_and_decrypt_segments(
    http,
    media,
    key: bytes,
    iv: bytes,
    base_url: str,
    out_path,
    headers: dict | None = None,
    *,
    keys_by_uri: dict | None = None,
    overwrite: bool = False,
    keep_part_on_error: bool = False,
    metadata: TrackMetadata | None = None,
    faststart: bool = False,
    concurrency: int = DEFAULT_CONCURRENCY,
    segment_retries: int = DEFAULT_SEGMENT_RETRIES,
    segment_backoff: float = DEFAULT_SEGMENT_BACKOFF,
    sleep_fn=time.sleep,
) -> Path:
    """Download HLS/fMP4 segments (optionally concurrently), decrypt in index order, and commit atomically."""
    workers = validate_concurrency(concurrency)
    target = Path(out_path)
    _check_output_target(target, overwrite=overwrite)

    init_bytes = b''
    if media.map_uri:
        map_range = playlist_mod.parse_range(media.map_range) if getattr(media, 'map_range', '') else None
        init_bytes = _fetch_range_with_retry(
            http,
            _join_media_url(base_url, media.map_uri),
            headers,
            map_range,
            label='init segment',
            retries=segment_retries,
            backoff_base=segment_backoff,
            sleep_fn=sleep_fn,
        )

    parts = getattr(media, 'parts', ()) or tuple(playlist_mod.MediaPart(uri=uri) for uri in media.segments)

    def _fetch_part(idx: int, part) -> bytes:
        byte_range = (part.offset, part.length) if getattr(part, 'ranged', False) else None
        return _fetch_range_with_retry(
            http,
            _join_media_url(base_url, part.uri),
            headers,
            byte_range,
            label=f'segment {idx}',
            retries=segment_retries,
            backoff_base=segment_backoff,
            sleep_fn=sleep_fn,
        )

    segment_keys = None
    if keys_by_uri:
        def _part_keys():
            for part in parts:
                uri = part.key.uri if getattr(part, 'key', None) else ''
                entry = keys_by_uri.get(uri)
                if entry is None:
                    yield key, iv
                elif hasattr(entry, 'key') and hasattr(entry, 'iv'):
                    yield entry.key, entry.iv
                else:
                    yield entry[0], entry[1]
        segment_keys = _part_keys()

    bodies = iter_segments_concurrent(parts, _fetch_part, concurrency=workers)
    return write_plaintext_stream(
        target,
        init_bytes,
        bodies,
        key,
        iv,
        segment_keys=segment_keys,
        total_segments=len(parts),
        overwrite=overwrite,
        keep_part_on_error=keep_part_on_error,
        metadata=metadata,
        faststart=faststart,
    )


CLASSIC_DOWNLOAD_CHUNK_BYTES = 8 * 1024 * 1024


def _download_classic_bytes(
    http,
    url: str,
    headers: dict | None,
    *,
    expected_size: int | None = None,
    retries: int = DEFAULT_SEGMENT_RETRIES,
    backoff_base: float = DEFAULT_SEGMENT_BACKOFF,
    sleep_fn=time.sleep,
) -> bytes:
    if expected_size is not None and expected_size > CLASSIC_DOWNLOAD_CHUNK_BYTES:
        first = _fetch_range_with_retry(
            http,
            url,
            headers,
            byte_range=(0, CLASSIC_DOWNLOAD_CHUNK_BYTES),
            label='classic chunk 1',
            retries=retries,
            backoff_base=backoff_base,
            sleep_fn=sleep_fn,
        )
        if len(first) >= expected_size:
            return first
        buf = bytearray(first)
        offset = len(buf)
        chunk_idx = 2
        last_log_t = time.monotonic()
        while offset < expected_size:
            length = min(CLASSIC_DOWNLOAD_CHUNK_BYTES, expected_size - offset)
            chunk = _fetch_range_with_retry(
                http,
                url,
                headers,
                byte_range=(offset, length),
                label=f'classic chunk {chunk_idx}',
                retries=retries,
                backoff_base=backoff_base,
                sleep_fn=sleep_fn,
            )
            if not chunk:
                break
            buf.extend(chunk)
            offset += len(chunk)
            chunk_idx += 1
            now = time.monotonic()
            if now - last_log_t >= 2.0 or offset >= expected_size:
                pct = min(100, int(offset * 100 / expected_size))
                _log.info('classic download: %s / %s (%d%%)', format_bytes(offset), format_bytes(expected_size), pct)
                last_log_t = now
        return bytes(buf)

    return _fetch_range_with_retry(
        http,
        url,
        headers,
        byte_range=None,
        label='classic asset',
        retries=retries,
        backoff_base=backoff_base,
        sleep_fn=sleep_fn,
    )


def download_and_decrypt_classic(
    http,
    asset,
    keys_by_track: dict,
    out_path,
    *,
    headers: dict | None = None,
    overwrite: bool = False,
    keep_part_on_error: bool = False,
    metadata: TrackMetadata | None = None,
    faststart: bool = True,
    verify_chunks: bool = True,
    patch_boxes: bool = True,
    retries: int = DEFAULT_SEGMENT_RETRIES,
    backoff_base: float = DEFAULT_SEGMENT_BACKOFF,
    sleep_fn=time.sleep,
) -> tuple[Path, dict]:
    """Download, verify, decrypt, and atomically commit a non-fragmented Classic MP4/M4V/M4P asset."""
    from .classic import verify_classic_chunks

    target = Path(out_path)
    _check_output_target(target, overwrite=overwrite)
    target.parent.mkdir(parents=True, exist_ok=True)
    part = part_path_for(target)
    try:
        raw = _download_classic_bytes(
            http,
            asset.url,
            headers,
            expected_size=getattr(asset, 'file_size', None),
            retries=retries,
            backoff_base=backoff_base,
            sleep_fn=sleep_fn,
        )
        chunk_report = None
        if verify_chunks:
            chunk_report = verify_classic_chunks(
                raw,
                getattr(asset, 'chunks', None),
                expected_md5=getattr(asset, 'md5', '') or '',
                expected_size=getattr(asset, 'file_size', None),
            )
            if not chunk_report['ok']:
                raise MediaError(
                    'classic asset integrity check failed: ' + '; '.join(chunk_report['errors']),
                    errors=chunk_report['errors'],
                )
        plaintext, dec_stats = decrypt_classic_mp4(raw, keys_by_track, patch_boxes=patch_boxes)
        part.write_bytes(plaintext)
        apply_meta = metadata is not None and not metadata.is_empty()
        if apply_meta or faststart:
            finalize_m4a_file(
                part,
                metadata=metadata if apply_meta else None,
                faststart=faststart,
            )
        _commit_part(part, target, overwrite=overwrite)
    except BaseException:
        if not keep_part_on_error:
            _cleanup_part(part)
        raise
    info = {
        'tracks_decrypted': dec_stats['tracks_decrypted'],
        'boxes_patched': dec_stats['boxes_patched'],
        'total_bytes': target.stat().st_size,
        'chunk_verification': chunk_report,
        'faststart': bool(faststart),
        'metadata_applied': bool(apply_meta),
    }
    return target, info


def mux_av_tracks(
    video_path,
    audio_path,
    out_path,
    *,
    overwrite: bool = False,
    faststart: bool = True,
    ffmpeg_bin: str = 'ffmpeg',
) -> Path:
    """Remux separate decrypted video and audio MP4 tracks into one container via ffmpeg stream copy."""
    target = Path(out_path)
    _check_output_target(target, overwrite=overwrite)
    target.parent.mkdir(parents=True, exist_ok=True)
    part = part_path_for(target)
    cmd = [
        ffmpeg_bin,
        '-y',
        '-v',
        'error',
        '-i',
        str(Path(video_path)),
        '-i',
        str(Path(audio_path)),
        '-map',
        '0:v:0',
        '-map',
        '1:a:0',
        '-c',
        'copy',
    ]
    if faststart:
        cmd.extend(['-movflags', '+faststart'])
    cmd.extend(['-f', 'mp4', str(part)])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        raise MediaError('ffmpeg is required to mux dual-track HLS media', binary=ffmpeg_bin) from exc
    if proc.returncode != 0:
        _cleanup_part(part)
        raise MediaError(
            'ffmpeg failed while muxing video and audio tracks',
            returncode=proc.returncode,
            stderr=(proc.stderr or '').strip()[:400],
        )
    try:
        _commit_part(part, target, overwrite=overwrite)
    except BaseException:
        _cleanup_part(part)
        raise
    return target


def download_and_decrypt_dual_hls(
    http,
    video_media,
    video_base_url: str,
    video_key: bytes,
    audio_media,
    audio_base_url: str,
    audio_key: bytes,
    out_path,
    *,
    video_iv: bytes | None = None,
    audio_iv: bytes | None = None,
    video_keys_by_uri: dict | None = None,
    audio_keys_by_uri: dict | None = None,
    headers: dict | None = None,
    overwrite: bool = False,
    faststart: bool = True,
    concurrency: int = DEFAULT_CONCURRENCY,
    segment_retries: int = DEFAULT_SEGMENT_RETRIES,
    segment_backoff: float = DEFAULT_SEGMENT_BACKOFF,
    ffmpeg_bin: str = 'ffmpeg',
    sleep_fn=time.sleep,
) -> tuple[Path, dict]:
    """Download and decrypt separate HLS video and audio tracks with cbcs, then mux into one MP4."""
    target = Path(out_path)
    _check_output_target(target, overwrite=overwrite)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='hiro_dual_hls_', dir=str(target.parent)) as tmp_dir:
        tmp_root = Path(tmp_dir)
        video_tmp = tmp_root / 'video.mp4'
        audio_tmp = tmp_root / 'audio.m4a'
        download_and_decrypt_segments(
            http,
            video_media,
            video_key,
            video_iv or b'',
            video_base_url,
            video_tmp,
            headers=headers,
            keys_by_uri=video_keys_by_uri,
            overwrite=True,
            faststart=False,
            concurrency=concurrency,
            segment_retries=segment_retries,
            segment_backoff=segment_backoff,
            sleep_fn=sleep_fn,
        )
        download_and_decrypt_segments(
            http,
            audio_media,
            audio_key,
            audio_iv or b'',
            audio_base_url,
            audio_tmp,
            headers=headers,
            keys_by_uri=audio_keys_by_uri,
            overwrite=True,
            faststart=False,
            concurrency=concurrency,
            segment_retries=segment_retries,
            segment_backoff=segment_backoff,
            sleep_fn=sleep_fn,
        )
        mux_av_tracks(
            video_tmp,
            audio_tmp,
            target,
            overwrite=overwrite,
            faststart=faststart,
            ffmpeg_bin=ffmpeg_bin,
        )
        video_bytes = video_tmp.stat().st_size
        audio_bytes = audio_tmp.stat().st_size
    info = {
        'video_segments': len(getattr(video_media, 'parts', ()) or getattr(video_media, 'segments', ())),
        'audio_segments': len(getattr(audio_media, 'parts', ()) or getattr(audio_media, 'segments', ())),
        'video_bytes': video_bytes,
        'audio_bytes': audio_bytes,
        'total_bytes': target.stat().st_size,
        'faststart': bool(faststart),
    }
    return target, info
