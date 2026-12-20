"""Command line interface: python -m hiro {run,radio,login,device,session,doctor}.

Subcommands
-----------
run       Resolve a media link, acquire the key, and decrypt.
radio     Record and decrypt a live-radio station over the Android native path.
login     Sign in to the account and store.
device    Manage device identities and ADI state directories.
session   Inspect or verify saved store session files.
doctor    Inspect local capabilities or probe remote endpoints.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from . import m3u8 as m3u8_mod
from .config import HiroConfig, apply_config_to_parser, extract_config_flag, load_config
from .alac_repair import (
    format_alac_broken_tag,
    repair_alac_file,
    scan_alac_file,
    write_alac_broken_tag,
)
from .device_cli import register_device_commands
from .errors import ConfigError, FpsError, HiroError, LinkError, PlaylistError, service_error_hint
from .live import (
    CatalogTrack,
    DEFAULT_ARTWORK_FORMAT,
    extract_dispatch_metadata,
    request_developer_token,
    request_master_playlist,
    request_media_user_token,
    validate_artwork_format,
)
from .log import emit_action_output, format_bytes, get_logger, print_json, redact_text, sanitize_url, setup_logging
from .media_pipeline import DEFAULT_CONCURRENCY, MAX_CONCURRENCY, MIN_CONCURRENCY, validate_concurrency
from .net import DEFAULT_RETRIES
from .radio import (
    DEFAULT_RADIO_DURATION,
    DEFAULT_RADIO_TRACK_LIMIT,
    validate_radio_duration,
    validate_radio_track_limit,
    validate_subtitles_mode,
)
from .runtime import (
    MediaOutputs,
    Runtime,
    _LoggingHttpProxy,
    _batch_naming_track,
    _dir_group_key,
    _is_collection_link,
    _is_directory_output,
    _merge_catalog_tracks,
    _quality_candidates,
    _track_filename,
    _track_output_dir,
    _summarize_station_prechecks,
    _unique_batch_target,
)
from .session import check_session_online, classify_session_failure, resolve_session_target, summarize_session_file
from .live import dispatch_classic_assets, dispatch_hls_playlist_url
from .subplayback import (
    dispatch_document,
    format_dispatch_failure,
    is_amd_clock_retryable,
    playlist_url as dispatch_playlist_url,
)
from .urls import (
    DEFAULT_APPLE_MASTER_TAG,
    DEFAULT_CLEAN_TAG,
    DEFAULT_DIR_TEMPLATE,
    DEFAULT_EXPLICIT_TAG,
    DEFAULT_NAME_TEMPLATE,
    DEFAULT_PLAYLIST_DIR_TEMPLATE,
    DEFAULT_PLAYLIST_NAME_TEMPLATE,
    SUPPORTED_QUALITIES,
    SUPPORTED_VIDEO_QUALITIES,
    StoreLink,
    format_dir_name,
    format_disc_dir_name,
    parse_link,
    parse_track_selection,
    read_batch_file,
    select_collection_stream_tags,
    select_tracks,
    stream_template_rank,
    stream_template_tags,
    validate_dir_template,
    validate_disc_dir_template,
    validate_name_template,
    validate_quality,
    validate_quality_priority,
    validate_template_tag,
    validate_video_quality,
)

DEFAULT_STATE = Path('state')
_log = get_logger('cli')


def _quality_arg(value: str) -> str:
    """argparse type adapter for --quality: accept tier aliases and audio-* group ids."""
    try:
        return validate_quality(value)
    except ConfigError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _artwork_format_arg(value: str) -> str:
    """argparse type adapter for --artwork-format: accept jpg, jpeg, or png."""
    try:
        return validate_artwork_format(value)
    except ConfigError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _template_tag_arg(option: str):
    """Build an argparse type adapter for template badge labels (--explicit-tag, etc.)."""
    def _parse(value: str) -> str:
        try:
            return validate_template_tag(value, option=option)
        except ConfigError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from exc
    return _parse



def _format_login_summary(result: dict[str, Any]) -> str:
    storefront = str(result.get("storefront") or "")
    session_path = str(result.get("session") or "")
    guid_shape = str(result.get("guid_shape") or "")
    if not guid_shape and session_path:
        target = Path(session_path).expanduser()
        if target.is_file():
            try:
                guid_shape = str((summarize_session_file(target).get("guid") or {}).get("shape") or "")
            except Exception:
                guid_shape = ""
    parts: list[str] = []
    if storefront:
        parts.append(f"storefront={storefront}")
    if guid_shape:
        parts.append(f"guid={guid_shape}")
    if session_path:
        parts.append(f"session={session_path}")
    return f"login: {' | '.join(parts)}" if parts else "login: ok"


def _format_run_summary(summary: dict[str, Any]) -> str:
    if summary.get("mode") == "batch":
        total = int(summary.get("total", 0) or 0)
        succ = int(summary.get("succeeded_count", 0) or 0)
        fail = int(summary.get("failed_count", 0) or 0)
        out_dir = str(summary.get("output_dir") or "")
        quality = str(summary.get("quality") or "")
        succ_items = [item for item in (summary.get("succeeded") or ()) if isinstance(item, dict)]
        failed_items = [item for item in (summary.get("failed") or ()) if isinstance(item, dict)]
        parts = [f"{succ}/{total} succeeded, {fail} failed"]
        if out_dir:
            parts.append(f"dir={out_dir}")
        if quality:
            parts.append(f"quality={quality}")
        total_bytes = sum(int(item.get("bytes", 0) or 0) for item in succ_items)
        if total_bytes > 0:
            parts.append(f"size={format_bytes(total_bytes)}")
        if succ_items:
            art_ok = sum(1 for item in succ_items if item.get("artwork_embedded") or item.get("artwork_sidecar"))
            lyr_ok = sum(1 for item in succ_items if item.get("lyrics_status") in ("embedded", "sidecar"))
            parts.append(f"artwork={art_ok}/{len(succ_items)}")
            parts.append(f"lyrics={lyr_ok}/{len(succ_items)}")
        collections = summary.get("collections") or [summary.get("collection")]
        covers = len({c["artwork_sidecar"] for c in collections if isinstance(c, dict) and c.get("artwork_sidecar")})
        if covers:
            parts.append(f"playlist_covers={covers}")
        lines = [f"run: {' | '.join(parts)}"]
        for item in failed_items[:5]:
            ident = item.get("title") or item.get("adam_id") or item.get("url") or "unknown"
            err = redact_text(str(item.get("error") or item.get("error_type") or "failed"))
            lines.append(f"  failed: {ident}: {err}")
        if len(failed_items) > 5:
            lines.append(f"  ... and {len(failed_items) - 5} more failed")
        return "\n".join(lines)

    if summary.get("mode") == "radio":
        if summary.get("station_type") == "tracks":
            total = int(summary.get("total", 0))
            ok = int(summary.get("succeeded_count", 0))
            failed_count = int(summary.get("failed_count", 0))
            out_dir = summary.get("output_dir") or ""
            station_name = str(summary.get("station_name") or "")
            station_id = str(summary.get("station_id") or "")
            parts = []
            if station_name and station_id:
                parts.append(f"{station_name} ({station_id})")
            elif station_id:
                parts.append(station_id)
            parts.append(f"{ok}/{total} tracks")
            if failed_count:
                parts.append(f"{failed_count} failed")
            if out_dir:
                parts.append(f"dir={out_dir}")
            lines = [f"radio: {' | '.join(parts)}"]
            raw_radio_failed = summary.get("failed")
            radio_failed: list[Any] = raw_radio_failed if isinstance(raw_radio_failed, list) else []
            for item in radio_failed[:5]:
                ident = item.get("title") or item.get("adam_id") or "unknown"
                err = redact_text(str(item.get("error") or item.get("error_type") or "failed"))
                lines.append(f"  failed: {ident}: {err}")
            if len(radio_failed) > 5:
                lines.append(f"  ... and {len(radio_failed) - 5} more failed")
            return "\n".join(lines)
        parts = []
        output = summary.get("output")
        if output:
            parts.append(str(output))
        num_bytes = summary.get("bytes")
        if num_bytes is not None:
            parts.append(format_bytes(int(num_bytes)))
        station_name = str(summary.get("station_name") or "")
        station_id = str(summary.get("station_id") or "")
        if station_name and station_id:
            parts.append(f"{station_name} ({station_id})")
        elif station_id:
            parts.append(station_id)
        rec_dur = summary.get("duration_recorded")
        segs = summary.get("segments_recorded")
        raw_keys = summary.get("key_uris")
        keys: list[Any] = raw_keys if isinstance(raw_keys, list) else []
        if rec_dur is not None:
            seg_txt = f"{segs} segs, " if segs is not None else ""
            parts.append(f"recorded={float(rec_dur):.1f}s ({seg_txt}{len(keys)} key(s))")
        variant = str(summary.get("variant") or "")
        if variant:
            parts.append(variant)
        return f"radio: {' | '.join(parts)}" if parts else "radio: ok"

    parts = []
    output = summary.get("output")
    if output:
        parts.append(str(output))
    num_bytes = summary.get("bytes")
    if num_bytes is not None:
        parts.append(format_bytes(int(num_bytes)))
    quality = str(summary.get("quality") or "")
    protocol = str(summary.get("protocol") or "")
    raw_ver = summary.get("verification")
    ver: dict[str, Any] = raw_ver if isinstance(raw_ver, dict) else {}
    raw_actual = ver.get("actual")
    actual: dict[str, Any] = raw_actual if isinstance(raw_actual, dict) else {}
    duration_ms = actual.get("duration_ms")
    sample_rate = actual.get("sample_rate")
    classic_info = summary.get("classic") if isinstance(summary.get("classic"), dict) else None
    if protocol == "classic" or classic_info:
        variant = str(summary.get("variant") or "")
        classic_label = f"classic({variant})" if variant else "classic"
        parts.append(f"{quality} {classic_label}".strip() if quality else classic_label)
    elif quality:
        parts.append(f"{quality} {sample_rate}Hz" if sample_rate else quality)
    if duration_ms:
        parts.append(f"duration={float(duration_ms) / 1000.0:.2f}s")
    if "artwork_embedded" in summary:
        artwork = 'yes' if summary.get('artwork_embedded') else 'no'
        if artwork == 'no' and summary.get('artwork_sidecar'):
            artwork = 'sidecar'
        parts.append(f"artwork={artwork}")
    if summary.get("lyrics_status"):
        parts.append(f"lyrics={summary['lyrics_status']}")
    if "faststart" in summary:
        parts.append(f"faststart={'yes' if summary.get('faststart') else 'no'}")
    warnings = ver.get("warnings") if isinstance(ver.get("warnings"), list) else []
    if warnings:
        parts.append(f"warnings={len(warnings)}")
    return f"run: {' | '.join(parts)}" if parts else "run: ok"


def _read_secret(path: str | None, prompt: str) -> str:
    if path:
        return Path(path).read_text(encoding='utf-8').strip()
    import getpass
    return getpass.getpass(prompt)


def _two_factor(channel: str | None):
    if not channel:
        def prompt() -> str:
            _log.warning('6-digit two-factor authentication (2FA) code required (check your trusted device)')
            return input('verification code: ').strip()
        return prompt
    if channel.startswith('file:'):
        import time
        target = Path(channel[5:])

        def read() -> str:
            _log.warning('waiting for 6-digit 2FA code file: {}', target)
            for _ in range(200):
                if target.exists():
                    code = target.read_text(encoding='utf-8').strip()
                    target.unlink()
                    return code
                time.sleep(3)
            raise HiroError('timed out waiting for ' + str(target))
        return read
    if channel.startswith('cmd:'):
        import subprocess
        return lambda: subprocess.check_output(channel[4:], shell=True, text=True).strip()
    raise HiroError('unknown 2FA channel: ' + channel)


def _validate_net_options(args, *, default_timeout: float) -> tuple[float, int]:
    raw_timeout = getattr(args, 'timeout', None)
    timeout = default_timeout if raw_timeout is None else float(raw_timeout)
    if timeout <= 0:
        raise ConfigError('--timeout must be > 0', timeout=timeout)
    retries = int(getattr(args, 'retries', DEFAULT_RETRIES))
    if retries < 0:
        raise ConfigError('--retries must be >= 0', retries=retries)
    return timeout, retries


def _login(args) -> int:
    timeout, retries = _validate_net_options(args, default_timeout=30.0)
    runtime = Runtime.create(args.state, proxy=args.proxy, cafile=args.cacert,
                             insecure=args.insecure,
                             timeout=timeout, retries=retries)
    password = _read_secret(args.password_file, 'account password: ')
    store_state = getattr(args, 'store_state', None)
    if store_state is None:
        store_state = args.state
    kwargs = {
        'store_state': store_state,
    }
    if getattr(args, 'session_out', None):
        kwargs['session_out'] = args.session_out
    result = runtime.login(args.email, password, _two_factor(args.two_factor), **kwargs)
    emit_action_output(args, result, _format_login_summary(result))
    return 0


def _variant_channels(audio: str) -> int | None:
    """Infer a channel count from an HLS audio group name, or return ``None``."""
    tokens = [token for token in (audio or '').lower().split('-') if token]
    if 'mono' in tokens:
        return 1
    if 'stereo' in tokens or 'binaural' in tokens or 'downmix' in tokens:
        return 2
    if '5.1' in tokens:
        return 6
    if '7.1' in tokens:
        return 8
    for token in tokens:
        if len(token) > 2 and token.endswith('ch') and token[:-2].isdigit():
            return int(token[:-2])
    return None


def _variant_quality_tier(variant: m3u8_mod.Variant) -> str:
    if variant.is_hi_res:
        return 'hi-res'
    if variant.is_alac:
        return 'alac'
    if variant.is_atmos:
        return 'atmos'
    if variant.is_ac3:
        return 'ac3'
    if variant.is_aac:
        return 'aac'
    return 'other'


def _serialize_variant(variant: m3u8_mod.Variant, *, index: int | None = None, selected: bool | None = None) -> dict:
    payload: dict = {
        'quality_tier': _variant_quality_tier(variant),
        'audio': variant.audio,
        'codecs': variant.codecs,
        'bandwidth': variant.bandwidth,
        'bitrate_kbps': int(variant.bandwidth // 1000),
        'sample_rate': variant.sample_rate or None,
        'bit_depth': variant.bit_depth or None,
        'resolution': variant.resolution or None,
        'average_bandwidth': variant.average_bandwidth or None,
        'channels': _variant_channels(variant.audio),
        'uri': variant.uri,
    }
    if index is not None:
        payload = {'index': index, **payload}
    if selected is not None:
        payload['selected'] = selected
    return payload


def _plan_single_output_path(
    out: str | None,
    adam_id: str,
    kind: str,
    *,
    track: CatalogTrack | None = None,
    name_template: str | None = None,
    dir_template: str | None = None,
    disc_dir_template: str | None = None,
    default_dir_layout: bool | None = None,
    codec: str | None = None,
    quality: str | None = None,
    explicit_tag: str = DEFAULT_EXPLICIT_TAG,
    clean_tag: str = DEFAULT_CLEAN_TAG,
    apple_master_tag: str = DEFAULT_APPLE_MASTER_TAG,
) -> Path:
    """Compute single-track output path without creating directories on disk."""
    is_default = (out is None) if default_dir_layout is None else bool(default_dir_layout)

    def _apply_single_subdir(base: Path) -> Path:
        if kind in ('music-video', 'music-videos'):
            return base / 'music-videos' if is_default else base
        if dir_template is not None and (track is not None or codec or quality):
            target_track = track if track is not None else CatalogTrack(adam_id=adam_id, kind=kind)
            sub = format_dir_name(
                target_track, template=dir_template, codec=codec, quality=quality,
                explicit_tag=explicit_tag, clean_tag=clean_tag, apple_master_tag=apple_master_tag,
            )
            target_dir = base / sub if sub else base
            if disc_dir_template and track is not None:
                disc_sub = format_disc_dir_name(track, template=disc_dir_template)
                if disc_sub:
                    target_dir = target_dir / disc_sub
            return target_dir
        return base

    if out is None:
        base = _apply_single_subdir(Path('downloads'))
        return base / _track_filename(
            adam_id, kind, track=track, name_template=name_template, codec=codec, quality=quality,
            explicit_tag=explicit_tag, clean_tag=clean_tag, apple_master_tag=apple_master_tag,
        )
    raw = str(out)
    path = Path(raw).expanduser()
    as_dir = _is_directory_output(out) or (bool(default_dir_layout) and not path.suffix)
    if as_dir:
        target_dir = _apply_single_subdir(path)
        return target_dir / _track_filename(
            adam_id, kind, track=track, name_template=name_template, codec=codec, quality=quality,
            explicit_tag=explicit_tag, clean_tag=clean_tag, apple_master_tag=apple_master_tag,
        )
    return path


def _resolve_master_for_track(
    runtime: Runtime,
    ctx: dict,
    adam_id: str,
    *,
    kind: str = '',
) -> tuple[str, m3u8_mod.MasterPlaylist | dict[str, Any], CatalogTrack | None]:
    """Resolve master playlist and variants for a track without fetching media segments."""
    normalized_source = ctx['normalized_source']
    store_profile = ctx['store_profile']
    traced_http = ctx['traced_http']
    client = ctx['client']
    is_music_video = kind in ('music-video', 'music-videos')
    effective_source = 'enhanced-hls' if is_music_video else normalized_source

    amd_retried = False
    while True:
        session = ctx['session']
        if effective_source == 'subplayback':
            cdn_headers = {'User-Agent': session.user_agent or runtime.user_agent}
            cookies_list = getattr(getattr(session, 'cookies', None), 'cookies', ()) or ()
            cookie_hdr = '; '.join(f'{c.name}={c.value}' for c in cookies_list)
            if cookie_hdr:
                cdn_headers['Cookie'] = cookie_hdr
            try:
                doc = dispatch_document(client, session, store_profile, adam_id)
                if not amd_retried and is_amd_clock_retryable(doc):
                    amd_retried = True
                    _log.warning(
                        'dispatch: AMD-Action refusal ({}) for id={}; retrying once with synced clock',
                        doc.get('customerMessage') or 'AMD-Action',
                        adam_id,
                    )
                    doc = dispatch_document(client, session, store_profile, adam_id)
            except (PlaylistError, FpsError) as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None and runtime._handle_session_expired(ctx, failure_info, source_error=exc):
                    continue
                raise
            try:
                hls_url = dispatch_hls_playlist_url(doc)
                classic_assets = dispatch_classic_assets(doc)
                if classic_assets and not hls_url:
                    dispatch_meta = extract_dispatch_metadata(doc, adam_id)
                    return '', {'classic_assets': classic_assets}, dispatch_meta
                master_url = dispatch_playlist_url(doc)
            except PlaylistError as error:
                failure_info = classify_session_failure(doc=doc)
                if failure_info is not None and runtime._handle_session_expired(ctx, failure_info, source_error=error):
                    continue
                default_msg = str(error.args[0]) if error.args else 'subPlaybackDispatch returned no playlist URL'
                msg, detail = format_dispatch_failure(doc, default_message=default_msg)
                if msg != default_msg or detail:
                    merged_detail = {**error.detail, **detail}
                    raise PlaylistError(msg, **merged_detail) from error
                raise
            dispatch_meta = extract_dispatch_metadata(doc, adam_id)
        else:
            cdn_headers = {'User-Agent': session.user_agent or runtime.user_agent, 'Accept': '*/*'}
            try:
                clock = getattr(runtime, 'clock', None)
                saved_offset = getattr(clock, 'offset', None)
                try:
                    developer_token = ctx.get('developer_token') or request_developer_token(
                        client, session, _LoggingHttpProxy(runtime.http),
                    )
                finally:
                    if clock is not None and saved_offset is not None and hasattr(clock, 'offset'):
                        clock.offset = saved_offset
                ctx['developer_token'] = developer_token
                media_token = request_media_user_token(client, session, developer_token, runtime.clock.now())
                ctx['media_user_token'] = media_token
                master_url = request_master_playlist(
                    traced_http, developer_token, media_token, adam_id, runtime.user_agent,
                )
            except PlaylistError as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None and runtime._handle_session_expired(ctx, failure_info, source_error=exc):
                    continue
                if is_music_video and normalized_source == 'subplayback':
                    _log.warning(
                        'video: enhanced-hls unavailable for id={} ({}); falling back to subplayback/classic',
                        adam_id, exc,
                    )
                    effective_source = 'subplayback'
                    continue
                raise
            except FpsError as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None and runtime._handle_session_expired(ctx, failure_info, source_error=exc):
                    continue
                raise
            dispatch_meta = None
            cookies = getattr(session, 'cookies', None)
            header_for = getattr(cookies, 'header_for', None)
            if callable(header_for):
                cookie_hdr = header_for(master_url)
                if cookie_hdr:
                    cdn_headers['Cookie'] = cookie_hdr

        response = traced_http(master_url, b'', dict(cdn_headers), 'GET')
        if response.status != 200:
            raise PlaylistError('master playlist HTTP %d' % response.status)
        master = m3u8_mod.parse_master(response.text())
        return master_url, master, dispatch_meta


def _run_inspect(
    args,
    runtime: Runtime,
    *,
    urls: list[str],
    batch_mode: bool,
    store_state: str,
    kwargs: dict,
    list_variants: bool,
) -> int:
    """Execute `hiro run --dry-run` or `--list-variants` without media segment or key downloads."""
    quality = validate_quality(args.quality)
    quality_priority = validate_quality_priority(kwargs.get('quality_priority'))
    video_quality = validate_video_quality(getattr(args, 'video_quality', 'best') or 'best')
    tracks_spec = kwargs.get('tracks')
    if tracks_spec is not None:
        parse_track_selection(tracks_spec)
    name_template = kwargs.get('name_template')
    if name_template is not None:
        validate_name_template(name_template)
    playlist_name_template = kwargs.get('playlist_name_template')
    if playlist_name_template is not None:
        validate_name_template(playlist_name_template)
    dir_template = kwargs.get('dir_template')
    if dir_template is not None:
        validate_dir_template(dir_template)
    playlist_dir_template = kwargs.get('playlist_dir_template')
    if playlist_dir_template is not None:
        validate_dir_template(playlist_dir_template)
    disc_dir_template = kwargs.get('disc_dir_template')
    if disc_dir_template is not None:
        disc_dir_template = validate_disc_dir_template(disc_dir_template)
    explicit_tag = validate_template_tag(
        DEFAULT_EXPLICIT_TAG if kwargs.get('explicit_tag') is None else kwargs['explicit_tag'],
        option='explicit_tag',
    )
    clean_tag = validate_template_tag(
        DEFAULT_CLEAN_TAG if kwargs.get('clean_tag') is None else kwargs['clean_tag'],
        option='clean_tag',
    )
    apple_master_tag = validate_template_tag(
        DEFAULT_APPLE_MASTER_TAG if kwargs.get('apple_master_tag') is None else kwargs['apple_master_tag'],
        option='apple_master_tag',
    )
    default_dir_layout = kwargs.get('default_dir_layout')
    is_default_layout = (args.out is None) if default_dir_layout is None else bool(default_dir_layout)
    effective_template = DEFAULT_NAME_TEMPLATE if name_template is None else name_template

    url_list = [u.strip() for u in urls if isinstance(u, str) and u.strip()]
    if not url_list:
        raise ConfigError('provide at least one URL or --batch-file <path>')

    if not batch_mode:
        first_link = parse_link(url_list[0])
        if first_link.kind == 'station':
            radio_summary = runtime.run_radio(
                first_link.url,
                quality=quality,
                out=args.out,
                duration=kwargs.get('duration'),
                storefront=first_link.storefront,
                store_state=store_state,
                session_path=kwargs.get('session_path'),
                cert_path=kwargs.get('cert_path'),
                relogin=bool(kwargs.get('relogin', False)),
                email=kwargs.get('email'),
                password_file=kwargs.get('password_file'),
                password_provider=kwargs.get('password_provider'),
                two_factor=kwargs.get('two_factor'),
                skip_precheck=bool(kwargs.get('skip_precheck', False)),
                video_quality=str(kwargs.get('video_quality', 'best')),
                track_limit=int(kwargs.get('track_limit', DEFAULT_RADIO_TRACK_LIMIT)),
                list_variants=bool(list_variants),
                dry_run=not list_variants,
                subtitles=kwargs.get('subtitles', 'sidecar'),
                artwork_size=kwargs.get('artwork_size', getattr(args, 'artwork_size', 5000)),
                artwork_format=kwargs.get('artwork_format', DEFAULT_ARTWORK_FORMAT),
            )
            print_json(radio_summary)
            return 0

    failed: list[dict] = []
    collections: list[dict] = []
    queue: list[tuple[StoreLink, str, CatalogTrack | None, str]] = []
    queue_kinds: list[str] = []
    queue_playlists: list[str] = []
    queue_playlist_indices: list[int | None] = []
    queue_collection_indices: list[int | None] = []
    station_links: list[StoreLink] = []
    is_collection_or_batch = batch_mode

    if not batch_mode:
        ctx = runtime._prepare_run_context(
            store_state=store_state,
            source=kwargs.get('source', 'subplayback'),
            session_path=kwargs.get('session_path'),
            cert_path=kwargs.get('cert_path'),
            relogin=bool(kwargs.get('relogin', False)),
            email=kwargs.get('email'),
            password_file=kwargs.get('password_file'),
            password_provider=kwargs.get('password_provider'),
            two_factor=kwargs.get('two_factor'),
            skip_precheck=bool(kwargs.get('skip_precheck', False)),
        )
        runtime._run_subscription_precheck(ctx)
        link = first_link
        if _is_collection_link(link):
            is_collection_or_batch = True
            collection = runtime._resolve_catalog(ctx, link)
            selected = select_tracks(collection.tracks, tracks_spec)
            collections.append({**collection.to_dict(), 'selected_tracks': len(selected)})
            col_idx = len(collections) - 1
            for col_pos, track in enumerate(selected, 1):
                track_link = StoreLink(
                    kind='music-video' if track.kind in ('music-video', 'music-videos') else 'song',
                    resource_id=track.adam_id,
                    storefront=collection.storefront,
                    url=link.url,
                    track_id=track.adam_id,
                )
                queue.append((track_link, track.adam_id, track, track.kind))
                queue_kinds.append(collection.kind)
                queue_playlists.append(collection.title if collection.kind == 'playlist' else '')
                queue_playlist_indices.append(col_pos if collection.kind == 'playlist' else None)
                queue_collection_indices.append(col_idx)
        else:
            adam_id = link.track_id or link.resource_id
            single_kind = 'music-video' if link.kind in ('music-video', 'music-videos') else 'song'
            if tracks_spec is not None:
                select_tracks([adam_id], tracks_spec)
            single_meta = runtime._resolve_song_meta(ctx, link, adam_id)
            queue.append((link, adam_id, single_meta, link.kind))
            queue_kinds.append(single_kind)
            queue_playlists.append('')
            queue_playlist_indices.append(None)
            queue_collection_indices.append(None)
    else:
        parsed_batch_links: list[StoreLink] = []
        for raw_url in url_list:
            try:
                link = parse_link(raw_url)
            except Exception as exc:
                _log.error('batch input invalid ({}): {}', sanitize_url(raw_url), exc)
                failed.append({
                    'url': raw_url,
                    'adam_id': None,
                    'title': '',
                    'error_type': type(exc).__name__,
                    'error': str(exc),
                })
                continue
            parsed_batch_links.append(link)

        ctx = runtime._prepare_run_context(
            store_state=store_state,
            source=kwargs.get('source', 'subplayback'),
            session_path=kwargs.get('session_path'),
            cert_path=kwargs.get('cert_path'),
            relogin=bool(kwargs.get('relogin', False)),
            email=kwargs.get('email'),
            password_file=kwargs.get('password_file'),
            password_provider=kwargs.get('password_provider'),
            two_factor=kwargs.get('two_factor'),
            skip_precheck=bool(kwargs.get('skip_precheck', False)),
        )
        all_batch_stations = (
            bool(parsed_batch_links)
            and all(lk.kind == 'station' for lk in parsed_batch_links)
            and not failed
        )
        if not all_batch_stations:
            runtime._run_subscription_precheck(ctx)

        for link in parsed_batch_links:
            if link.kind == 'station':
                station_links.append(link)
                continue
            if _is_collection_link(link):
                try:
                    collection = runtime._resolve_catalog(ctx, link)
                    selected = select_tracks(collection.tracks, tracks_spec)
                except Exception as exc:
                    _log.error('catalog resolution failed ({} {}): {}', link.kind, link.resource_id, exc)
                    failed.append({
                        'url': link.url,
                        'adam_id': link.resource_id,
                        'title': '',
                        'error_type': type(exc).__name__,
                        'error': str(exc),
                    })
                    continue
                collections.append({**collection.to_dict(), 'selected_tracks': len(selected)})
                col_idx = len(collections) - 1
                for col_pos, track in enumerate(selected, 1):
                    track_link = StoreLink(
                        kind='music-video' if track.kind in ('music-video', 'music-videos') else 'song',
                        resource_id=track.adam_id,
                        storefront=collection.storefront,
                        url=link.url,
                        track_id=track.adam_id,
                    )
                    queue.append((track_link, track.adam_id, track, track.kind))
                    queue_kinds.append(collection.kind)
                    queue_playlists.append(collection.title if collection.kind == 'playlist' else '')
                    queue_playlist_indices.append(col_pos if collection.kind == 'playlist' else None)
                    queue_collection_indices.append(col_idx)
            else:
                adam_id = link.track_id or link.resource_id
                single_kind = 'music-video' if link.kind in ('music-video', 'music-videos') else 'song'
                single_meta = runtime._resolve_song_meta(ctx, link, adam_id)
                queue.append((link, adam_id, single_meta, link.kind))
                queue_kinds.append(single_kind)
                queue_playlists.append('')
                queue_playlist_indices.append(None)
                queue_collection_indices.append(None)

    out_dir: Path | None = None
    if not list_variants and is_collection_or_batch:
        out_dir = Path('downloads') if args.out is None else Path(args.out).expanduser()
        if out_dir.exists() and not out_dir.is_dir():
            raise ConfigError(
                'output path for album/playlist/batch download must be a directory',
                path=str(out_dir),
            )

    entries: list[dict] = []
    used_names: set[str] = set()
    planned_dirs: list[Path] = []
    pending_dry_run: list[dict[str, Any]] = []
    for pos, (track_link, adam_id, track_meta, kind) in enumerate(queue, 1):
        try:
            master_url, master, dispatch_meta = _resolve_master_for_track(runtime, ctx, adam_id, kind=kind)
            merged = _merge_catalog_tracks(track_meta, dispatch_meta)
            title = merged.title if merged is not None else ''
            artist = merged.artist if merged is not None else ''
            album = merged.album if merged is not None else ''
            if isinstance(master, dict) and 'classic_assets' in master:
                from .classic import describe_classic_asset, select_classic_asset
                classic_assets = master['classic_assets']
                prefer_video = kind in ('music-video', 'music-videos') or any(a.is_video for a in classic_assets)
                chosen_asset = select_classic_asset(classic_assets, video_quality=video_quality, prefer_video=prefer_video)
                if not title and chosen_asset.metadata:
                    title = str(chosen_asset.metadata.get('itemName') or '')
                if not artist and chosen_asset.metadata:
                    artist = str(chosen_asset.metadata.get('artistName') or '')
                if list_variants:
                    serialized = []
                    for v_idx, asset in enumerate(classic_assets, 1):
                        item = describe_classic_asset(asset)
                        item['index'] = v_idx
                        item['selected'] = (asset == chosen_asset)
                        serialized.append(item)
                    _log.info(
                        'variants: {}/{} id={}{} ({} classic asset(s))',
                        pos, len(queue), adam_id,
                        f' title={title!r}' if title else '',
                        len(serialized),
                    )
                    for item in serialized:
                        marker = ' *' if item.get('selected') else ''
                        _log.info(
                            '  [{}] classic {} | {} | tracks={}{}',
                            item['index'], item['flavor'], item['resolution'] or item['file_extension'],
                            ','.join(item['tracks']), marker,
                        )
                    entries.append({
                        'index': pos, 'url': track_link.url, 'adam_id': adam_id, 'kind': kind,
                        'protocol': 'classic', 'title': title, 'artist': artist, 'album': album,
                        'selected_video_quality': video_quality, 'variants': serialized,
                    })
                else:
                    codec_tag, quality_tag = stream_template_tags(classic_asset=chosen_asset)
                    rank = stream_template_rank(classic_asset=chosen_asset, candidate_index=0)
                    item_kind = queue_kinds[pos - 1]
                    item_playlist_name = (queue_playlists[pos - 1] or None) if item_kind == 'playlist' else None
                    group_key = _dir_group_key(
                        merged,
                        item_kind,
                        collection_index=queue_collection_indices[pos - 1],
                        playlist_name=item_playlist_name,
                    )
                    pending_dry_run.append({
                        'protocol': 'classic',
                        'pos': pos,
                        'track_link': track_link,
                        'adam_id': adam_id,
                        'kind': kind,
                        'merged': merged,
                        'title': title,
                        'artist': artist,
                        'album': album,
                        'codec_tag': codec_tag,
                        'quality_tag': quality_tag,
                        'rank': rank,
                        'group_key': group_key,
                        'chosen_asset': chosen_asset,
                        'chosen_desc': describe_classic_asset(chosen_asset),
                    })
            elif not isinstance(master, m3u8_mod.MasterPlaylist):
                raise PlaylistError('unexpected master playlist object')
            elif list_variants and kind in ('music-video', 'music-videos') and any(v.is_video for v in master.variants):
                video_variants = [v for v in master.variants if v.is_video]
                chosen_video = master.select_video(video_quality)
                serialized = []
                for v_idx, v in enumerate(video_variants, 1):
                    serialized.append({
                        'protocol': 'hls',
                        'index': v_idx,
                        'resolution': v.resolution,
                        'width': v.width,
                        'height': v.height,
                        'bandwidth': v.bandwidth,
                        'bitrate_kbps': int(v.bandwidth // 1000),
                        'codecs': v.codecs,
                        'selected': (chosen_video is not None and v == chosen_video),
                    })
                _log.info(
                    'variants: {}/{} id={}{} ({} video HLS variant(s))',
                    pos, len(queue), adam_id,
                    f' title={title!r}' if title else '',
                    len(serialized),
                )
                for item in serialized:
                    marker = ' *' if item.get('selected') else ''
                    _log.info(
                        '  [{}] hls {} | {} | {} kbps{}',
                        item['index'], item['resolution'] or 'unknown', item['codecs'],
                        item['bitrate_kbps'], marker,
                    )
                entries.append({
                    'index': pos,
                    'url': track_link.url,
                    'adam_id': adam_id,
                    'kind': kind,
                    'protocol': 'hls',
                    'title': title,
                    'artist': artist,
                    'album': album,
                    'master_url': master_url,
                    'selected_video_quality': video_quality,
                    'variants': serialized,
                })
            elif list_variants:
                chosen = master.by_quality(quality)
                serialized = [
                    _serialize_variant(
                        variant,
                        index=v_idx,
                        selected=(chosen is not None and variant == chosen),
                    )
                    for v_idx, variant in enumerate(master.variants, 1)
                ]
                _log.info(
                    'variants: {}/{} id={}{} ({} variants)',
                    pos,
                    len(queue),
                    adam_id,
                    f' title={title!r}' if title else '',
                    len(serialized),
                )
                for item in serialized:
                    marker = ' *' if item.get('selected') else ''
                    _log.info(
                        '  [{}] {} | {} | {} kbps{}',
                        item['index'],
                        item['quality_tier'],
                        item['audio'] or item['codecs'],
                        item['bitrate_kbps'],
                        marker,
                    )
                entries.append({
                    'index': pos,
                    'url': track_link.url,
                    'adam_id': adam_id,
                    'kind': kind,
                    'title': title,
                    'artist': artist,
                    'album': album,
                    'master_url': master_url,
                    'selected_quality': quality,
                    'variants': serialized,
                })
            elif kind in ('music-video', 'music-videos') and any(v.is_video for v in master.variants):
                selected_variant = master.select_video(video_quality)
                if selected_variant is None:
                    raise PlaylistError('no video variant matches the requested quality', quality=video_quality)
                codec_tag, quality_tag = stream_template_tags(selected_variant)
                rank = stream_template_rank(selected_variant, candidate_index=0)
                item_kind = queue_kinds[pos - 1]
                item_playlist_name = (queue_playlists[pos - 1] or None) if item_kind == 'playlist' else None
                group_key = _dir_group_key(
                    merged,
                    item_kind,
                    collection_index=queue_collection_indices[pos - 1],
                    playlist_name=item_playlist_name,
                )
                pending_dry_run.append({
                    'protocol': 'hls',
                    'pos': pos,
                    'track_link': track_link,
                    'adam_id': adam_id,
                    'kind': kind,
                    'merged': merged,
                    'title': title,
                    'artist': artist,
                    'album': album,
                    'codec_tag': codec_tag,
                    'quality_tag': quality_tag,
                    'rank': rank,
                    'group_key': group_key,
                    'effective_quality': video_quality,
                    'selected_variant': selected_variant,
                })
            else:
                selected_variant = None
                effective_quality = quality
                selected_cand_idx = 0
                last_variant_err: PlaylistError | None = None
                for cand_idx, candidate_q in enumerate(_quality_candidates(quality, quality_priority)):
                    try:
                        candidate_variant = master.by_quality(candidate_q)
                    except PlaylistError as exc:
                        last_variant_err = exc
                        continue
                    if candidate_variant is not None:
                        selected_variant = candidate_variant
                        effective_quality = candidate_q
                        selected_cand_idx = cand_idx
                        break
                if selected_variant is None:
                    if last_variant_err is not None:
                        raise last_variant_err
                    raise PlaylistError('no variant matches the requested quality', quality=quality)
                codec_tag, quality_tag = stream_template_tags(selected_variant)
                rank = stream_template_rank(selected_variant, candidate_index=selected_cand_idx)
                item_kind = queue_kinds[pos - 1]
                item_playlist_name = (queue_playlists[pos - 1] or None) if item_kind == 'playlist' else None
                group_key = _dir_group_key(
                    merged,
                    item_kind,
                    collection_index=queue_collection_indices[pos - 1],
                    playlist_name=item_playlist_name,
                )
                pending_dry_run.append({
                    'protocol': 'hls',
                    'pos': pos,
                    'track_link': track_link,
                    'adam_id': adam_id,
                    'kind': kind,
                    'merged': merged,
                    'title': title,
                    'artist': artist,
                    'album': album,
                    'codec_tag': codec_tag,
                    'quality_tag': quality_tag,
                    'rank': rank,
                    'group_key': group_key,
                    'effective_quality': effective_quality,
                    'selected_variant': selected_variant,
                })
        except Exception as exc:
            if not is_collection_or_batch:
                raise
            _log.error('track {}/{} inspect failed (id={}): {}', pos, len(queue), adam_id, exc)
            failed.append({
                'index': pos,
                'url': track_link.url,
                'adam_id': adam_id,
                'title': track_meta.title if track_meta is not None else '',
                'error_type': type(exc).__name__,
                'error': str(exc),
            })

    if not list_variants and pending_dry_run:
        dry_run_group_candidates: dict[tuple[Any, ...], list[tuple[tuple[int, ...], str, str]]] = {}
        for item in pending_dry_run:
            gkey = item['group_key']
            if gkey is not None:
                dry_run_group_candidates.setdefault(gkey, []).append(
                    (item['rank'], item['codec_tag'], item['quality_tag'])
                )
        dry_run_dir_tags: dict[tuple[Any, ...], tuple[str, str]] = {}
        for gkey, g_cands in dry_run_group_candidates.items():
            chosen_tags = select_collection_stream_tags(g_cands)
            if chosen_tags[0] or chosen_tags[1]:
                dry_run_dir_tags[gkey] = chosen_tags

        for item in pending_dry_run:
            pos = item['pos']
            track_link = item['track_link']
            adam_id = item['adam_id']
            kind = item['kind']
            merged = item['merged']
            title = item['title']
            artist = item['artist']
            album = item['album']
            codec_tag = item['codec_tag']
            quality_tag = item['quality_tag']
            gkey = item['group_key']
            dir_codec, dir_quality = (
                dry_run_dir_tags.get(gkey, (codec_tag, quality_tag))
                if gkey is not None
                else (codec_tag, quality_tag)
            )
            if is_collection_or_batch:
                naming_track = _batch_naming_track(merged, adam_id, kind)
                assert out_dir is not None
                item_kind = queue_kinds[pos - 1]
                item_playlist = item_kind == 'playlist'
                item_playlist_name = (queue_playlists[pos - 1] or None) if item_playlist else None
                item_template = (
                    (playlist_name_template or DEFAULT_PLAYLIST_NAME_TEMPLATE)
                    if (item_playlist and name_template is None)
                    else effective_template
                )
                item_dir = _track_output_dir(
                    out_dir, naming_track, item_kind,
                    is_default=is_default_layout, dir_template=dir_template,
                    playlist_dir_template=playlist_dir_template,
                    disc_dir_template=disc_dir_template,
                    playlist_name=item_playlist_name,
                    codec=dir_codec, quality=dir_quality,
                    explicit_tag=explicit_tag, clean_tag=clean_tag,
                    apple_master_tag=apple_master_tag,
                )
                planned_dirs.append(item_dir)
                target = _unique_batch_target(
                    item_dir, naming_track, item_template, used_names,
                    playlist_index=queue_playlist_indices[pos - 1] if item_playlist else None,
                    playlist_name=item_playlist_name,
                    codec=codec_tag, quality=quality_tag,
                    explicit_tag=explicit_tag, clean_tag=clean_tag,
                    apple_master_tag=apple_master_tag,
                )
            else:
                out_is_dir = _is_directory_output(args.out) or (
                    bool(default_dir_layout) and args.out is not None and not Path(str(args.out)).expanduser().suffix
                )
                use_name_template = (args.out is None) or out_is_dir or (name_template is not None)
                target = _plan_single_output_path(
                    args.out, adam_id, track_link.kind, track=merged,
                    name_template=effective_template if use_name_template else None,
                    dir_template=dir_template,
                    disc_dir_template=disc_dir_template,
                    default_dir_layout=default_dir_layout,
                    codec=codec_tag, quality=quality_tag,
                    explicit_tag=explicit_tag, clean_tag=clean_tag,
                    apple_master_tag=apple_master_tag,
                )
            if item['protocol'] == 'classic':
                chosen_asset = item['chosen_asset']
                chosen_desc = item['chosen_desc']
                _log.info(
                    'dry-run: {}/{} id={}{} classic={} ({}) -> {}',
                    pos, len(queue), adam_id,
                    f' title={title!r}' if title else '',
                    chosen_asset.flavor, ','.join(chosen_desc['tracks']), target,
                )
                entries.append({
                    'index': pos, 'url': track_link.url, 'adam_id': adam_id, 'kind': kind,
                    'protocol': 'classic', 'title': title, 'artist': artist, 'album': album,
                    'output': str(target), 'video_quality': video_quality,
                    'selected_asset': chosen_desc,
                })
            else:
                effective_quality = item['effective_quality']
                selected_variant = item['selected_variant']
                _log.info(
                    'dry-run: {}/{} id={}{} quality={} ({}, {} kbps) -> {}',
                    pos,
                    len(queue),
                    adam_id,
                    f' title={title!r}' if title else '',
                    effective_quality,
                    selected_variant.audio or selected_variant.codecs,
                    int(selected_variant.bandwidth // 1000),
                    target,
                )
                entries.append({
                    'index': pos,
                    'url': track_link.url,
                    'adam_id': adam_id,
                    'kind': kind,
                    'title': title,
                    'artist': artist,
                    'album': album,
                    'track_number': merged.track_number if merged is not None else None,
                    'disc_number': merged.disc_number if merged is not None else None,
                    'duration_ms': merged.duration_ms if merged is not None else None,
                    'output': str(target),
                    'quality': effective_quality,
                    'selected_variant': _serialize_variant(selected_variant),
                })

    station_prechecks: list[dict] = []
    for station_link in station_links:
        try:
            radio_entry = runtime.run_radio(
                station_link.url,
                quality=quality,
                out=str(out_dir) if out_dir is not None else args.out,
                duration=kwargs.get('duration'),
                storefront=station_link.storefront,
                store_state=store_state,
                session_path=kwargs.get('session_path'),
                cert_path=kwargs.get('cert_path'),
                relogin=False,
                email=kwargs.get('email'),
                password_file=kwargs.get('password_file'),
                password_provider=kwargs.get('password_provider'),
                two_factor=kwargs.get('two_factor'),
                skip_precheck=bool(kwargs.get('skip_precheck', False)),
                video_quality=str(kwargs.get('video_quality', 'best')),
                track_limit=int(kwargs.get('track_limit', DEFAULT_RADIO_TRACK_LIMIT)),
                list_variants=bool(list_variants),
                dry_run=not list_variants,
                used_names=used_names if is_collection_or_batch else None,
                subtitles=kwargs.get('subtitles', 'sidecar'),
                artwork_size=kwargs.get('artwork_size', getattr(args, 'artwork_size', 5000)),
                artwork_format=kwargs.get('artwork_format', DEFAULT_ARTWORK_FORMAT),
            )
            raw_ctrl = radio_entry.get('control_requests')
            if isinstance(ctx.get('control_requests'), list) and isinstance(raw_ctrl, list):
                ctx['control_requests'].extend(raw_ctrl)
            ctx['stats']['media_request_count'] += int(radio_entry.get('media_request_count') or 0)
            if isinstance(radio_entry.get('precheck'), dict):
                station_prechecks.append(radio_entry['precheck'])
            entries.append(radio_entry)
        except Exception as exc:
            _log.error('station inspect failed ({}): {}', station_link.resource_id, exc)
            failed.append({
                'url': station_link.url,
                'adam_id': station_link.resource_id,
                'title': '',
                'error_type': type(exc).__name__,
                'error': str(exc),
            })

    if ctx.get('precheck') is None and station_prechecks:
        ctx['precheck'] = _summarize_station_prechecks(station_prechecks)
    if list_variants:
        summary = {
            'mode': 'list-variants',
            'source': ctx['normalized_source'],
            'inputs': url_list,
            'collections': collections,
            'requested_quality': quality,
            'total': len(entries) + len(failed),
            'failed_count': len(failed),
            'tracks': entries,
            'failed': failed,
            'precheck': ctx.get('precheck'),
            'control_requests': ctx['control_requests'],
            'media_request_count': ctx['stats']['media_request_count'],
        }
    else:
        summary_out_dir = out_dir
        if out_dir is not None and not batch_mode and planned_dirs:
            unique_planned_dirs = list(dict.fromkeys(planned_dirs))
            if len(unique_planned_dirs) == 1:
                summary_out_dir = unique_planned_dirs[0]
        summary = {
            'mode': 'dry-run',
            'dry_run': True,
            'source': ctx['normalized_source'],
            'inputs': url_list,
            'collections': collections,
            'quality': quality,
            'name_template': effective_template,
            'output_dir': str(summary_out_dir) if summary_out_dir is not None else None,
            'total': len(entries) + len(failed),
            'planned_count': len(entries),
            'failed_count': len(failed),
            'tracks': entries,
            'failed': failed,
            'precheck': ctx.get('precheck'),
            'control_requests': ctx['control_requests'],
            'media_request_count': ctx['stats']['media_request_count'],
        }
    print_json(summary)
    return 1 if failed else 0


def _run(args) -> int:
    timeout, retries = _validate_net_options(args, default_timeout=30.0)
    urls = list(getattr(args, 'urls', ()) or ())
    batch_file = getattr(args, 'batch_file', None)
    if batch_file:
        urls.extend(read_batch_file(batch_file))
    if not urls:
        raise ConfigError('provide at least one URL or --batch-file <path>')
    runtime = Runtime.create(args.state, proxy=args.proxy, cafile=args.cacert,
                             insecure=args.insecure,
                             timeout=timeout, retries=retries)
    store_state = getattr(args, 'store_state', None)
    if store_state is None:
        store_state = args.state
    kwargs = {
        'store_state': store_state,
        'source': getattr(args, 'source', 'subplayback'),
    }
    if getattr(args, 'session', None):
        kwargs['session_path'] = args.session
    if getattr(args, 'cert', None):
        kwargs['cert_path'] = args.cert
    if getattr(args, 'tracks', None):
        kwargs['tracks'] = args.tracks
    if getattr(args, 'overwrite', False):
        kwargs['overwrite'] = True
    if getattr(args, 'name_template', None) is not None:
        kwargs['name_template'] = args.name_template
    if getattr(args, 'playlist_name_template', None) is not None:
        kwargs['playlist_name_template'] = validate_name_template(args.playlist_name_template)
    if getattr(args, 'dir_template', None):
        kwargs['dir_template'] = args.dir_template
    if getattr(args, 'playlist_dir_template', None):
        kwargs['playlist_dir_template'] = args.playlist_dir_template
    if getattr(args, 'disc_dir_template', None):
        kwargs['disc_dir_template'] = args.disc_dir_template
    if getattr(args, 'explicit_tag', None) is not None:
        kwargs['explicit_tag'] = args.explicit_tag
    if getattr(args, 'clean_tag', None) is not None:
        kwargs['clean_tag'] = args.clean_tag
    if getattr(args, 'apple_master_tag', None) is not None:
        kwargs['apple_master_tag'] = args.apple_master_tag
    if getattr(args, '_out_from_config', False) and args.out is not None:
        kwargs['default_dir_layout'] = True
    if getattr(args, 'no_metadata', False):
        kwargs['embed_metadata'] = False
    if getattr(args, 'no_artwork', False):
        kwargs['embed_artwork'] = False
    outputs = MediaOutputs(
        embed_artwork=getattr(args, 'embed_artwork', True),
        artwork_sidecar=getattr(args, 'artwork_sidecar', True),
        embed_lyrics=getattr(args, 'embed_lyrics', True),
        lyrics_sidecar=getattr(args, 'lyrics_sidecar', True),
    )
    if outputs != MediaOutputs():
        kwargs['media_outputs'] = outputs
    if getattr(args, 'no_alac_repair', False):
        kwargs['alac_repair'] = False
    if getattr(args, 'ffmpeg_verify', False):
        kwargs['ffmpeg_verify'] = True
    if getattr(args, 'lyrics_format', None):
        kwargs['lyrics_format'] = args.lyrics_format
    if not getattr(args, 'save_sidecars', True):
        kwargs['save_sidecars'] = False
    if getattr(args, 'artwork_size', None) is not None and args.artwork_size != 5000:
        kwargs['artwork_size'] = args.artwork_size
    if getattr(args, 'artwork_format', None) and args.artwork_format != DEFAULT_ARTWORK_FORMAT:
        kwargs['artwork_format'] = args.artwork_format
    song_concurrency = getattr(args, 'song_concurrency', None)
    if song_concurrency is not None and song_concurrency != 4:
        try:
            kwargs['song_concurrency'] = validate_concurrency(song_concurrency)
        except ConfigError as exc:
            raise ConfigError(
                f'--song-concurrency must be between {MIN_CONCURRENCY} and {MAX_CONCURRENCY}',
                song_concurrency=song_concurrency,
            ) from exc
    if not getattr(args, 'fsync', True):
        kwargs['fsync'] = False
    if getattr(args, 'no_faststart', False):
        kwargs['faststart'] = False
    if not getattr(args, 'fetch_lyrics', True):
        kwargs['fetch_lyrics'] = False
    concurrency = validate_concurrency(getattr(args, 'concurrency', DEFAULT_CONCURRENCY))
    if concurrency != DEFAULT_CONCURRENCY:
        kwargs['concurrency'] = concurrency
    if getattr(args, 'relogin', False):
        kwargs['relogin'] = True
        if getattr(args, 'email', None):
            kwargs['email'] = args.email
        pw_file = getattr(args, 'password_file', None)
        if pw_file:
            kwargs['password_file'] = pw_file
            kwargs['password_provider'] = lambda _p=pw_file: _read_secret(_p, 'password: ')
        elif sys.stdin is not None and sys.stdin.isatty():
            kwargs['password_provider'] = lambda: _read_secret(None, 'password: ')
        if getattr(args, 'two_factor', None):
            kwargs['two_factor'] = _two_factor(args.two_factor)
        elif sys.stdin is not None and sys.stdin.isatty():
            kwargs['two_factor'] = _two_factor(None)
    if getattr(args, 'skip_precheck', False):
        kwargs['skip_precheck'] = True
    if getattr(args, 'lease', False):
        kwargs['lease'] = True
    if getattr(args, 'video_quality', None) and args.video_quality != 'best':
        kwargs['video_quality'] = args.video_quality
    if getattr(args, 'quality_priority', None):
        kwargs['quality_priority'] = args.quality_priority
    if getattr(args, 'save_playlist', False):
        kwargs['save_playlist'] = True
    if getattr(args, 'muxer', None) and args.muxer != 'none':
        kwargs['muxer'] = args.muxer
    if getattr(args, 'subtitles', None):
        kwargs['subtitles'] = validate_subtitles_mode(args.subtitles)
    if not getattr(args, 'progressive', True):
        kwargs['progressive'] = False
    if not getattr(args, 'resume', True):
        kwargs['resume'] = False
    if getattr(args, 'duration', None) is not None:
        kwargs['duration'] = validate_radio_duration(args.duration)
    if getattr(args, 'limit', None) is not None:
        kwargs['track_limit'] = validate_radio_track_limit(args.limit)
    if getattr(args, 'list_variants', False) or getattr(args, 'dry_run', False):
        return _run_inspect(
            args,
            runtime,
            urls=urls,
            batch_mode=bool(batch_file or len(urls) > 1),
            store_state=store_state,
            kwargs=kwargs,
            list_variants=bool(getattr(args, 'list_variants', False)),
        )
    if batch_file or len(urls) > 1:
        summary = runtime.run_batch(urls, args.quality, args.out, **kwargs)
    else:
        summary = runtime.run(urls[0], args.quality, args.out, **kwargs)
    fps_cert = summary.get('fps_cert') if isinstance(summary, dict) else None
    if isinstance(fps_cert, dict) and not getattr(runtime, '_fps_cert_logged', False):
        cert_source = fps_cert.get('source')
        cert_loc = fps_cert.get('path', '')
        if cert_source == 'fetched':
            _log.info('FPS certificate fetched and cached at {}', cert_loc)
        elif cert_source == 'cache':
            _log.info('FPS certificate loaded from cache: {}', cert_loc)
        elif cert_source == 'explicit':
            _log.info('FPS certificate loaded from --cert: {}', cert_loc)
    emit_action_output(
        args,
        summary,
        _format_run_summary(summary) if isinstance(summary, dict) else "run: ok",
    )
    if isinstance(summary, dict) and summary.get('mode') in ('batch', 'radio') and int(summary.get('failed_count', 0)) > 0:
        return 1
    return 0


def _radio(args) -> int:
    timeout, retries = _validate_net_options(args, default_timeout=30.0)
    raw_duration = getattr(args, 'duration', None)
    duration = validate_radio_duration(raw_duration) if raw_duration is not None else None
    track_limit = validate_radio_track_limit(getattr(args, 'limit', DEFAULT_RADIO_TRACK_LIMIT))
    concurrency = validate_concurrency(getattr(args, 'concurrency', DEFAULT_CONCURRENCY))
    runtime = Runtime.create(
        args.state,
        proxy=args.proxy,
        cafile=args.cacert,
        insecure=args.insecure,
        timeout=timeout,
        retries=retries,
    )
    store_state = getattr(args, 'store_state', None)
    if store_state is None:
        store_state = args.state
    kwargs: dict[str, Any] = {
        'duration': duration,
        'track_limit': track_limit,
        'concurrency': concurrency,
        'store_state': store_state,
        'list_variants': bool(getattr(args, 'list_variants', False)),
        'dry_run': bool(getattr(args, 'dry_run', False)),
        'subtitles': getattr(args, 'subtitles', 'sidecar'),
    }
    if getattr(args, 'storefront', None):
        kwargs['storefront'] = args.storefront
    if getattr(args, 'session', None):
        kwargs['session_path'] = args.session
    if getattr(args, 'cert', None):
        kwargs['cert_path'] = args.cert
    if getattr(args, 'overwrite', False):
        kwargs['overwrite'] = True
    if getattr(args, 'no_metadata', False):
        kwargs['embed_metadata'] = False
    if getattr(args, 'no_artwork', False):
        kwargs['embed_artwork'] = False
    if getattr(args, 'artwork_size', None) is not None and args.artwork_size != 5000:
        kwargs['artwork_size'] = args.artwork_size
    if getattr(args, 'artwork_format', None) and args.artwork_format != DEFAULT_ARTWORK_FORMAT:
        kwargs['artwork_format'] = args.artwork_format
    if getattr(args, 'no_faststart', False):
        kwargs['faststart'] = False
    if getattr(args, 'video_quality', None) and args.video_quality != 'best':
        kwargs['video_quality'] = args.video_quality
    if getattr(args, 'name_template', None):
        kwargs['name_template'] = validate_name_template(args.name_template)
    if getattr(args, 'playlist_name_template', None):
        kwargs['playlist_name_template'] = validate_name_template(args.playlist_name_template)
    if getattr(args, 'dir_template', None):
        kwargs['dir_template'] = args.dir_template
    if getattr(args, 'playlist_dir_template', None):
        kwargs['playlist_dir_template'] = args.playlist_dir_template
    if getattr(args, 'disc_dir_template', None):
        kwargs['disc_dir_template'] = args.disc_dir_template
    if getattr(args, 'explicit_tag', None) is not None:
        kwargs['explicit_tag'] = args.explicit_tag
    if getattr(args, 'clean_tag', None) is not None:
        kwargs['clean_tag'] = args.clean_tag
    if getattr(args, 'apple_master_tag', None) is not None:
        kwargs['apple_master_tag'] = args.apple_master_tag
    if getattr(args, '_out_from_config', False) and args.out is not None:
        kwargs['default_dir_layout'] = True
    if getattr(args, 'fetch_lyrics', True) is False:
        kwargs['fetch_lyrics'] = False
    if getattr(args, 'relogin', False):
        kwargs['relogin'] = True
        if getattr(args, 'email', None):
            kwargs['email'] = args.email
        pw_file = getattr(args, 'password_file', None)
        if pw_file:
            kwargs['password_file'] = pw_file
            kwargs['password_provider'] = lambda _p=pw_file: _read_secret(_p, 'password: ')
        elif sys.stdin is not None and sys.stdin.isatty():
            kwargs['password_provider'] = lambda: _read_secret(None, 'password: ')
        if getattr(args, 'two_factor', None):
            kwargs['two_factor'] = _two_factor(args.two_factor)
        elif sys.stdin is not None and sys.stdin.isatty():
            kwargs['two_factor'] = _two_factor(None)
    if getattr(args, 'skip_precheck', False):
        kwargs['skip_precheck'] = True
    summary = runtime.run_radio(args.station, args.quality, args.out, **kwargs)
    if kwargs['list_variants'] or kwargs['dry_run']:
        print_json(summary)
        return 0
    emit_action_output(
        args,
        summary,
        _format_run_summary(summary) if isinstance(summary, dict) else 'radio: ok',
    )
    if isinstance(summary, dict) and summary.get('station_type') == 'tracks' and int(summary.get('failed_count', 0)) > 0:
        return 1
    return 0

def _doctor(args) -> int:
    timeout, retries = _validate_net_options(args, default_timeout=15.0)
    if getattr(args, 'net', False):
        from .doctor import probe_endpoints
        from .net import HttpClient
        http = HttpClient(timeout=timeout, proxy=args.proxy, cafile=args.cacert,
                          insecure=args.insecure, retries=retries)
        print_json(probe_endpoints(http))
        return 0
    from .doctor import build_doctor_report
    report = build_doctor_report(
        state_dir=getattr(args, 'state', str(DEFAULT_STATE)),
        cert_path=getattr(args, 'cert', None),
        selftest=bool(getattr(args, 'selftest', False)),
    )
    print_json(report)
    return 0


def _session_show(args) -> int:
    target = resolve_session_target(
        getattr(args, "path", None),
        session=getattr(args, "session", None),
        state=getattr(args, "state", str(DEFAULT_STATE)),
    )
    summary = summarize_session_file(target)
    print_json(summary)
    return 0


def _session_check(args) -> int:
    timeout, retries = _validate_net_options(args, default_timeout=15.0)
    target = resolve_session_target(
        getattr(args, "path", None),
        session=getattr(args, "session", None),
        state=getattr(args, "state", str(DEFAULT_STATE)),
    )
    result = check_session_online(
        target,
        store_state=getattr(args, "store_state", None),
        state=getattr(args, "state", str(DEFAULT_STATE)),
        proxy=getattr(args, "proxy", None),
        cafile=getattr(args, "cacert", None),
        insecure=bool(getattr(args, "insecure", False)),
        timeout=timeout,
        retries=retries,
    )
    print_json(result)
    if not result.get("valid", False):
        _log.error(
            "session check failed ({}): {}",
            result.get("reason") or result.get("status") or "invalid",
            result.get("guidance") or "Next: run `hiro login` to refresh your session.",
        )
        return 1
    return 0

def _add_logging_arguments(parser: argparse.ArgumentParser, *, suppress_default: bool = False) -> None:
    default = argparse.SUPPRESS if suppress_default else False
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        default=default,
        help="Enable verbose DEBUG logging on stderr (includes sanitized HTTP requests).",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=default,
        help="Suppress progress logs on stderr (errors only).",
    )


def _add_config_argument(parser: argparse.ArgumentParser, *, suppress_default: bool = False) -> None:
    if "--config" in getattr(parser, "_option_string_actions", {}):
        return
    default = argparse.SUPPRESS if suppress_default else None
    parser.add_argument(
        "--config",
        dest="config_file",
        default=default,
        help="Path to TOML configuration file (default: ./hiro.toml if present).",
    )


def _add_json_argument(parser: argparse.ArgumentParser, *, suppress_default: bool = False) -> None:
    if "--json" in getattr(parser, "_option_string_actions", {}):
        return
    default = argparse.SUPPRESS if suppress_default else False
    parser.add_argument(
        "--json",
        action="store_true",
        default=default,
        help="Output full result as JSON on stdout instead of a concise summary.",
    )


def _attach_logging_to_subparsers(parser: argparse.ArgumentParser) -> None:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for subparser in action.choices.values():
                _add_logging_arguments(subparser, suppress_default=True)
                _add_config_argument(subparser, suppress_default=True)
                _add_json_argument(subparser, suppress_default=True)
                _attach_logging_to_subparsers(subparser)


def build_parser(*, config: HiroConfig | None = None) -> argparse.ArgumentParser:
    """Build the top-level ``hiro`` CLI argument parser, optionally seeded with ``config``."""
    parser = argparse.ArgumentParser(
        prog="hiro",
        description="Pure Python key acquisition and sample decryption toolkit.",
    )
    parser.add_argument("--version", action="version", version=f"hiro {__version__}")
    _add_config_argument(parser, suppress_default=False)
    _add_logging_arguments(parser, suppress_default=False)
    _add_json_argument(parser, suppress_default=False)
    sub = parser.add_subparsers(dest="command", required=True)

    register_device_commands(sub, default_state=DEFAULT_STATE)

    login = sub.add_parser(
        "login",
        help="Sign in directly to the store with email and password (Android native).",
        description="Sign in directly to the store (Android native) and save a reusable session file.",
    )
    login.add_argument("--email", required=True, help="Account email address.")
    login.add_argument("--password-file", help="Path to a file containing the account password.")
    login.add_argument("--two-factor", help="2FA code source (file:<path> or cmd:<command>).")
    login.add_argument("--state", default=str(DEFAULT_STATE), help="Account state directory (default: state).")
    login.add_argument(
        "--store-state",
        default=None,
        help="Store profile directory (defaults to --state).",
    )
    login.add_argument(
        "--session-out",
        default=None,
        help="Optional run-compatible session JSON output path (defaults to <state>/session.json).",
    )
    login.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    login.add_argument("--cacert", help="Custom CA certificate bundle path.")
    login.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    login.set_defaults(func=_login)

    run = sub.add_parser("run", help="Resolve song/album/playlist links, acquire keys, and decrypt.")
    run.add_argument("urls", nargs="*", metavar="URL", help="One or more media link URLs (song, album, playlist, or video).")
    run.add_argument("--batch-file", default=None, help="Path to a text file with one URL per line (# comments and blank lines ignored).")
    run.add_argument("--tracks", default=None, help="1-based track selection for albums/playlists (e.g. 1,3,5-7).")
    run.add_argument("--quality", type=_quality_arg, default="alac", help="Preferred audio quality: %s, or an HLS audio group id (e.g. audio-alac-stereo-192000-24, audio-HE-stereo-64); default: alac." % ", ".join(SUPPORTED_QUALITIES))
    run.add_argument("--quality-priority", default=None, help="Comma-separated codec fallback chain tried when the requested --quality is unavailable (e.g. 'alac,aac').")
    run.add_argument("--video-quality", choices=SUPPORTED_VIDEO_QUALITIES, default="best", help="Preferred video quality for music-video/Classic assets (default: best).")
    run.add_argument("--no-alac-repair", action="store_true", help="Skip the automatic ALAC damaged-frame scan and repair applied to finished lossless tracks.")
    run.add_argument("--ffmpeg-verify", action="store_true", help="Decode the finished file once with ffmpeg (when installed) to prove it plays.")
    run.add_argument("--lyrics-format", choices=("plain", "lrc", "karaoke", "ttml"), default="lrc", help="Format used for the embedded lyrics tag and sidecar files (default: lrc).")
    sidecar_group = run.add_mutually_exclusive_group()
    sidecar_group.add_argument("--save-sidecars", dest="save_sidecars", action="store_true", help="Write lyrics/cover sidecar files next to each downloaded track (default).")
    sidecar_group.add_argument("--no-sidecars", dest="save_sidecars", action="store_false", help="Do not write sidecar files.")
    run.set_defaults(save_sidecars=True)
    run.add_argument("--embed-lyrics", action=argparse.BooleanOptionalAction, default=True,
                     help="Embed lyrics in the audio file (default: on).")
    run.add_argument("--lyrics-sidecar", action=argparse.BooleanOptionalAction, default=True,
                     help="Write a separate lyrics file when sidecars are enabled (default: on).")
    run.add_argument("--embed-artwork", action=argparse.BooleanOptionalAction, default=True,
                     help="Embed cover artwork in the audio file (default: on).")
    run.add_argument("--artwork-sidecar", action=argparse.BooleanOptionalAction, default=True,
                     help="Write a separate track or playlist cover when sidecars are enabled (default: on).")
    run.add_argument("--save-playlist", action="store_true", help="Write a playlist.m3u8 listing downloaded tracks into the batch output directory.")
    run.add_argument("--name-template", default=None, help=f"Filename template for directory/batch output (default: {DEFAULT_NAME_TEMPLATE}).")
    run.add_argument("--playlist-name-template", default=None, help=f"Filename template for playlist collections (default: {DEFAULT_PLAYLIST_NAME_TEMPLATE}).")
    run.add_argument("--dir-template", type=validate_dir_template, default=None, help=f"Subdirectory template for album/artist/single-track directory output (default: {DEFAULT_DIR_TEMPLATE}).")
    run.add_argument("--playlist-dir-template", type=validate_dir_template, default=None, help=f"Subdirectory template for playlist collections (default: {DEFAULT_PLAYLIST_DIR_TEMPLATE}).")
    run.add_argument("--disc-dir-template", type=validate_disc_dir_template, default=None, help="Optional multi-disc subfolder template inserted when disc_total > 1 (e.g. 'CD{disc}', 'Disc {disc}').")
    run.add_argument("--explicit-tag", type=_template_tag_arg("--explicit-tag"), default=None, help=f"Badge text for Explicit releases/tracks in {{tag}} templates (default: {DEFAULT_EXPLICIT_TAG!r}; pass '' to disable).")
    run.add_argument("--clean-tag", type=_template_tag_arg("--clean-tag"), default=None, help=f"Badge text for Clean releases/tracks in {{tag}} templates (default: {DEFAULT_CLEAN_TAG!r}; pass '' to disable).")
    run.add_argument("--apple-master-tag", type=_template_tag_arg("--apple-master-tag"), default=None, help=f"Badge text for Apple Digital Master releases/tracks in {{tag}} templates (default: {DEFAULT_APPLE_MASTER_TAG!r}; pass '' to disable).")
    run.add_argument("--artwork-size", type=int, default=5000, help="Square artwork dimension in pixels (default: 5000).")
    run.add_argument("--artwork-format", type=_artwork_format_arg, default=DEFAULT_ARTWORK_FORMAT, help="Cover artwork image format: jpg (default) or png (jpeg is accepted as an alias for jpg).")
    run.add_argument("--no-metadata", action="store_true", help="Skip writing MP4 metadata tags.")
    artwork_group = run.add_mutually_exclusive_group()
    artwork_group.add_argument("--artwork", dest="no_artwork", action="store_false",
                               help="Fetch artwork for the selected outputs (default).")
    artwork_group.add_argument("--no-artwork", action="store_true",
                               help="Skip artwork retrieval, embedding and cover files.")
    run.set_defaults(no_artwork=False)
    run.add_argument("--no-faststart", action="store_true", help="Disable M4A faststart remuxing (moov before mdat).")
    lyrics_group = run.add_mutually_exclusive_group()
    lyrics_group.add_argument(
        "--lyrics",
        dest="fetch_lyrics",
        action="store_true",
        help="Fetch lyrics for the selected outputs (default).",
    )
    lyrics_group.add_argument(
        "--no-lyrics",
        dest="fetch_lyrics",
        action="store_false",
        help="Skip lyrics retrieval, embedding and lyrics files.",
    )
    run.set_defaults(fetch_lyrics=True)
    run.add_argument(
        "--source",
        choices=("subplayback", "enhanced-hls"),
        default="subplayback",
        help="Playback dispatch source (default: subplayback; music videos prefer enhanced-hls HLS and fall back to Classic).",
    )
    run.add_argument("-o", "--out", help="Output file path (single track) or directory (album/playlist/batch; default dir: downloads).")
    run.add_argument("--overwrite", action="store_true", help="Overwrite existing output files instead of refusing.")
    run.add_argument("--state", default=str(DEFAULT_STATE), help="Account state directory (default: state).")
    run.add_argument(
        "--store-state",
        default=None,
        help="Store profile directory (defaults to --state).",
    )
    run.add_argument(
        "--session",
        default=None,
        help="Optional store session JSON path (supports login session.json or <state>/store.json).",
    )
    run.add_argument(
        "--cert",
        default=None,
        help="Optional FPS certificate DER path (overrides auto-fetched cache at <state>/fps_cert.der).",
    )
    run.add_argument(
        "--concurrency",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help=f"Concurrent segment download workers ({MIN_CONCURRENCY}-{MAX_CONCURRENCY}, default: {DEFAULT_CONCURRENCY}).",
    )
    run.add_argument(
        "--relogin",
        action="store_true",
        help="Automatically re-authenticate once when the session expires (reads --password-file or prompts; never caches password).",
    )
    run.add_argument("--email", default=None, help="Account email used when --relogin is triggered.")
    run.add_argument("--password-file", default=None, help="Password file read on demand when --relogin is triggered.")
    run.add_argument("--two-factor", default=None, help="Optional 2FA code source for --relogin (file:<path> or cmd:<command>).")
    run.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    run.add_argument("--cacert", help="Custom CA certificate bundle path.")
    run.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    run.add_argument(
        "--skip-precheck",
        action="store_true",
        help="Skip the lightweight subscription precheck before playback dispatch.",
    )
    run.add_argument(
        "--lease",
        action="store_true",
        help="Manage a subscription playback lease (start -> auto-renew -> local stop) during subplayback runs.",
    )
    run.add_argument("--subtitles", choices=("off", "embed", "sidecar"), default="sidecar", help="Subtitle handling for video radio streams that expose a SUBTITLES track: off, embed (falls back to sidecar), or sidecar (default).")
    run.add_argument("--duration", type=float, default=None, help="Recording duration cap in seconds for radio station URLs (default: full episode for VOD, 30s for live streams).")
    run.add_argument("--limit", type=int, default=None, help=f"Number of tracks to fetch from a tracks-based radio station URL (default: {DEFAULT_RADIO_TRACK_LIMIT}).")
    run.add_argument("--muxer", choices=("none", "auto"), default="none", help="Audio/video muxer backend for dual-track output: \"none\" uses the pure-Python muxer (default, no ffmpeg needed); \"auto\" prefers the pure-Python muxer and falls back to ffmpeg when it fails.")
    progressive_group = run.add_mutually_exclusive_group()
    progressive_group.add_argument("--progressive", dest="progressive", action="store_true", help="Defragment fragmented MP4 output into a seekable progressive M4A/MP4 (default, no ffmpeg needed).")
    progressive_group.add_argument("--no-progressive", dest="progressive", action="store_false", help="Keep raw fragmented MP4 (moof/mdat) output without defragmentation.")
    run.set_defaults(progressive=True)
    resume_group = run.add_mutually_exclusive_group()
    resume_group.add_argument("--resume", dest="resume", action="store_true", help="Resume large single-file/Classic downloads from the last complete MP4 box in the existing .part file (default).")
    resume_group.add_argument("--no-resume", dest="resume", action="store_false", help="Always restart large downloads from scratch.")
    run.set_defaults(resume=True)
    run.add_argument("--no-fsync", dest="fsync", action="store_false", help="Skip fsync of finished files and sidecars (default: fsync on).")
    run.set_defaults(fsync=True)
    run.add_argument("--song-concurrency", type=int, default=4, help="Concurrent tracks in a collection or batch (1-8, default: 4; 1 or --lease = serial).")
    inspect_group = run.add_mutually_exclusive_group()
    inspect_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Resolve links, catalog, and variant selection without downloading media or writing files.",
    )
    inspect_group.add_argument(
        "--list-variants",
        action="store_true",
        help="List available stream variants (bitrate/codecs) for each target track and exit.",
    )
    run.set_defaults(func=_run)

    radio = sub.add_parser("radio", help="Download a radio episode, fetch tracks from a station, or record a live-radio stream.")
    radio.add_argument("station", help="Station ID (e.g. ra.978194965) or full station URL.")
    radio.add_argument("--duration", type=float, default=None, help="Recording duration cap in seconds (default: full episode for VOD, 30s for live streams).")
    radio.add_argument("--limit", type=int, default=DEFAULT_RADIO_TRACK_LIMIT, help=f"Number of tracks to fetch from a tracks-based station (default: {DEFAULT_RADIO_TRACK_LIMIT}).")
    radio.add_argument("--quality", type=_quality_arg, default="auto", help="Preferred audio quality: %s, or an HLS audio group id (e.g. audio-alac-stereo-192000-24, audio-HE-stereo-64); default: auto." % ", ".join(SUPPORTED_QUALITIES))
    radio.add_argument("--subtitles", choices=("off", "embed", "sidecar"), default="sidecar", help="Subtitle handling for video radio streams that expose a SUBTITLES track: off, embed (falls back to sidecar; pure-Python muxer has no mov_text), or sidecar (default).")
    radio.add_argument("--video-quality", choices=SUPPORTED_VIDEO_QUALITIES, default="best", help="Preferred video quality for video radio episodes/streams (default: best).")
    radio.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY, help=f"Concurrent segment downloads ({MIN_CONCURRENCY}-{MAX_CONCURRENCY}, default: {DEFAULT_CONCURRENCY}).")
    radio.add_argument("--storefront", default=None, help="Optional two-letter catalog storefront code (defaults to session storefront).")
    radio.add_argument("-o", "--out", default=None, help="Output file path (.m4a/.mp4) or target directory.")
    radio.add_argument("--name-template", default=None, help="Filename template for tracks-based station downloads (default: '{artist} - {title}').")
    radio.add_argument("--playlist-name-template", default=None, help=f"Filename template for ordered playlist-style station downloads (default: {DEFAULT_PLAYLIST_NAME_TEMPLATE}).")
    radio.add_argument("--dir-template", type=validate_dir_template, default=None, help=f"Subdirectory template for collection output (default: {DEFAULT_DIR_TEMPLATE}).")
    radio.add_argument("--playlist-dir-template", type=validate_dir_template, default=None, help=f"Subdirectory template for playlist-style station output (default: {DEFAULT_PLAYLIST_DIR_TEMPLATE}).")
    radio.add_argument("--disc-dir-template", type=validate_disc_dir_template, default=None, help="Optional multi-disc subfolder template inserted when disc_total > 1 (e.g. 'CD{disc}').")
    radio.add_argument("--explicit-tag", type=_template_tag_arg("--explicit-tag"), default=None, help=f"Badge text for Explicit tracks in {{tag}} templates (default: {DEFAULT_EXPLICIT_TAG!r}; pass '' to disable).")
    radio.add_argument("--clean-tag", type=_template_tag_arg("--clean-tag"), default=None, help=f"Badge text for Clean tracks in {{tag}} templates (default: {DEFAULT_CLEAN_TAG!r}; pass '' to disable).")
    radio.add_argument("--apple-master-tag", type=_template_tag_arg("--apple-master-tag"), default=None, help=f"Badge text for Apple Digital Master tracks in {{tag}} templates (default: {DEFAULT_APPLE_MASTER_TAG!r}; pass '' to disable).")
    radio.add_argument("--overwrite", action="store_true", help="Overwrite an existing output file.")
    radio.add_argument("--artwork-size", type=int, default=5000, help="Square artwork dimension in pixels (default: 5000).")
    radio.add_argument("--artwork-format", type=_artwork_format_arg, default=DEFAULT_ARTWORK_FORMAT, help="Station cover artwork image format: jpg (default) or png (jpeg is accepted as an alias for jpg).")
    radio.add_argument("--no-metadata", action="store_true", help="Skip writing MP4 metadata tags.")
    radio.add_argument("--no-artwork", action="store_true", help="Skip downloading and embedding station artwork.")
    radio_lyrics_group = radio.add_mutually_exclusive_group()
    radio_lyrics_group.add_argument(
        "--lyrics",
        dest="fetch_lyrics",
        action="store_true",
        help="Fetch and embed TTML lyrics for tracks-based station downloads (default).",
    )
    radio_lyrics_group.add_argument(
        "--no-lyrics",
        dest="fetch_lyrics",
        action="store_false",
        help="Skip fetching lyrics for tracks-based station downloads.",
    )
    radio.set_defaults(fetch_lyrics=True)
    radio.add_argument("--no-faststart", action="store_true", help="Disable M4A/MP4 faststart remuxing (moov before mdat).")
    radio.add_argument("--state", default=str(DEFAULT_STATE), help="Account state directory (default: state).")
    radio.add_argument("--store-state", default=None, help="Store profile directory (defaults to --state).")
    radio.add_argument("--session", default=None, help="Path to a saved session.json or store.json file.")
    radio.add_argument("--cert", default=None, help="Optional FPS certificate DER file path.")
    radio.add_argument("--relogin", action="store_true", help="Re-authenticate automatically if the session has expired.")
    radio.add_argument("--email", default=None, help="Account email address for --relogin.")
    radio.add_argument("--password-file", default=None, help="Password file path for --relogin.")
    radio.add_argument("--two-factor", default=None, help="Optional 2FA code source for --relogin (file:<path> or cmd:<command>).")
    radio.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    radio.add_argument("--cacert", help="Custom CA certificate bundle path.")
    radio.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    radio.add_argument("--skip-precheck", action="store_true", help="Skip the lightweight subscription precheck.")
    radio_inspect = radio.add_mutually_exclusive_group()
    radio_inspect.add_argument("--dry-run", action="store_true", help="Resolve station, tracks, or stream variant without downloading.")
    radio_inspect.add_argument("--list-variants", action="store_true", help="List available radio stream variants (or station tracks) and exit.")
    radio.set_defaults(func=_radio)

    doctor = sub.add_parser("doctor", help="Inspect local capabilities or probe remote endpoints.")
    doctor.add_argument("--net", action="store_true", help="Probe remote endpoints over the network.")
    doctor.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    doctor.add_argument("--cacert", help="Custom CA certificate bundle path.")
    doctor.add_argument("--state", default=str(DEFAULT_STATE), help="Account/store state directory to inspect (default: state).")
    doctor.add_argument("--cert", default=None, help="Optional FPS certificate DER path to validate.")
    doctor.add_argument("--selftest", action="store_true", help="Run offline kotone SPC/GUID self-test checks.")
    doctor.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    doctor.set_defaults(func=_doctor)

    session_cmd = sub.add_parser(
        "session",
        help="Inspect local session summaries or verify session validity online.",
    )
    session_sub = session_cmd.add_subparsers(dest="session_command", required=True)

    session_show = session_sub.add_parser(
        "show",
        help="Summarize local session.json metadata without printing credential values.",
    )
    session_show.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Optional session JSON path or directory containing session.json.",
    )
    session_show.add_argument(
        "--session",
        default=None,
        help="Explicit store session JSON path (overrides --state).",
    )
    session_show.add_argument(
        "--state",
        default=str(DEFAULT_STATE),
        help="State directory containing session.json (default: state).",
    )
    session_show.set_defaults(func=_session_show)

    session_check = session_sub.add_parser(
        "check",
        help="Perform a lightweight online check (<=2 requests) of session validity.",
    )
    session_check.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Optional session JSON path or directory containing session.json.",
    )
    session_check.add_argument(
        "--session",
        default=None,
        help="Explicit store session JSON path (overrides --state).",
    )
    session_check.add_argument(
        "--state",
        default=str(DEFAULT_STATE),
        help="State directory containing session.json (default: state).",
    )
    session_check.add_argument(
        "--store-state",
        default=None,
        help="Optional store device profile directory containing device.json.",
    )
    session_check.add_argument("--proxy", help="HTTP/HTTPS proxy URL.")
    session_check.add_argument("--cacert", help="Custom CA certificate bundle path.")
    session_check.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification.")
    session_check.set_defaults(func=_session_check)

    repair_alac = sub.add_parser("repair-alac", help="Scan an ALAC MP4/M4A file and repair damaged escape frames.")
    repair_alac.add_argument("input", help="ALAC MP4/M4A file to scan or repair.")
    repair_alac.add_argument("--dry-run", action="store_true", help="Report damaged frames without writing any change.")
    repair_alac.add_argument("-o", "--out", default=None, help="Write the repaired copy here instead of editing the input in place.")
    repair_alac.add_argument("--order", type=int, default=16, help="Bilateral VAR model order (default: 16).")
    repair_alac.add_argument("--half-window", type=int, default=512, help="Context half-window in samples (default: 512).")
    repair_alac.add_argument("--no-tag", action="store_true", help="Skip embedding the ----:com.apple.iTunes:AlacBroken diagnostic tag.")
    repair_alac.set_defaults(func=_repair_alac)

    classic_cmd = sub.add_parser("classic", help="Offline Classic sinf2 key derivation and non-fragmented MP4/M4V/M4P decryption.")
    classic_sub = classic_cmd.add_subparsers(dest="classic_command", required=True)
    classic_d80 = classic_sub.add_parser(
        "media-d80",
        help="Store or show the per-account 384-byte Classic media VM seed.",
    )
    classic_d80.add_argument("--state", default=str(DEFAULT_STATE),
                             help="Account state directory (default: state).")
    classic_d80.add_argument("--set", dest="set_path", default=None,
                             help="384-byte seed file to install as <state>/media_d80.bin.")
    classic_d80.add_argument("--show", action="store_true",
                             help="Print the seed currently in effect (hex) and exit.")
    classic_d80.set_defaults(func=_classic_media_d80)
    classic_derive = classic_sub.add_parser("derive", help="Derive AES-128 key and IV from a Classic sinf2 DER payload.")
    classic_derive.add_argument("--sinf2", required=True, help="Path to a Classic sinf2 DER file.")
    classic_derive.add_argument("--track", choices=("audio", "video", "subtitle"), default="audio", help="Track type (default: audio).")
    classic_derive.add_argument("--state", default=None, help="Account state directory containing IC-Info.sids + device.json or media_d80.bin.")
    classic_derive.add_argument("--d80", default=None, help="384-byte per-account media seed file.")
    classic_derive.set_defaults(func=_classic_derive)
    classic_decrypt = classic_sub.add_parser("decrypt", help="Decrypt a non-fragmented Classic MP4/M4V/M4P file offline.")
    classic_decrypt.add_argument("input", help="Encrypted Classic .m4p/.m4v/.mp4 input file.")
    classic_decrypt.add_argument("-o", "--out", required=True, help="Decrypted output file path.")
    classic_decrypt.add_argument("--keys-json", default=None, help="JSON file with tracks.{audio,video,subtitle}.{key,iv}.")
    classic_decrypt.add_argument("--audio-sinf2", default=None, help="Classic audio sinf2 file.")
    classic_decrypt.add_argument("--video-sinf2", default=None, help="Classic video sinf2 file.")
    classic_decrypt.add_argument("--subtitle-sinf2", default=None, help="Classic subtitle sinf2 file.")
    classic_decrypt.add_argument("--audio-key", default=None, help="Audio AES-128 key hex.")
    classic_decrypt.add_argument("--audio-iv", default=None, help="Audio AES-128 IV hex.")
    classic_decrypt.add_argument("--video-key", default=None, help="Video AES-128 key hex.")
    classic_decrypt.add_argument("--video-iv", default=None, help="Video AES-128 IV hex.")
    classic_decrypt.add_argument("--subtitle-key", default=None, help="Subtitle AES-128 key hex.")
    classic_decrypt.add_argument("--subtitle-iv", default=None, help="Subtitle AES-128 IV hex.")
    classic_decrypt.add_argument("--state", default=None, help="Account state directory containing IC-Info.sids + device.json or media_d80.bin.")
    classic_decrypt.add_argument("--d80", default=None, help="384-byte per-account media seed file.")
    classic_decrypt.add_argument("--keep-boxes", action="store_true", help="Do not rewrite drms/drmi/p608/sinf box types.")
    classic_decrypt.add_argument("--overwrite", action="store_true", help="Overwrite an existing output file.")
    classic_decrypt.set_defaults(func=_classic_decrypt)

    for sub_p in (login, run, radio, doctor, session_check):
        sub_p.add_argument(
            "--timeout", type=float, default=None,
            help="HTTP request timeout in seconds (default: 30.0, doctor/session check: 15.0).",
        )
        sub_p.add_argument(
            "--retries", type=int, default=DEFAULT_RETRIES,
            help="Max automatic retries for idempotent GET/HEAD connection/read-timeout errors (default: 8).",
        )
    _attach_logging_to_subparsers(parser)
    if config is not None:
        apply_config_to_parser(parser, config)
    return parser


def _format_repair_alac(summary: dict[str, Any]) -> str:
    """Return a one-line human summary of a repair-alac run."""
    if not summary.get('damaged'):
        return 'repair-alac: %d frame(s) scanned, no damage found' % summary['frames']
    if summary.get('dry_run'):
        return 'repair-alac: %d damaged frame(s) found (dry run, nothing written)' % summary['damaged']
    return 'repair-alac: repaired %d/%d damaged frame(s) -> %s' % (
        summary['repaired'], summary['damaged'], summary.get('output', ''),
    )


def _repair_alac(args) -> int:
    """Scan or repair a local ALAC file (``hiro repair-alac``)."""
    path = Path(args.input)
    if not path.is_file():
        raise ConfigError('input file not found', path=str(path))
    scan = scan_alac_file(path)
    summary: dict[str, Any] = {
        'path': str(path),
        'container': scan.container_kind,
        'frames': scan.total_frames,
        'escape_frames': scan.escape_frames,
        'damaged': len(scan.damaged_frames),
        'repaired': 0,
        'dry_run': bool(getattr(args, 'dry_run', False)),
    }
    if summary['damaged']:
        if summary['dry_run']:
            summary['alac_broken'] = format_alac_broken_tag(
                scan, checked_at=datetime.now(timezone.utc), by='hiro',
            )
        else:
            out = getattr(args, 'out', None)
            report = repair_alac_file(
                path, out,
                order=int(getattr(args, 'order', 16)),
                half_window=int(getattr(args, 'half_window', 512)),
            )
            target_out = Path(out) if out else path
            alac_broken = format_alac_broken_tag(
                report, checked_at=datetime.now(timezone.utc), by='hiro',
            )
            if alac_broken and not getattr(args, 'no_tag', False):
                write_alac_broken_tag(target_out, alac_broken)
            summary['repaired'] = report.repaired_count
            summary['output'] = str(target_out)
            if alac_broken:
                summary['alac_broken'] = alac_broken
    emit_action_output(args, summary, _format_repair_alac(summary))
    return 0


def _classic_media_d80(args) -> int:
    from . import classic, classic_seed
    from .backends.port import load_profile

    state_dir = Path(args.state).expanduser()
    stored = state_dir / 'media_d80.bin'
    if args.set_path:
        source = Path(args.set_path).expanduser()
        if not source.is_file():
            raise ConfigError('seed file not found', path=str(source))
        raw = source.read_bytes()
        if len(raw) != classic.MEDIA_D80_SIZE:
            raise ConfigError(
                f'seed must be {classic.MEDIA_D80_SIZE} bytes', got=len(raw), path=str(source),
            )
        state_dir.mkdir(parents=True, exist_ok=True)
        stored.write_bytes(raw)
        payload = {'stored': str(stored), 'bytes': len(raw), 'seed': raw.hex()}
        emit_action_output(
            args, payload,
            f"classic media-d80: installed {len(raw)} B -> {stored}",
        )
        return 0

    # Validate dynamic IC-Info.sids + device.json inputs without lying about corrupt files.
    sids_path = state_dir / 'IC-Info.sids'
    device_path = state_dir / 'device.json'
    dynamic_ok = False
    dynamic_error: str | None = None
    if sids_path.is_file() and device_path.is_file():
        try:
            sids_bytes = classic_seed.validate_sids_framing(sids_path.read_bytes())
            profile = load_profile(device_path)
            classic_seed.validate_account_material(
                sids_bytes, profile.android_id, profile.state.profile_data,
            )
            dynamic_ok = True
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            dynamic_error = str(exc)

    # Validate static media_d80.bin fallback, then env override, then process-level binding.
    current: bytes | None = None
    fallback_source = 'unconfigured'
    stored_error: str | None = None
    if stored.is_file():
        try:
            current = classic.read_media_d80_file(stored)
            fallback_source = 'account file'
        except (OSError, ValueError) as exc:
            stored_error = str(exc)
    if current is None:
        try:
            env_seed, env_src = classic.read_media_d80_env()
            if env_seed is not None and env_src is not None:
                current = env_seed
                fallback_source = env_src
        except (OSError, ValueError) as exc:
            if stored_error is None:
                stored_error = str(exc)
    if current is None:
        bound = classic.media_d80()
        if bound is not None:
            current = bound
            fallback_source = 'process binding'

    effective_source = 'dynamic (IC-Info.sids)' if dynamic_ok else fallback_source
    # Dynamic derivation depends on each sinf2's metadata, so there is no single
    # dynamic seed to print; expose any static fallback separately instead of
    # presenting it as the effective seed.
    effective_seed = None if dynamic_ok else current
    payload = {
        'source': effective_source,
        'stored': str(stored) if stored.is_file() else None,
        'stored_error': stored_error,
        'account_sids': str(sids_path) if dynamic_ok else None,
        'account_sids_error': dynamic_error,
        'fallback_source': fallback_source,
        'fallback_seed': current.hex() if current is not None else None,
        'bytes': len(effective_seed) if effective_seed is not None else 0,
        'seed': effective_seed.hex() if effective_seed is not None else None,
    }
    if dynamic_ok:
        seed_desc = f"per-sinf2 seed (fallback: {fallback_source})"
    elif effective_seed is not None:
        seed_desc = f"{effective_seed[:8].hex()}...{effective_seed[-8:].hex()}"
    else:
        seed_desc = 'none'
    diagnostics = [d for d in (
        f"invalid IC-Info.sids/device.json: {dynamic_error}" if dynamic_error else None,
        f"invalid media_d80.bin: {stored_error}" if stored_error else None,
    ) if d]
    diag_suffix = f" ({'; '.join(diagnostics)})" if diagnostics else ''
    emit_action_output(
        args, payload,
        f"classic media-d80: {effective_source} | {seed_desc}{diag_suffix}",
    )
    return 0


def _seed_context_from_args(args):
    from . import classic, classic_seed
    from .backends.port import load_profile

    d80_arg = getattr(args, "d80", None)
    state_arg = getattr(args, "state", None)
    if d80_arg:
        d80_path = Path(d80_arg).expanduser()
        if not d80_path.is_file():
            raise ConfigError('d80 seed file not found', path=str(d80_path))
        try:
            seed = classic.read_media_d80_file(d80_path)
        except (OSError, ValueError) as exc:
            raise ConfigError('invalid d80 seed file', path=str(d80_path), detail=str(exc)) from exc
        return classic_seed.ClassicSeedContext(fallback_seed=seed)
    if state_arg:
        state_dir = Path(state_arg).expanduser()
        if not state_dir.is_dir():
            raise ConfigError('state directory not found', path=str(state_dir))
        fallback_seed: bytes | None = None
        seed_path = state_dir / 'media_d80.bin'
        if seed_path.is_file():
            try:
                fallback_seed = classic.read_media_d80_file(seed_path)
            except (OSError, ValueError) as exc:
                raise ConfigError('invalid media_d80.bin in state directory', path=str(seed_path), detail=str(exc)) from exc
        else:
            try:
                fallback_seed, _env_src = classic.read_media_d80_env()
            except (OSError, ValueError):
                fallback_seed = None
        account_material: tuple[bytes, str, bytes] | None = None
        sids_path = state_dir / 'IC-Info.sids'
        device_path = state_dir / 'device.json'
        if sids_path.is_file() and device_path.is_file():
            try:
                profile = load_profile(device_path)
                account_material = classic_seed.validate_account_material(
                    sids_path.read_bytes(), profile.android_id, profile.state.profile_data,
                )
            except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                raise ConfigError('invalid Classic account seed inputs in state directory', path=str(state_dir), detail=str(exc)) from exc
        return classic_seed.ClassicSeedContext(
            account_material=account_material,
            fallback_seed=fallback_seed,
        )
    return None


def _classic_derive(args) -> int:
    from .classic import derive_track_key_iv
    seed_ctx = _seed_context_from_args(args)
    sinf2_path = Path(args.sinf2).expanduser()
    if not sinf2_path.is_file():
        raise ConfigError('sinf2 file not found', path=str(sinf2_path))
    sinf2_bytes = sinf2_path.read_bytes()
    key, iv, steps = (
        derive_track_key_iv(sinf2_bytes, track=args.track, seed_context=seed_ctx)
        if seed_ctx is not None
        else derive_track_key_iv(sinf2_bytes, track=args.track)
    )
    payload = {
        'track': args.track,
        'key': key.hex(),
        'iv': iv.hex(),
        'steps': steps,
        'sinf2_bytes': len(sinf2_bytes),
    }
    emit_action_output(
        args,
        payload,
        f"classic derive: track={args.track} | key={payload['key']} | iv={payload['iv']} | sinf2={len(sinf2_bytes)} B",
    )
    return 0


def _classic_decrypt(args) -> int:
    from .classic import derive_track_key_iv
    seed_ctx = _seed_context_from_args(args)
    from .media import decrypt_classic_mp4
    from .media_pipeline import _check_output_target, _cleanup_part, _commit_part, part_path_for

    src = Path(args.input).expanduser()
    if not src.is_file():
        raise ConfigError('input file not found', path=str(src))
    target = Path(args.out).expanduser()
    _check_output_target(target, overwrite=bool(args.overwrite))

    keys_by_track: dict[str, tuple[bytes, bytes]] = {}
    if getattr(args, 'keys_json', None):
        meta_path = Path(args.keys_json).expanduser()
        if not meta_path.is_file():
            raise ConfigError('keys JSON file not found', path=str(meta_path))
        meta = json.loads(meta_path.read_text(encoding='utf-8'))
        tracks_map = meta.get('tracks', meta) if isinstance(meta, dict) else {}
        for name in ('audio', 'video', 'subtitle'):
            entry = tracks_map.get(name) if isinstance(tracks_map, dict) else None
            if isinstance(entry, dict) and entry.get('key') and entry.get('iv'):
                keys_by_track[name] = (bytes.fromhex(entry['key']), bytes.fromhex(entry['iv']))

    for name in ('audio', 'video', 'subtitle'):
        sinf_arg = getattr(args, f'{name}_sinf2', None)
        if sinf_arg:
            p = Path(sinf_arg).expanduser()
            if not p.is_file():
                raise ConfigError(f'{name} sinf2 file not found', path=str(p))
            k, iv, _steps = (
                derive_track_key_iv(p.read_bytes(), track=name, seed_context=seed_ctx)
                if seed_ctx is not None
                else derive_track_key_iv(p.read_bytes(), track=name)
            )
            keys_by_track[name] = (k, iv)
        k_hex = getattr(args, f'{name}_key', None)
        iv_hex = getattr(args, f'{name}_iv', None)
        if k_hex or iv_hex:
            if not (k_hex and iv_hex):
                raise ConfigError(f'--{name}-key and --{name}-iv must be supplied together')
            keys_by_track[name] = (bytes.fromhex(k_hex), bytes.fromhex(iv_hex))

    if not keys_by_track:
        raise ConfigError('provide --keys-json, --<track>-sinf2, or --<track>-key/--<track>-iv')

    raw = src.read_bytes()
    plaintext, stats = decrypt_classic_mp4(raw, keys_by_track, patch_boxes=not bool(args.keep_boxes))
    target.parent.mkdir(parents=True, exist_ok=True)
    part = part_path_for(target)
    try:
        part.write_bytes(plaintext)
        _commit_part(part, target, overwrite=bool(args.overwrite))
    except BaseException:
        _cleanup_part(part)
        raise
    payload = {
        'input': str(src),
        'output': str(target),
        'tracks_decrypted': stats['tracks_decrypted'],
        'boxes_patched': stats['boxes_patched'],
        'bytes': stats['total_bytes'],
    }
    tracks_desc = ",".join(f"{k}:{v}" for k, v in stats['tracks_decrypted'].items()) or "0"
    raw_patched = stats['boxes_patched']
    if isinstance(raw_patched, dict):
        patched_desc = ",".join(f"{k}:{v}" for k, v in raw_patched.items() if v) or "0"
    else:
        patched_desc = str(raw_patched)
    emit_action_output(
        args,
        payload,
        f"classic decrypt: {target} | {format_bytes(stats['total_bytes'])} | tracks={tracks_desc} | boxes_patched={patched_desc}",
    )
    return 0

def _cli_has_out_flag(argv: list[str]) -> bool:
    for token in argv:
        if token == '--':
            break
        if token in ('-o', '--out') or token.startswith('--out='):
            return True
        if token.startswith('-o') and not token.startswith('--') and len(token) > 2:
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments, dispatch the selected subcommand, and return a process exit code."""
    try:
        config_path = extract_config_flag(argv)
        config = load_config(config_path)
    except HiroError as error:
        setup_logging(verbose=False, quiet=False)
        _log.error("{}", error)
        return 2
    parser = build_parser(config=config)
    args = parser.parse_args(argv)
    out_from_config = False
    if not config.is_empty:
        cmd_path: tuple[str, ...] = (args.command,)
        sub_cmd = getattr(args, f"{args.command}_command", None)
        if isinstance(sub_cmd, str) and sub_cmd:
            cmd_path = (args.command, sub_cmd)
        cmd_values = config.values_for(cmd_path)
        raw_tokens = list(sys.argv[1:] if argv is None else argv)
        if "-v" not in raw_tokens and "--verbose" not in raw_tokens and "verbose" in cmd_values:
            args.verbose = bool(cmd_values["verbose"])
        if "-q" not in raw_tokens and "--quiet" not in raw_tokens and "quiet" in cmd_values:
            args.quiet = bool(cmd_values["quiet"])
        if "out" in cmd_values and not _cli_has_out_flag(raw_tokens):
            out_from_config = True
    args._out_from_config = out_from_config
    setup_logging(
        verbose=bool(getattr(args, 'verbose', False)),
        quiet=bool(getattr(args, 'quiet', False)),
    )
    if config.path is not None:
        _log.debug("loaded config: {}", config.path)
    try:
        return args.func(args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1
    except HiroError as error:
        _log.error("{}", error)
        return 2
    except Exception as exc:  # boundary: report and fail cleanly
        _log.error("{}", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())