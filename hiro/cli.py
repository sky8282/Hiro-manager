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
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from . import m3u8 as m3u8_mod
from .config import HiroConfig, apply_config_to_parser, extract_config_flag, load_config
from .device_cli import register_device_commands
from .errors import ConfigError, FpsError, HiroError, LinkError, PlaylistError, service_error_hint
from .live import (
    CatalogTrack,
    extract_dispatch_metadata,
    request_developer_token,
    request_master_playlist,
    request_media_user_token,
)
from .log import emit_action_output, format_bytes, get_logger, print_json, redact_text, sanitize_url, setup_logging
from .media_pipeline import DEFAULT_CONCURRENCY, MAX_CONCURRENCY, MIN_CONCURRENCY, validate_concurrency
from .net import DEFAULT_RETRIES
from .radio import (
    DEFAULT_RADIO_DURATION,
    DEFAULT_RADIO_TRACK_LIMIT,
    validate_radio_duration,
    validate_radio_track_limit,
)
from .runtime import (
    Runtime,
    _LoggingHttpProxy,
    _is_collection_link,
    _is_directory_output,
    _merge_catalog_tracks,
    _track_filename,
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
    DEFAULT_NAME_TEMPLATE,
    SUPPORTED_QUALITIES,
    SUPPORTED_VIDEO_QUALITIES,
    StoreLink,
    parse_link,
    parse_track_selection,
    read_batch_file,
    select_tracks,
    validate_name_template,
    validate_quality,
    validate_video_quality,
)

DEFAULT_STATE = Path('state')
_log = get_logger('cli')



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
            art_ok = sum(1 for item in succ_items if item.get("artwork_embedded"))
            lyr_ok = sum(1 for item in succ_items if item.get("lyrics_status") == "embedded")
            parts.append(f"artwork={art_ok}/{len(succ_items)}")
            parts.append(f"lyrics={lyr_ok}/{len(succ_items)}")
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
        parts.append(f"artwork={'yes' if summary.get('artwork_embedded') else 'no'}")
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
) -> Path:
    """Compute single-track output path without creating directories on disk."""
    if out is None:
        if name_template is not None:
            return Path(_track_filename(adam_id, kind, track=track, name_template=name_template))
        return Path('out.mp4')
    raw = str(out)
    path = Path(raw).expanduser()
    if _is_directory_output(out):
        return path / _track_filename(adam_id, kind, track=track, name_template=name_template)
    return path


def _resolve_master_for_track(runtime: Runtime, ctx: dict, adam_id: str) -> tuple[str, m3u8_mod.MasterPlaylist | dict[str, Any], CatalogTrack | None]:
    """Resolve master playlist and variants for a track without fetching media segments."""
    normalized_source = ctx['normalized_source']
    store_profile = ctx['store_profile']
    traced_http = ctx['traced_http']
    client = ctx['client']

    amd_retried = False
    while True:
        session = ctx['session']
        if normalized_source == 'subplayback':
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
            cdn_headers = {}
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
            except (FpsError, PlaylistError) as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None and runtime._handle_session_expired(ctx, failure_info, source_error=exc):
                    continue
                raise
            dispatch_meta = None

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
    video_quality = validate_video_quality(getattr(args, 'video_quality', 'best') or 'best')
    tracks_spec = kwargs.get('tracks')
    if tracks_spec is not None:
        parse_track_selection(tracks_spec)
    name_template = kwargs.get('name_template')
    if name_template is not None:
        validate_name_template(name_template)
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
            )
            print_json(radio_summary)
            return 0

    failed: list[dict] = []
    collections: list[dict] = []
    queue: list[tuple[StoreLink, str, CatalogTrack | None, str]] = []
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
        if link.kind == 'artist':
            raise LinkError(
                'artist links are not directly downloadable; provide an album, playlist, or song link',
                kind=link.kind,
                id=link.resource_id,
            )
        if _is_collection_link(link):
            is_collection_or_batch = True
            collection = runtime._resolve_catalog(ctx, link)
            selected = select_tracks(collection.tracks, tracks_spec)
            collections.append({**collection.to_dict(), 'selected_tracks': len(selected)})
            for track in selected:
                track_link = StoreLink(
                    kind='music-video' if track.kind in ('music-video', 'music-videos') else 'song',
                    resource_id=track.adam_id,
                    storefront=collection.storefront,
                    url=link.url,
                    track_id=track.adam_id,
                )
                queue.append((track_link, track.adam_id, track, track.kind))
        else:
            adam_id = link.track_id or link.resource_id
            if tracks_spec is not None:
                select_tracks([adam_id], tracks_spec)
            single_meta = runtime._resolve_song_meta(ctx, link, adam_id)
            queue.append((link, adam_id, single_meta, link.kind))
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
            if link.kind == 'artist':
                err_msg = 'artist links are not directly downloadable; provide an album, playlist, or song link'
                _log.error('batch input unsupported ({}): {}', link.resource_id, err_msg)
                failed.append({
                    'url': link.url,
                    'adam_id': link.resource_id,
                    'title': '',
                    'error_type': 'LinkError',
                    'error': err_msg,
                })
                continue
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
                for track in selected:
                    track_link = StoreLink(
                        kind='music-video' if track.kind in ('music-video', 'music-videos') else 'song',
                        resource_id=track.adam_id,
                        storefront=collection.storefront,
                        url=link.url,
                        track_id=track.adam_id,
                    )
                    queue.append((track_link, track.adam_id, track, track.kind))
            else:
                adam_id = link.track_id or link.resource_id
                single_meta = runtime._resolve_song_meta(ctx, link, adam_id)
                queue.append((link, adam_id, single_meta, link.kind))

    out_dir: Path | None = None
    if not list_variants and is_collection_or_batch:
        out_dir = Path('out') if args.out is None else Path(args.out).expanduser()
        if out_dir.exists() and not out_dir.is_dir():
            raise ConfigError(
                'output path for album/playlist/batch download must be a directory',
                path=str(out_dir),
            )

    entries: list[dict] = []
    used_names: set[str] = set()
    for pos, (track_link, adam_id, track_meta, kind) in enumerate(queue, 1):
        try:
            master_url, master, dispatch_meta = _resolve_master_for_track(runtime, ctx, adam_id)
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
                    if is_collection_or_batch:
                        naming_track = merged if merged is not None else CatalogTrack(adam_id=adam_id, kind=kind)
                        assert out_dir is not None
                        target = _unique_batch_target(out_dir, naming_track, effective_template, used_names)
                    else:
                        out_is_dir = _is_directory_output(args.out)
                        target = _plan_single_output_path(
                            args.out, adam_id, track_link.kind, track=merged,
                            name_template=effective_template if (out_is_dir or name_template is not None) else None,
                        )
                    chosen_desc = describe_classic_asset(chosen_asset)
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
            elif not isinstance(master, m3u8_mod.MasterPlaylist):
                raise PlaylistError('unexpected master playlist object')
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
            else:
                selected_variant = master.by_quality(quality)
                if selected_variant is None:
                    raise PlaylistError('no variant matches the requested quality', quality=quality)
                if is_collection_or_batch:
                    naming_track = merged if merged is not None else CatalogTrack(adam_id=adam_id, kind=kind)
                    assert out_dir is not None
                    target = _unique_batch_target(out_dir, naming_track, effective_template, used_names)
                else:
                    out_is_dir = _is_directory_output(args.out)
                    target = _plan_single_output_path(
                        args.out,
                        adam_id,
                        track_link.kind,
                        track=merged,
                        name_template=effective_template if (out_is_dir or name_template is not None) else None,
                    )
                _log.info(
                    'dry-run: {}/{} id={}{} quality={} ({}, {} kbps) -> {}',
                    pos,
                    len(queue),
                    adam_id,
                    f' title={title!r}' if title else '',
                    quality,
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
                    'quality': quality,
                    'selected_variant': _serialize_variant(selected_variant),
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
        summary = {
            'mode': 'dry-run',
            'dry_run': True,
            'source': ctx['normalized_source'],
            'inputs': url_list,
            'collections': collections,
            'quality': quality,
            'name_template': effective_template,
            'output_dir': str(out_dir) if out_dir is not None else None,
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
    if getattr(args, 'no_metadata', False):
        kwargs['embed_metadata'] = False
    if getattr(args, 'no_artwork', False):
        kwargs['embed_artwork'] = False
    if getattr(args, 'artwork_size', None) is not None and args.artwork_size != 600:
        kwargs['artwork_size'] = args.artwork_size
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
    if getattr(args, 'artwork_size', None) is not None and args.artwork_size != 600:
        kwargs['artwork_size'] = args.artwork_size
    if getattr(args, 'no_faststart', False):
        kwargs['faststart'] = False
    if getattr(args, 'video_quality', None) and args.video_quality != 'best':
        kwargs['video_quality'] = args.video_quality
    if getattr(args, 'name_template', None):
        kwargs['name_template'] = validate_name_template(args.name_template)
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
    run.add_argument("--quality", choices=SUPPORTED_QUALITIES, default="alac", help="Preferred audio quality (default: alac).")
    run.add_argument("--video-quality", choices=SUPPORTED_VIDEO_QUALITIES, default="best", help="Preferred video quality for music-video/Classic assets (default: best).")
    run.add_argument("--name-template", default=None, help=f"Filename template for directory/batch output (default: {DEFAULT_NAME_TEMPLATE}).")
    run.add_argument("--artwork-size", type=int, default=600, help="Square artwork dimension in pixels (default: 600).")
    run.add_argument("--no-metadata", action="store_true", help="Skip writing MP4 metadata tags.")
    run.add_argument("--no-artwork", action="store_true", help="Skip downloading and embedding cover artwork.")
    run.add_argument("--no-faststart", action="store_true", help="Disable M4A faststart remuxing (moov before mdat).")
    lyrics_group = run.add_mutually_exclusive_group()
    lyrics_group.add_argument(
        "--lyrics",
        dest="fetch_lyrics",
        action="store_true",
        help="Fetch TTML lyrics via apiToken -> createAmpToken (cached in session.json) and embed the lyr tag (default).",
    )
    lyrics_group.add_argument(
        "--no-lyrics",
        dest="fetch_lyrics",
        action="store_false",
        help="Skip fetching and embedding TTML lyrics.",
    )
    run.set_defaults(fetch_lyrics=True)
    run.add_argument(
        "--source",
        choices=("subplayback", "enhanced-hls"),
        default="subplayback",
        help="Playback dispatch source (default: subplayback).",
    )
    run.add_argument("-o", "--out", help="Output file path (single track) or directory (album/playlist/batch; default dir: out).")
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
    run.add_argument("--duration", type=float, default=None, help="Recording duration cap in seconds for radio station URLs (default: full episode for VOD, 30s for live streams).")
    run.add_argument("--limit", type=int, default=None, help=f"Number of tracks to fetch from a tracks-based radio station URL (default: {DEFAULT_RADIO_TRACK_LIMIT}).")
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
    radio.add_argument("--quality", choices=SUPPORTED_QUALITIES, default="auto", help="Preferred audio quality (default: auto).")
    radio.add_argument("--video-quality", choices=SUPPORTED_VIDEO_QUALITIES, default="best", help="Preferred video quality for video radio episodes/streams (default: best).")
    radio.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY, help=f"Concurrent segment downloads ({MIN_CONCURRENCY}-{MAX_CONCURRENCY}, default: {DEFAULT_CONCURRENCY}).")
    radio.add_argument("--storefront", default=None, help="Optional two-letter catalog storefront code (defaults to session storefront).")
    radio.add_argument("-o", "--out", default=None, help="Output file path (.m4a/.mp4) or target directory.")
    radio.add_argument("--name-template", default=None, help="Filename template for tracks-based station downloads (default: '{artist} - {title}').")
    radio.add_argument("--overwrite", action="store_true", help="Overwrite an existing output file.")
    radio.add_argument("--artwork-size", type=int, default=600, help="Square artwork dimension in pixels (default: 600).")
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

    classic_cmd = sub.add_parser("classic", help="Offline Classic sinf2 key derivation and non-fragmented MP4/M4V/M4P decryption.")
    classic_sub = classic_cmd.add_subparsers(dest="classic_command", required=True)
    classic_derive = classic_sub.add_parser("derive", help="Derive AES-128 key and IV from a Classic sinf2 DER payload.")
    classic_derive.add_argument("--sinf2", required=True, help="Path to a Classic sinf2 DER file.")
    classic_derive.add_argument("--track", choices=("audio", "video", "subtitle"), default="audio", help="Track type (default: audio).")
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
    classic_decrypt.add_argument("--keep-boxes", action="store_true", help="Do not rewrite drms/drmi/sinf box types.")
    classic_decrypt.add_argument("--overwrite", action="store_true", help="Overwrite an existing output file.")
    classic_decrypt.set_defaults(func=_classic_decrypt)

    for sub_p in (login, run, radio, doctor, session_check):
        sub_p.add_argument(
            "--timeout", type=float, default=None,
            help="HTTP request timeout in seconds (default: 30.0, doctor/session check: 15.0).",
        )
        sub_p.add_argument(
            "--retries", type=int, default=DEFAULT_RETRIES,
            help="Max automatic retries for idempotent GET/HEAD connection/read-timeout errors (default: 2).",
        )
    _attach_logging_to_subparsers(parser)
    if config is not None:
        apply_config_to_parser(parser, config)
    return parser


def _classic_derive(args) -> int:
    from .classic import derive_track_key_iv
    sinf2_path = Path(args.sinf2).expanduser()
    if not sinf2_path.is_file():
        raise ConfigError('sinf2 file not found', path=str(sinf2_path))
    sinf2_bytes = sinf2_path.read_bytes()
    key, iv, steps = derive_track_key_iv(sinf2_bytes, track=args.track)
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
            k, iv, _steps = derive_track_key_iv(p.read_bytes(), track=name)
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