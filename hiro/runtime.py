"""High-level session runtime orchestrating auth, catalog lookup, and media decryption."""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, cast
from urllib.parse import urlparse

from .backends import get_backend
from .backends.port import (
    DeviceProfile,
    import_state_directory,
    load_profile,
    load_store_session,
    make_store_client,
    open_sap as open_sap_via_port,
    require_store_profile,
)
from .auth_types import SessionProfile
from .errors import ConfigError, FpsError, LinkError, PlaylistError, service_error_hint
from .log import format_bytes, get_logger, mask_dsid, sanitize_url
from .media import TrackMetadata
from .media_pipeline import (
    DEFAULT_CONCURRENCY,
    download_and_decrypt_classic,
    download_and_decrypt_segments,
    segment_progress_context,
    validate_concurrency,
)
from . import m3u8 as playlist_mod
from .live import (
    BUNDLE_VERSION,
    CatalogTrack,
    acquire_amp_tokens,
    is_api_token_fresh,
    DEFAULT_ARTWORK_SIZE,
    FPS_CERT_URL,
    dispatch_classic_assets,
    dispatch_hls_playlist_url,
    download_and_decrypt,
    extract_dispatch_metadata,
    extract_dispatch_verification_meta,
    fetch_amp_lyrics,
    fetch_artwork,
    fetch_fps_certificate,
    fetch_media_playlist,
    fetch_media_playlist_with_info,
    inspect_mp4_artifact,
    verify_downloaded_artifact,
    request_ckc,
    request_developer_token,
    request_master_playlist,
    request_media_user_token,
    resolve_catalog_tracks,
    resolve_song_metadata,
    select_variant,
    storefront_country_code,
)
from .radio import (
    DEFAULT_RADIO_DURATION,
    DEFAULT_RADIO_TRACK_LIMIT,
    RADIO_DEFAULT_EVENT,
    fetch_radio_certificate,
    fetch_radio_play_asset,
    fetch_station_info,
    fetch_station_next_tracks,
    is_geoblocked_radio_url,
    normalize_station_id,
    parse_radio_media_playlist,
    record_radio_dual_stream,
    record_radio_stream,
    resolve_radio_playlist,
    validate_radio_duration,
    validate_radio_track_limit,
)
from .net import DEFAULT_RETRIES, Clock, HttpClient, Response
from .session import (
    classify_session_failure,
    format_session_expired_guidance,
    format_subscription_error,
    inspect_relogin_readiness,
    precheck_subscription,
    read_session_amp_tokens,
    session_path_for,
    update_session_amp_tokens,
    write_run_session,
)
from .subplayback import (
    DEFAULT_LEASE_RENEW_BUFFER_SECONDS,
    LeaseState,
    content_key as dispatch_content_key,
    dispatch_document,
    format_dispatch_failure,
    is_amd_clock_retryable,
    lease_renew,
    lease_start,
    lease_stop,
    playlist_url as dispatch_playlist_url,
)
from .tokens import scrape_developer_token
from .urls import (
    DEFAULT_NAME_TEMPLATE,
    StoreLink,
    format_track_filename,
    parse_link,
    parse_track_selection,
    sanitize_filename,
    select_tracks,
    validate_name_template,
    validate_quality,
    validate_video_quality,
)


_DEFAULT_FETCH_MEDIA_PLAYLIST = fetch_media_playlist

_CLOCK_AUTH_HOSTS = frozenset({
    'play.itunes.apple.com',
    'buy.itunes.apple.com',
    'init.itunes.apple.com',
    'auth.itunes.apple.com',
    'gsa.apple.com',
    'idmsa.apple.com',
    'setup.icloud.com',
})
_CLOCK_AUTH_HOST_RE = re.compile(
    r'^p\d+-(?:buy|play|auth)\.itunes\.apple\.com$',
    re.IGNORECASE,
)


def _iter_response_headers(response: object):
    raw = getattr(response, 'raw_headers', None)
    if raw:
        return raw
    headers = getattr(response, 'headers', None)
    if isinstance(headers, dict):
        return headers.items()
    return ()


def _is_clock_authoritative_response(req_url: str, response: object) -> bool:
    """Return True only when ``req_url``/``response`` is a non-cached store/auth endpoint safe for OTP clock sync."""
    host = (urlparse(str(req_url)).hostname or '').lower()
    if not host:
        return False
    if host not in _CLOCK_AUTH_HOSTS and not _CLOCK_AUTH_HOST_RE.match(host):
        return False
    for raw_key, raw_val in _iter_response_headers(response):
        key = str(raw_key).lower()
        if key == 'age':
            try:
                if float(str(raw_val).strip()) > 0:
                    return False
            except (TypeError, ValueError):
                pass
        elif key in ('x-cache', 'x-cache-lookup'):
            if 'hit' in str(raw_val).lower():
                return False
    return True


def _fetch_media_with_info(http, variant_url: str, headers: dict | None = None):
    if fetch_media_playlist is _DEFAULT_FETCH_MEDIA_PLAYLIST:
        return fetch_media_playlist_with_info(http, variant_url, headers=headers)
    if headers is not None:
        media = fetch_media_playlist(http, variant_url, headers=headers)
    else:
        media = fetch_media_playlist(http, variant_url)
    return media, {}


class _CallableClock:
    # Adapts a plain callable to the Clock surface used by the runtime.

    def __init__(self, fn) -> None:
        self._fn = fn

    def now(self) -> float:
        return float(self._fn())

    def update_from_headers(self, headers) -> float:
        return 0.0


_log = get_logger('runtime')
_http_log = get_logger('http')


def _log_fps_cert(cert_info: dict | None) -> None:
    if not isinstance(cert_info, dict):
        return
    cert_source = cert_info.get('source')
    cert_loc = cert_info.get('path', '')
    if cert_source == 'fetched':
        _log.info('FPS certificate fetched and cached at {}', cert_loc)
    elif cert_source == 'cache':
        _log.info('FPS certificate loaded from cache: {}', cert_loc)
    elif cert_source == 'explicit':
        _log.info('FPS certificate loaded from --cert: {}', cert_loc)


def _extract_track_title(doc: dict | None) -> str:
    if not isinstance(doc, dict):
        return ''
    items = doc.get('songList')
    item = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else doc
    raw_meta = item.get('metadata')
    meta = raw_meta if isinstance(raw_meta, dict) else {}
    for container in (meta, item, doc):
        for key in ('itemName', 'songName', 'name', 'title'):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ''


class _LoggingHttpProxy:
    """Thin wrapper around Runtime.http for request-level DEBUG logging without modifying net.py."""

    def __init__(self, inner) -> None:
        self._inner = inner

    def request(self, method: str, url: str, *, headers: dict | None = None, body: bytes | None = None):
        method_upper = str(method).upper()
        t0 = time.monotonic()
        try:
            response = self._inner.request(method, url, headers=headers, body=body)
        except Exception as exc:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            _http_log.debug(
                'HTTP {} {} -> error ({}) in {:.0f}ms',
                method_upper,
                sanitize_url(str(url)),
                type(exc).__name__,
                elapsed_ms,
            )
            raise
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        status = getattr(response, 'status', None)
        resp_body = getattr(response, 'body', b'') or b''
        _http_log.debug(
            'HTTP {} {} -> {} ({} B, {:.0f}ms)',
            method_upper,
            sanitize_url(str(url)),
            status,
            len(resp_body),
            elapsed_ms,
        )
        return response

    def get(self, url: str, **kwargs):
        return self.request('GET', url, **kwargs)

    def post(self, url: str, body: bytes, **kwargs):
        return self.request('POST', url, body=body, **kwargs)

    def __getattr__(self, name: str):
        return getattr(self._inner, name)

class _ClockLike(Protocol):
    def now(self) -> float: ...


@dataclass
class Runtime:
    """Stateful facade for provisioning devices, signing in, and downloading media."""

    state_dir: Path
    http: object
    clock: _ClockLike
    user_agent: str
    store_state_dir: Path | None = None
    backend_name: str = 'port'
    _backend: object = field(default=None, repr=False, compare=False)

    @classmethod
    def create(cls, state_dir, http=None, clock=None, user_agent=None, proxy=None,
               cafile=None, insecure=False, store_state=None,
               backend: str = 'port', timeout: float = 30.0,
               retries: int = DEFAULT_RETRIES) -> 'Runtime':
        """Construct a ``Runtime`` bound to ``state_dir`` with default HTTP and clock helpers."""
        path = Path(state_dir).expanduser()
        path.mkdir(parents=True, exist_ok=True)
        if clock is None:
            clock = Clock()
        elif not hasattr(clock, 'now'):
            clock = _CallableClock(clock)
        http = http or HttpClient(
            clock, timeout=timeout, proxy=proxy, cafile=cafile,
            insecure=insecure, retries=retries,
        )
        store_path = Path(store_state).expanduser() if store_state is not None else None
        from .backends.port import DEFAULT_AGENT
        return cls(state_dir=path, http=http, clock=clock,
                   user_agent=user_agent or DEFAULT_AGENT, store_state_dir=store_path,
                   backend_name=backend)

    # ---- backend ----
    def backend(self):
        """Return the cached auth backend for ``self.store_state_dir``."""
        if self._backend is None:
            self._backend = get_backend(
                self.backend_name,
                http=self._http_callable(),
                clock=self.clock.now,
                user_agent=self.user_agent,
                store_state=self.store_state_dir,
                **self._backend_hooks(),
            )
        return self._backend

    def backend_for(self, store_state):
        """Return the auth backend configured for ``store_state``, reusing ``backend()`` when unchanged."""
        # A different store state directory needs its own backend instance.
        path = Path(store_state).expanduser() if store_state is not None else self.store_state_dir
        if path is None or path == self.store_state_dir:
            return self.backend()
        return get_backend(
            self.backend_name,
            http=self._http_callable(),
            clock=self.clock.now,
            user_agent=self.user_agent,
            store_state=path,
            **self._backend_hooks(),
        )

    def _backend_hooks(self) -> dict:
        # Lets tests and integrations substitute the SAP opener and the store
        # client without reaching into the backend.
        return {
            'sap_opener': lambda client, platform='android': self.open_sap(client, platform),
            'client_factory': lambda profile, sap=None: self.store_client(profile, sap),
        }

    # ---- persistence ----
    def _path(self, name: str) -> Path:
        return self.state_dir / name

    def save_json(self, name: str, data: dict) -> Path:
        """Serialize ``data`` as indented JSON into ``state_dir / name`` and return the path."""
        target = self._path(name)
        target.write_text(json.dumps(data, indent=2), encoding='utf-8')
        return target

    def device(self) -> DeviceProfile | None:
        """Load ``device.json`` as a ``DeviceProfile``, or return ``None`` if not provisioned."""
        target = self._path('device.json')
        if not target.exists():
            return None
        return load_profile(target)

    def provision_device(self, username: str, start_url: str | None = None,
                         start_headers: dict | None = None) -> DeviceProfile:
        """Provision a new device profile in ``state_dir`` and return the loaded ``DeviceProfile``."""
        _log.info('device: provisioning new profile (state={}, backend={})', self.state_dir, self.backend_name)
        self.backend().provision(self.state_dir, device='mac', username=username,
                                 start_url=start_url, start_headers=start_headers)
        profile = self.device()
        if profile is None:
            raise ConfigError('provisioning produced no device.json')
        _log.info('device: profile ready (storefront={}, state={})', profile.storefront, self.state_dir)
        return profile

    def import_device(self, directory, name: str = 'adi.pb', *,
                      storefront: str = '143441-1,29') -> DeviceProfile:
        """Import an existing device state directory into ``state_dir`` and return its profile."""
        from .device_admin import DEVICE_FILE, detect_directory_layout, import_device_dir

        src = Path(directory).expanduser()
        if src.is_dir() and (src / DEVICE_FILE).is_file() and detect_directory_layout(src) != 'reference':
            import_device_dir(src, self.state_dir, adi_name=name, storefront=storefront, overwrite=True)
            profile = self.device()
            if profile is None:
                raise ConfigError('import produced no device.json')
            return profile
        # A directory written by the reference client: identity.json holds the
        # GUID and the random hardware hash, adi.pb is the bound state file.
        try:
            profile, identity = import_state_directory(directory, name, storefront)
        except OSError as error:
            raise ConfigError('cannot read state directory: ' + str(error)) from error
        except ValueError as error:
            raise ConfigError('state directory rejected: ' + str(error)) from error
        self.save_json('device.json', profile.to_dict())
        self.save_json('store-identity.json', {
            'guid': identity.guid,
            'device_id': identity.device_id,
            'hardware_hash': identity.hardware_hash.hex(),
        })
        return profile

    def store_profile(self, store_state=None) -> DeviceProfile | None:
        """Load the optional store-leg ``DeviceProfile`` from ``store_state`` or ``store_state_dir``."""
        # Second state directory, used by the store leg only.
        store_dir = Path(store_state).expanduser() if store_state is not None else self.store_state_dir
        if store_dir is None:
            return None
        target = store_dir / 'device.json'
        if not target.exists():
            raise ConfigError(
                'Store state directory is missing device.json: '
                + str(target)
                + '. Next: provision a store profile with `hiro device new` or pass --store-state <dir>.'
            )
        return require_store_profile(target)

    def _require_store_profile(self, store_state=None):
        # The native backend owns the device proofs: its store session carries
        # the machine id, so no separate store profile is needed.
        if not self._backend_requires_store_profile(store_state):
            return self._session_profile()
        profile = self.store_profile(store_state=store_state)
        if profile is None:
            raise ConfigError(
                'Missing dedicated store profile: reusing the primary device profile is not allowed. Next: provision a store profile with `hiro device new` or pass --store-state <dir>.'
            )
        return profile

    def _backend_requires_store_profile(self, store_state=None) -> bool:
        try:
            backend = self.backend_for(store_state)
        except Exception:  # noqa: BLE001 - an unavailable backend states no rule
            return True
        return bool(getattr(backend, 'store_profile_required', True))

    def _session_profile(self) -> SessionProfile:
        session = self.store_session()
        if not session.guid and not session.machine_id:
            raise ConfigError('Store session is missing. Next: run `hiro login` to sign in first.')
        return SessionProfile(guid=session.guid,
                              machine_id=str(session.machine_id or ''),
                              storefront=session.storefront,
                              user_agent=session.user_agent or self.user_agent)

    # ---- sap + store ----
    def _http_callable(self):
        proxy = _LoggingHttpProxy(self.http)
        def call(url, body, headers, method='POST'):
            return proxy.request(method, url, headers=headers, body=body or None)
        return call

    def store_client(self, profile: DeviceProfile, sap):
        """Build a ``StoreClient`` for ``profile`` and ``sap``."""
        return make_store_client(self._http_callable(), profile, sap=sap,
                                 clock=self.clock.now, user_agent=self.user_agent)

    def open_sap(self, client, platform: str = 'android'):
        """Open a SAP session for ``client`` on ``platform``."""
        return open_sap_via_port(self._http_callable(), client, platform)

    def login(self, email: str, password: str, two_factor=None, *,
              store_state=None,
              session_out: Path | str | None = None) -> dict:
        """Sign in directly to the store, persist the run session, and return a summary dict."""
        # Fail fast on a missing or wrong store profile: no network traffic may
        # happen before the store leg is known to be usable.
        if self._backend_requires_store_profile(store_state):
            self._require_store_profile(store_state=store_state)
        backend = self.backend_for(store_state)
        _log.info(
            'login: starting direct sign-in (backend={})',
            self.backend_name,
        )
        store_out = self._path('store.json')
        _log.info('login: signing in to store (mode=direct)')
        session = backend.store_login(
            state_dir=self.state_dir,
            out=store_out,
            email=email,
            password=password,
            two_factor=two_factor,
        )
        session_file = (
            Path(session_out).expanduser()
            if session_out is not None
            else session_path_for(store_out)
        )
        raw_session = getattr(session, 'raw', None)
        session_source = raw_session if isinstance(raw_session, dict) and raw_session else session
        if session_out is not None:
            write_run_session(
                session_file,
                session_source,
                storefront=session.storefront,
                user_agent=session.user_agent,
            )
        elif not session_file.exists() and session.dsid and session.password_token:
            write_run_session(
                session_file,
                session_source,
                storefront=session.storefront,
                user_agent=session.user_agent,
            )
        _log.info(
            'login: session saved to {} (storefront={}, dsid={})',
            session_file,
            session.storefront,
            mask_dsid(session.dsid) or 'n/a',
        )
        return {'adsid': '',
                'dsid': session.dsid,
                'storefront': session.storefront,
                'session': str(session_file)}

    def store_session(self):
        """Load the persisted store session from ``state_dir / store.json``."""
        return load_store_session(self._path('store.json'))

    # ---- chain ----
    def _prepare_run_context(self, *, store_state=None, source: str = 'subplayback',
                             session_path=None, cert_path=None,
                             relogin: bool = False, email: str | None = None,
                             password_file=None, password_provider=None,
                             two_factor=None,
                             skip_precheck: bool = False,
                             lease: bool = False) -> dict:
        normalized_source = _normalize_run_source(source)
        store_profile = self._require_store_profile(store_state=store_state)
        control_requests: list[dict] = []
        stats = {'media_request_count': 0}
        trace_lock = threading.Lock()
        base_http = self._http_callable()
        clock = getattr(self, 'clock', None)
        track_clock = clock is not None and hasattr(clock, 'offset')
        auth_clock_offset = [float(getattr(clock, 'offset', 0.0))] if track_clock else []

        def traced_http(req_url, body, headers, method='POST'):
            try:
                response = base_http(req_url, body, headers, method)
            except Exception:
                if track_clock:
                    with trace_lock:
                        clock.offset = auth_clock_offset[0]
                raise
            parsed = urlparse(str(req_url))
            req_headers = headers or {}
            has_range = any(k.lower() == 'range' for k in req_headers)
            is_media = has_range or parsed.path.lower().endswith(('.m4s', '.mp4', '.m4a', '.ts'))
            with trace_lock:
                if track_clock:
                    if _is_clock_authoritative_response(req_url, response):
                        resp_headers = getattr(response, 'headers', None)
                        if isinstance(resp_headers, dict) and hasattr(clock, 'update_from_headers'):
                            clock.update_from_headers(resp_headers)
                        auth_clock_offset[0] = float(clock.offset)
                    else:
                        clock.offset = auth_clock_offset[0]
                if is_media:
                    stats['media_request_count'] += 1
                else:
                    control_requests.append({
                        'method': str(method).upper(),
                        'host': parsed.hostname or '',
                        'path': parsed.path or '/',
                        'status': getattr(response, 'status', None),
                    })
            return response

        client = self.store_client(store_profile, sap=None)
        if hasattr(client, 'http') and callable(getattr(client, 'http', None)):
            client.http = traced_http

        if normalized_source == 'enhanced-hls':
            sap = self.open_sap(client)
            client.sap = sap

        ctx = {
            'normalized_source': normalized_source,
            'store_profile': store_profile,
            'store_state': store_state,
            'session_path': session_path,
            'control_requests': control_requests,
            'stats': stats,
            'traced_http': traced_http,
            'client': client,
            'session': None,
            'cert_path': cert_path,
            'certificate': None,
            'cert_info': None,
            'developer_token': None,
            'api_token': None,
            'artwork_cache': {},
            'media_user_token': None,
            'media_user_token_source': None,
            'amp_token_attempted': False,
            'amp_token_error': None,
            'session_file_path': None,
            'relogin_options': {
                'enabled': bool(relogin),
                'email': email,
                'password_file': password_file,
                'password_provider': password_provider,
                'two_factor': two_factor,
            },
            'relogin_attempted': False,
            'relogged_in': False,
            'skip_precheck': bool(skip_precheck),
            'precheck': None,
            'lease_enabled': bool(lease),
            'lease_state': None,
            'lease_summary': None,
            'lease_renew_buffer': DEFAULT_LEASE_RENEW_BUFFER_SECONDS,
        }

        try:
            session = (
                load_store_session(Path(session_path).expanduser())
                if session_path is not None
                else self.store_session()
            )
        except ConfigError as exc:
            if not relogin:
                raise
            self._handle_session_expired(
                ctx,
                {'expired': True, 'reason': 'missing or incomplete session'},
                source_error=exc,
            )
            session = ctx['session']

        if not session.guid and getattr(store_profile, 'guid', None):
            session.guid = store_profile.guid
        ctx['session'] = session
        candidate_session_file = (
            Path(session_path).expanduser()
            if session_path is not None
            else session_path_for(self._path('store.json'))
        )
        if candidate_session_file.is_file():
            ctx['session_file_path'] = candidate_session_file
            cached_amp = read_session_amp_tokens(candidate_session_file)
            if cached_amp.get('media_user_token'):
                ctx['media_user_token'] = cached_amp['media_user_token']
                ctx['media_user_token_source'] = 'cache'
                if is_api_token_fresh(
                    cached_amp.get('api_token'),
                    cached_amp.get('api_token_expires_at'),
                    now=self.clock.now(),
                ):
                    ctx['api_token'] = cached_amp['api_token']
                    ctx['developer_token'] = cached_amp['api_token']

        self._fps_cert_logged = False
        return ctx

    def _run_subscription_precheck(self, ctx: dict) -> dict:
        cached = ctx.get('precheck')
        if isinstance(cached, dict):
            return cached
        if ctx.get('skip_precheck'):
            summary = {'skipped': True, 'ok': True, 'state': 'skipped', 'source': 'none', 'requests': 0}
            ctx['precheck'] = summary
            _log.info('precheck: skipped (--skip-precheck)')
            return summary
        while True:
            result = precheck_subscription(ctx['client'], ctx['session'], now=self.clock.now())
            if result.get('session_expired'):
                failure_info = result.get('failure_info') or {'expired': True, 'reason': result.get('reason') or 'session expired'}
                if self._handle_session_expired(ctx, failure_info):
                    continue
            if not result.get('ok', True):
                message = format_subscription_error(result)
                _log.error('{}', message)
                raise ConfigError(
                    message,
                    code=f"subscription_{result.get('state') or 'invalid'}",
                    subscription_state=result.get('state'),
                    source=result.get('source'),
                )
            summary = {
                'skipped': False,
                'ok': True,
                'state': result.get('state'),
                'source': result.get('source'),
                'raw_status': result.get('raw_status'),
                'expires_at': result.get('expires_at'),
                'requests': int(result.get('requests') or 0),
            }
            ctx['precheck'] = summary
            if summary['state'] in ('active', 'account_ok'):
                _log.info('precheck: ok (state={}, source={})', summary['state'], summary['source'])
            else:
                _log.debug('precheck: {} (source={})', summary['state'], summary['source'])
            return summary

    def _start_lease(self, ctx: dict) -> LeaseState | None:
        """Start a subscription playback lease when enabled for a subplayback run."""
        if not ctx.get('lease_enabled'):
            return None
        if ctx.get('normalized_source') != 'subplayback':
            _log.warning('lease: skipped (requires source=subplayback, got {})', ctx.get('normalized_source'))
            ctx['lease_summary'] = {
                'enabled': True,
                'skipped': True,
                'active': False,
                'reason': 'lease requires subplayback source',
            }
            return None
        while True:
            try:
                state = lease_start(
                    ctx['client'],
                    ctx['session'],
                    ctx['store_profile'],
                    now=self.clock.now(),
                )
            except (PlaylistError, FpsError) as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None:
                    if self._handle_session_expired(ctx, failure_info, source_error=exc):
                        continue
                raise
            ctx['lease_state'] = state
            ctx['lease_summary'] = state.to_summary()
            _log.info(
                'lease: started (duration={}s, offline_slot={})',
                state.duration_seconds,
                state.offline_slot_available,
            )
            return state

    def _renew_lease_if_needed(self, ctx: dict, *, adam_id: str | int | None = None) -> LeaseState | None:
        """Renew an active subscription lease when approaching expiration."""
        state = ctx.get('lease_state')
        if not isinstance(state, LeaseState) or not state.active:
            return state
        buf = ctx.get('lease_renew_buffer', DEFAULT_LEASE_RENEW_BUFFER_SECONDS)
        if not state.needs_renew(self.clock.now(), buffer_seconds=buf):
            return state
        while True:
            try:
                state = lease_renew(
                    ctx['client'],
                    ctx['session'],
                    ctx['store_profile'],
                    state,
                    adam_id=adam_id,
                    now=self.clock.now(),
                )
            except (PlaylistError, FpsError) as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None:
                    if self._handle_session_expired(ctx, failure_info, source_error=exc):
                        continue
                raise
            ctx['lease_state'] = state
            ctx['lease_summary'] = state.to_summary()
            _log.info(
                'lease: renewed (#{}, duration={}s)',
                state.renew_count,
                state.duration_seconds,
            )
            return state

    def _stop_lease(self, ctx: dict) -> dict | None:
        """Stop and clear any tracked subscription lease state on exit."""
        state = ctx.get('lease_state')
        if isinstance(state, LeaseState):
            lease_stop(state, now=self.clock.now())
            summary = state.to_summary()
            ctx['lease_summary'] = summary
            _log.info(
                'lease: stopped (mode={}, renews={})',
                state.stop_mode,
                state.renew_count,
            )
            return summary
        return ctx.get('lease_summary')

    def _handle_session_expired(
        self,
        ctx: dict,
        failure_info: dict,
        *,
        source_error: Exception | None = None,
    ) -> bool:
        opts = ctx.get('relogin_options') or {}
        relogin_enabled = bool(opts.get('enabled'))
        readiness = inspect_relogin_readiness(
            state=self.state_dir,
            store_state=ctx.get('store_state'),
            session_path=ctx.get('session_path'),
            email=opts.get('email'),
            password_file=opts.get('password_file'),
            has_password_provider=callable(opts.get('password_provider')),
        )
        err_cls = type(source_error) if isinstance(source_error, (PlaylistError, FpsError)) else PlaylistError
        if not relogin_enabled:
            guidance = format_session_expired_guidance(
                failure_info, readiness, relogin_requested=False,
            )
            _log.error('{}', guidance)
            detail = dict(getattr(source_error, 'detail', None) or {})
            detail['session_expired'] = True
            raise err_cls(guidance, **detail) from source_error

        if ctx.get('relogin_attempted'):
            reason = str(failure_info.get('reason') or 'session expired')
            msg = (
                f'Session was still rejected by the server after automatic relogin ({reason}). '
                f'Next: verify your account/device state and run `{readiness["command"]}` manually.'
            )
            _log.error('{}', msg)
            raise err_cls(msg, session_expired=True, relogin_exhausted=True) from source_error

        if not readiness.get('can_auto_relogin'):
            guidance = format_session_expired_guidance(
                failure_info, readiness, relogin_requested=True,
            )
            _log.error('{}', guidance)
            raise ConfigError(
                guidance,
                session_expired=True,
                missing=readiness.get('missing', []),
            ) from source_error

        _log.warning(
            'session expired ({}); attempting automatic relogin',
            failure_info.get('reason') or 'expired',
        )
        provider = opts.get('password_provider')
        pw_file = opts.get('password_file')
        password = ''
        try:
            if callable(provider):
                password = str(provider()).strip()
            elif pw_file is not None:
                password = Path(pw_file).expanduser().read_text(encoding='utf-8').strip()
            if not password:
                raise ConfigError(
                    'Password for automatic relogin is empty. Next: check --password-file or enter the password interactively.',
                    session_expired=True,
                )
            target_session = (
                Path(ctx['session_path']).expanduser()
                if ctx.get('session_path') is not None
                else session_path_for(self._path('store.json'))
            )
            self.login(
                str(opts['email']).strip(),
                password,
                two_factor=opts.get('two_factor'),
                store_state=ctx.get('store_state'),
                session_out=target_session,
            )
        finally:
            password = ''

        new_session = (
            load_store_session(Path(ctx['session_path']).expanduser())
            if ctx.get('session_path') is not None
            else self.store_session()
        )
        store_profile = ctx['store_profile']
        if not new_session.guid and getattr(store_profile, 'guid', None):
            new_session.guid = store_profile.guid
        ctx['session'] = new_session
        ctx['developer_token'] = None
        ctx['api_token'] = None
        ctx['media_user_token'] = None
        ctx['media_user_token_source'] = None
        ctx['amp_token_attempted'] = False
        ctx['amp_token_error'] = None
        if target_session.is_file():
            ctx['session_file_path'] = target_session
        ctx['relogin_attempted'] = True
        ctx['relogged_in'] = True
        _log.info('relogin: session refreshed; retrying playback request')
        return True

    def _ensure_run_certificate(self, ctx: dict) -> tuple[bytes, dict]:
        if ctx['certificate'] is None:
            certificate, cert_info = _resolve_fps_certificate(
                self, cert_path=ctx['cert_path'], http=ctx['traced_http'],
            )
            _log_fps_cert(cert_info)
            self._fps_cert_logged = True
            ctx['certificate'] = certificate
            ctx['cert_info'] = cert_info
        return ctx['certificate'], ctx['cert_info']

    def _resolve_catalog(self, ctx: dict, link: StoreLink):
        session = ctx['session']
        storefront = link.storefront or storefront_country_code(getattr(session, 'storefront', None))
        clock = getattr(self, 'clock', None)
        saved_offset = getattr(clock, 'offset', None)

        def _get_dev_token() -> str:
            return scrape_developer_token(cast(HttpClient, _LoggingHttpProxy(self.http)))

        try:
            collection, token = resolve_catalog_tracks(
                ctx['traced_http'],
                link.kind,
                link.resource_id,
                storefront,
                developer_token=ctx.get('developer_token'),
                get_developer_token=_get_dev_token,
            )
            if token:
                ctx['developer_token'] = token
            return collection
        finally:
            if clock is not None and saved_offset is not None and hasattr(clock, 'offset'):
                clock.offset = saved_offset

    def _resolve_song_meta(self, ctx: dict, link: StoreLink, adam_id: str) -> CatalogTrack | None:
        session = ctx['session']
        storefront = link.storefront or storefront_country_code(getattr(session, 'storefront', None))
        clock = getattr(self, 'clock', None)
        saved_offset = getattr(clock, 'offset', None)

        def _get_dev_token() -> str:
            return scrape_developer_token(cast(HttpClient, _LoggingHttpProxy(self.http)))

        try:
            track, token = resolve_song_metadata(
                ctx['traced_http'],
                adam_id,
                storefront,
                developer_token=ctx.get('developer_token'),
                get_developer_token=_get_dev_token,
            )
            if token:
                ctx['developer_token'] = token
            return track
        except Exception as exc:  # noqa: BLE001
            _log.debug('song metadata lookup skipped (id={}): {}', adam_id, exc)
            return None
        finally:
            if clock is not None and saved_offset is not None and hasattr(clock, 'offset'):
                clock.offset = saved_offset

    def _prepare_media_metadata(
        self,
        ctx: dict,
        track: CatalogTrack | None,
        *,
        link: StoreLink,
        adam_id: str,
        embed_metadata: bool = True,
        embed_artwork: bool = True,
        artwork_size: int = DEFAULT_ARTWORK_SIZE,
        fetch_lyrics: bool = True,
    ) -> tuple[TrackMetadata | None, dict]:
        if not embed_metadata and not embed_artwork and not fetch_lyrics:
            return None, {
                'metadata_applied': False,
                'artwork_embedded': False,
                'lyrics_status': 'disabled',
            }
        artwork_bytes: bytes | None = None
        artwork_mime = ''
        if embed_artwork and track is not None and track.artwork_url:
            cache_key = (track.artwork_url, int(artwork_size or DEFAULT_ARTWORK_SIZE))
            cache = ctx.setdefault('artwork_cache', {})
            if cache_key in cache:
                cached = cache[cache_key]
            else:
                try:
                    cached = fetch_artwork(
                        ctx['traced_http'],
                        track.artwork_url,
                        size=artwork_size,
                        max_width=track.artwork_width,
                        max_height=track.artwork_height,
                    )
                except Exception as exc:  # noqa: BLE001
                    _log.warning('artwork fetch failed (id={}): {}', adam_id, exc)
                    cached = None
                cache[cache_key] = cached
            if cached is not None:
                artwork_bytes, artwork_mime = cached

        lyrics_text = ''
        lyrics_status = 'disabled'
        if fetch_lyrics:
            dev_tok, mut, skip_reason = self._ensure_amp_lyrics_tokens(ctx)
            if not mut:
                lyrics_status = skip_reason or 'skipped: requires Media-User-Token'
                _log.debug('lyrics skipped (id={}): {}', adam_id, lyrics_status)
            elif not dev_tok:
                lyrics_status = 'skipped: missing developer token'
            else:
                session = ctx['session']
                storefront = link.storefront or storefront_country_code(getattr(session, 'storefront', None))
                try:
                    lyric_doc = fetch_amp_lyrics(ctx['traced_http'], adam_id, storefront, dev_tok, mut)
                except FpsError as exc:
                    if ctx.get('media_user_token_source') == 'cache':
                        dev_tok2, mut2, skip_reason2 = self._ensure_amp_lyrics_tokens(ctx, force_refresh=True)
                        if mut2 and dev_tok2:
                            try:
                                lyric_doc = fetch_amp_lyrics(ctx['traced_http'], adam_id, storefront, dev_tok2, mut2)
                            except Exception as retry_exc:  # noqa: BLE001
                                lyric_doc = None
                                lyrics_status = f'skipped: {retry_exc}'
                                _log.warning('lyrics fetch skipped after refresh (id={}): {}', adam_id, retry_exc)
                        else:
                            lyric_doc = None
                            lyrics_status = skip_reason2 or f'skipped: {exc}'
                            _log.warning('lyrics token refresh failed (id={}): {}', adam_id, lyrics_status)
                    else:
                        lyric_doc = None
                        lyrics_status = f'skipped: {exc}'
                        _log.warning('lyrics fetch skipped (id={}): {}', adam_id, exc)
                except Exception as exc:  # noqa: BLE001
                    lyric_doc = None
                    lyrics_status = f'skipped: {exc}'
                    _log.warning('lyrics fetch skipped (id={}): {}', adam_id, exc)
                if lyrics_status == 'disabled':
                    if lyric_doc and lyric_doc.get('plain'):
                        lyrics_text = lyric_doc['plain']
                        lyrics_status = 'embedded'
                    else:
                        lyrics_status = 'unavailable'

        media_meta: TrackMetadata | None = None
        if embed_metadata and track is not None:
            media_meta = track.to_track_metadata(
                artwork=artwork_bytes,
                artwork_mime=artwork_mime,
                lyrics=lyrics_text,
            )
        elif artwork_bytes or lyrics_text:
            media_meta = TrackMetadata(
                artwork=artwork_bytes,
                artwork_mime=artwork_mime,
                lyrics=lyrics_text,
            )
        if media_meta is not None and media_meta.is_empty():
            media_meta = None
        return media_meta, {
            'metadata_applied': bool(media_meta is not None and embed_metadata and track is not None),
            'artwork_embedded': bool(artwork_bytes),
            'lyrics_status': lyrics_status,
        }

    def _ensure_amp_lyrics_tokens(
        self,
        ctx: dict,
        *,
        force_refresh: bool = False,
    ) -> tuple[str | None, str | None, str | None]:
        if not force_refresh:
            existing_mut = ctx.get('media_user_token')
            if existing_mut:
                dev_tok = ctx.get('api_token') or ctx.get('developer_token')
                if not dev_tok:
                    clock = getattr(self, 'clock', None)
                    saved_offset = getattr(clock, 'offset', None)
                    try:
                        dev_tok = scrape_developer_token(cast(HttpClient, _LoggingHttpProxy(self.http)))
                        if dev_tok:
                            ctx['developer_token'] = dev_tok
                    except Exception:  # noqa: BLE001
                        dev_tok = None
                    finally:
                        if clock is not None and saved_offset is not None and hasattr(clock, 'offset'):
                            clock.offset = saved_offset
                return dev_tok, existing_mut, None
            if ctx.get('amp_token_attempted'):
                reason = ctx.get('amp_token_error') or 'unavailable'
                return ctx.get('developer_token'), None, f'skipped: requires Media-User-Token ({reason})'

        ctx['amp_token_attempted'] = True
        client = ctx['client']
        session = ctx['session']
        try:
            tokens = acquire_amp_tokens(
                client,
                session,
                seconds=self.clock.now(),
                open_sap=lambda c: self.open_sap(c, platform='android'),
            )
        except Exception as exc:  # noqa: BLE001
            reason = str(exc) or type(exc).__name__
            ctx['amp_token_error'] = reason
            if force_refresh:
                ctx['media_user_token'] = None
                ctx['media_user_token_source'] = None
            _log.debug('lyrics token chain unavailable: {}', reason)
            return ctx.get('developer_token'), None, f'skipped: requires Media-User-Token ({reason})'

        ctx['api_token'] = tokens.api_token
        ctx['developer_token'] = tokens.api_token
        ctx['media_user_token'] = tokens.media_user_token
        ctx['media_user_token_source'] = 'live'
        ctx['amp_token_error'] = None
        session_file = ctx.get('session_file_path')
        if isinstance(session_file, Path) and session_file.is_file():
            try:
                update_session_amp_tokens(
                    session_file,
                    media_user_token=tokens.media_user_token,
                    api_token=tokens.api_token,
                    api_token_expires_at=tokens.api_token_expires_at,
                    acquired_at=tokens.acquired_at,
                )
            except Exception as exc:  # noqa: BLE001
                _log.debug('failed to cache AMP tokens to session file: {}', exc)
        _log.info('lyrics: acquired Media-User-Token via apiToken -> createAmpToken')
        return tokens.api_token, tokens.media_user_token, None

    def _execute_classic_track(
        self,
        ctx: dict,
        *,
        link: StoreLink,
        adam_id: str,
        doc: dict,
        classic_assets: list,
        quality: str,
        video_quality: str,
        target: Path,
        cdn_headers: dict,
        overwrite: bool = False,
        track_meta: CatalogTrack | None = None,
        embed_metadata: bool = True,
        embed_artwork: bool = True,
        artwork_size: int = DEFAULT_ARTWORK_SIZE,
        fetch_lyrics: bool = True,
        faststart: bool = True,
        concurrency: int = DEFAULT_CONCURRENCY,
    ) -> dict:
        from .classic import derive_asset_keys, describe_classic_asset, select_classic_asset
        traced_http = ctx['traced_http']
        prefer_video = link.kind in ('music-video', 'music-videos') or any(a.is_video for a in classic_assets)
        asset = select_classic_asset(classic_assets, video_quality=video_quality, prefer_video=prefer_video)
        asset_desc = describe_classic_asset(asset)
        track_title = _extract_track_title(doc) or str(asset.metadata.get('itemName') or '')
        _log.info(
            'dispatch: id={}{} (classic {}, {}, tracks={})',
            adam_id,
            f' track={track_title!r}' if track_title else '',
            asset.flavor or 'classic',
            format_bytes(asset.file_size) if asset.file_size else '-',
            ','.join(asset_desc['tracks']) or '-',
        )
        keys_by_track = derive_asset_keys(asset.sinfs, is_video=asset.is_video, include_subtitles=True)
        _log.info(
            'classic: derived {} track key(s) ({})',
            len(keys_by_track),
            ', '.join(sorted(keys_by_track.keys())),
        )
        dispatch_meta = extract_dispatch_metadata(doc, adam_id)
        if dispatch_meta is None and asset.metadata:
            meta = asset.metadata
            dur = meta.get('duration')
            sr = meta.get('sampleRate')
            rel = str(meta.get('releaseDate') or '')
            dispatch_meta = CatalogTrack(
                adam_id=str(meta.get('itemId') or adam_id),
                title=str(meta.get('itemName') or ''),
                artist=str(meta.get('artistName') or ''),
                album=str(meta.get('playlistName') or ''),
                album_artist=str(meta.get('artistName') or ''),
                genre=str(meta.get('genre') or ''),
                release_date=rel,
                duration_ms=int(dur) if isinstance(dur, int) and dur > 0 else None,
                sample_rate=int(sr) if isinstance(sr, int) and sr > 0 else None,
                artwork_url=asset.artwork_url,
                kind=asset.kind or link.kind,
            )
        resolved_track = track_meta
        if resolved_track is None and (embed_metadata or embed_artwork):
            resolved_track = self._resolve_song_meta(ctx, link, adam_id)
        merged_track = _merge_catalog_tracks(resolved_track, dispatch_meta)
        media_meta, meta_info = self._prepare_media_metadata(
            ctx,
            merged_track,
            link=link,
            adam_id=adam_id,
            embed_metadata=embed_metadata,
            embed_artwork=embed_artwork,
            artwork_size=artwork_size,
            fetch_lyrics=fetch_lyrics and not asset.is_video,
        )
        path, classic_info = download_and_decrypt_classic(
            traced_http,
            asset,
            keys_by_track,
            target,
            headers=cdn_headers,
            overwrite=overwrite,
            metadata=media_meta,
            faststart=faststart,
        )
        out_bytes = path.stat().st_size
        _log.info('done: wrote {} ({}, {} bytes)', path, format_bytes(out_bytes), out_bytes)
        return {
            'source': ctx['normalized_source'],
            'protocol': 'classic',
            'link': link.to_dict(),
            'quality': quality,
            'video_quality': video_quality,
            'variant': asset.flavor or 'classic',
            'key_uri': 'classic:sinf2',
            'key_uris': [f'classic:sinf2:{name}' for name in sorted(keys_by_track.keys())],
            'classic': {
                'asset': asset_desc,
                'tracks_decrypted': classic_info['tracks_decrypted'],
                'boxes_patched': classic_info['boxes_patched'],
                'chunk_verification': classic_info['chunk_verification'],
            },
            'output': str(path),
            'bytes': out_bytes,
            'metadata_applied': bool(meta_info['metadata_applied'] or classic_info['metadata_applied']),
            'artwork_embedded': meta_info['artwork_embedded'],
            'lyrics_status': meta_info['lyrics_status'],
            'faststart': bool(classic_info['faststart']),
            'concurrency': concurrency,
            'relogged_in': bool(ctx.get('relogged_in', False)),
            'precheck': ctx.get('precheck'),
            'verification': {
                'ok': bool(classic_info['chunk_verification']['ok']) if classic_info['chunk_verification'] else True,
                'warnings': list((classic_info['chunk_verification'] or {}).get('warnings', ())),
                'actual': {'bytes': out_bytes, 'tracks_decrypted': classic_info['tracks_decrypted']},
            },
            'control_requests': ctx['control_requests'],
            'media_request_count': ctx['stats']['media_request_count'],
            'fps_cert': ctx.get('fps_cert_info'),
        }

    def _execute_single_track(
        self,
        ctx: dict,
        *,
        link: StoreLink,
        adam_id: str,
        quality: str,
        target: Path,
        overwrite: bool = False,
        track_meta: CatalogTrack | None = None,
        embed_metadata: bool = True,
        embed_artwork: bool = True,
        artwork_size: int = DEFAULT_ARTWORK_SIZE,
        fetch_lyrics: bool = True,
        faststart: bool = True,
        concurrency: int = DEFAULT_CONCURRENCY,
        video_quality: str = 'best',
    ) -> dict:
        normalized_source = ctx['normalized_source']
        store_profile = ctx['store_profile']
        traced_http = ctx['traced_http']
        client = ctx['client']
        target.parent.mkdir(parents=True, exist_ok=True)

        amd_retried = False
        while True:
            session = ctx['session']
            if normalized_source == 'subplayback':
                cdn_headers = {'User-Agent': session.user_agent or self.user_agent}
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
                    if failure_info is not None:
                        if self._handle_session_expired(ctx, failure_info, source_error=exc):
                            continue
                    raise
                hls_url = dispatch_hls_playlist_url(doc)
                classic_assets = dispatch_classic_assets(doc)
                if classic_assets and (link.kind in ('music-video', 'music-videos') or not hls_url):
                    return self._execute_classic_track(
                        ctx,
                        link=link,
                        adam_id=adam_id,
                        doc=doc,
                        classic_assets=classic_assets,
                        quality=quality,
                        video_quality=video_quality,
                        target=target,
                        cdn_headers=cdn_headers,
                        overwrite=overwrite,
                        track_meta=track_meta,
                        embed_metadata=embed_metadata,
                        embed_artwork=embed_artwork,
                        artwork_size=artwork_size,
                        fetch_lyrics=fetch_lyrics,
                        faststart=faststart,
                        concurrency=concurrency,
                    )
                certificate, cert_info = self._ensure_run_certificate(ctx)
                try:
                    master_url = dispatch_playlist_url(doc)
                except PlaylistError as error:
                    failure_info = classify_session_failure(doc=doc)
                    if failure_info is not None:
                        if self._handle_session_expired(ctx, failure_info, source_error=error):
                            continue
                    default_msg = str(error.args[0]) if error.args else 'subPlaybackDispatch returned no playlist URL'
                    msg, detail = format_dispatch_failure(doc, default_message=default_msg)
                    if msg != default_msg or detail:
                        merged_detail = {**error.detail, **detail}
                        raise PlaylistError(msg, **merged_detail) from error
                    raise
                disp_ckc = dispatch_content_key(doc)
                track_title = _extract_track_title(doc)
                _log.info(
                    'dispatch: id={}{}{}',
                    adam_id,
                    f' track={track_title!r}' if track_title else '',
                    ' (inline CKC)' if disp_ckc else '',
                )
                variant, variant_url = select_variant(traced_http, master_url, quality, headers=cdn_headers)
                _log.info(
                    'master: selected {} ({}, {} kbps)',
                    quality,
                    variant.audio or variant.codecs,
                    int(variant.bandwidth // 1000),
                )
                media, media_info = _fetch_media_with_info(traced_http, variant_url, headers=cdn_headers)

                unique_uris: list[str] = []
                for part in (getattr(media, 'parts', ()) or ()):
                    if part.key and part.key.uri and part.key.uri not in unique_uris:
                        unique_uris.append(part.key.uri)
                if not unique_uris and media.key and media.key.uri:
                    unique_uris.append(media.key.uri)
                if not unique_uris:
                    raise ConfigError('media playlist has no key URI')
                part_count = len(getattr(media, 'parts', ()) or media.segments)
                _log.info(
                    'media: {} segments{}, {} key(s)',
                    part_count,
                    ' (+init)' if media.map_uri else '',
                    len(unique_uris),
                )

                effective_guid = getattr(store_profile, 'guid', None) or session.guid or store_profile.store_id
                keys_by_uri = {}
                relogin_retry = False
                for uri in unique_uris:
                    try:
                        keys_by_uri[uri] = request_ckc(
                            client, session, uri, adam_id, certificate, effective_guid,
                            ckc=disp_ckc if (disp_ckc and len(unique_uris) == 1) else None,
                        )
                    except FpsError as exc:
                        failure_info = classify_session_failure(error=exc)
                        if failure_info is not None:
                            if self._handle_session_expired(ctx, failure_info, source_error=exc):
                                relogin_retry = True
                                break
                        raise
                if relogin_retry:
                    continue
                _log.info(
                    'ckc: acquired {} content key(s){}',
                    len(keys_by_uri),
                    ' (inline)' if (disp_ckc and len(unique_uris) == 1) else '',
                )
                primary = keys_by_uri[unique_uris[-1]]
                dispatch_meta = extract_dispatch_metadata(doc, adam_id)
                resolved_track = track_meta
                if resolved_track is None and (embed_metadata or embed_artwork):
                    resolved_track = self._resolve_song_meta(ctx, link, adam_id)
                merged_track = _merge_catalog_tracks(resolved_track, dispatch_meta)
                media_meta, meta_info = self._prepare_media_metadata(
                    ctx,
                    merged_track,
                    link=link,
                    adam_id=adam_id,
                    embed_metadata=embed_metadata,
                    embed_artwork=embed_artwork,
                    artwork_size=artwork_size,
                    fetch_lyrics=fetch_lyrics,
                )
                with segment_progress_context(part_count):
                    path = download_and_decrypt_segments(
                        traced_http, media, primary.key, primary.iv, variant_url, target,
                        headers=cdn_headers, keys_by_uri=keys_by_uri, overwrite=overwrite,
                        metadata=media_meta, faststart=faststart, concurrency=concurrency,
                    )
                out_bytes = path.stat().st_size
                dispatch_vmeta = extract_dispatch_verification_meta(doc)
                declared_dur = (merged_track.duration_ms if merged_track else None) or dispatch_vmeta.get('duration_ms')
                declared_sr = (merged_track.sample_rate if merged_track else None) or dispatch_vmeta.get('sample_rate')
                variant_sr = getattr(variant, 'sample_rate', 0) or None
                verification = verify_downloaded_artifact(
                    path,
                    declared_duration_ms=declared_dur,
                    playlist_duration_ms=media_info.get('playlist_duration_ms'),
                    declared_sample_rate=declared_sr,
                    variant_sample_rate=variant_sr,
                    declared_file_size=dispatch_vmeta.get('asset_file_size'),
                    expected_stream_bytes=media_info.get('expected_ranged_bytes'),
                    chunks_info=dispatch_vmeta.get('chunks'),
                    is_hls_stream=True,
                )
                for warn in verification['warnings']:
                    _log.warning('verify: {}', warn)
                if verification['ok'] and (verification['actual'].get('duration_ms') or verification['actual'].get('sample_rate')):
                    _log.info(
                        'verify: ok (duration={}, sample_rate={}, bytes={})',
                        f"{verification['actual']['duration_ms'] / 1000.0:.2f}s" if verification['actual'].get('duration_ms') else '-',
                        verification['actual'].get('sample_rate') or '-',
                        out_bytes,
                    )
                _log.info('done: wrote {} ({}, {} bytes)', path, format_bytes(out_bytes), out_bytes)
                return {
                    'source': normalized_source,
                    'link': link.to_dict(),
                    'quality': quality,
                    'variant': variant.uri,
                    'key_uri': primary.key_uri,
                    'key_uris': list(keys_by_uri.keys()),
                    'output': str(path),
                    'bytes': out_bytes,
                    'metadata_applied': meta_info['metadata_applied'],
                    'artwork_embedded': meta_info['artwork_embedded'],
                    'lyrics_status': meta_info['lyrics_status'],
                    'faststart': bool(faststart),
                    'concurrency': concurrency,
                    'relogged_in': bool(ctx.get('relogged_in', False)),
                    'precheck': ctx.get('precheck'),
                    'verification': verification,
                    'control_requests': ctx['control_requests'],
                    'media_request_count': ctx['stats']['media_request_count'],
                    'fps_cert': cert_info,
                }

            certificate, cert_info = self._ensure_run_certificate(ctx)
            try:
                clock = getattr(self, 'clock', None)
                saved_offset = getattr(clock, 'offset', None)
                try:
                    developer_token = ctx.get('developer_token') or request_developer_token(
                        client, session, _LoggingHttpProxy(self.http),
                    )
                finally:
                    if clock is not None and saved_offset is not None and hasattr(clock, 'offset'):
                        clock.offset = saved_offset
                ctx['developer_token'] = developer_token
                media_token = request_media_user_token(client, session, developer_token, self.clock.now())
                ctx['media_user_token'] = media_token
                _log.info('dispatch: developer/media tokens acquired (id={})', adam_id)
                master_url = request_master_playlist(
                    traced_http, developer_token, media_token, adam_id, self.user_agent,
                )
            except (FpsError, PlaylistError) as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None:
                    if self._handle_session_expired(ctx, failure_info, source_error=exc):
                        continue
                raise
            variant, variant_url = select_variant(traced_http, master_url, quality)
            _log.info(
                'master: selected {} ({}, {} kbps)',
                quality,
                variant.audio or variant.codecs,
                int(variant.bandwidth // 1000),
            )
            media, media_info = _fetch_media_with_info(traced_http, variant_url)
            if media.key is None:
                raise ConfigError('media playlist has no key URI')
            part_count = len(getattr(media, 'parts', ()) or media.segments)
            _log.info(
                'media: {} segments{}, 1 key(s)',
                part_count,
                ' (+init)' if media.map_uri else '',
            )
            try:
                material = request_ckc(
                    client, session, media.key.uri, adam_id, certificate, store_profile.store_id,
                )
            except FpsError as exc:
                failure_info = classify_session_failure(error=exc)
                if failure_info is not None:
                    if self._handle_session_expired(ctx, failure_info, source_error=exc):
                        continue
                raise
            _log.info('ckc: acquired 1 content key(s)')
            resolved_track = track_meta
            if resolved_track is None and (embed_metadata or embed_artwork):
                resolved_track = self._resolve_song_meta(ctx, link, adam_id)
            media_meta, meta_info = self._prepare_media_metadata(
                ctx,
                resolved_track,
                link=link,
                adam_id=adam_id,
                embed_metadata=embed_metadata,
                embed_artwork=embed_artwork,
                artwork_size=artwork_size,
                fetch_lyrics=fetch_lyrics,
            )
            with segment_progress_context(part_count):
                path = download_and_decrypt_segments(
                    traced_http, media, material.key, material.iv,
                    variant_url, target, overwrite=overwrite,
                    metadata=media_meta, faststart=faststart, concurrency=concurrency,
                )
            out_bytes = path.stat().st_size
            declared_dur = resolved_track.duration_ms if resolved_track else None
            declared_sr = resolved_track.sample_rate if resolved_track else None
            variant_sr = getattr(variant, 'sample_rate', 0) or None
            verification = verify_downloaded_artifact(
                path,
                declared_duration_ms=declared_dur,
                playlist_duration_ms=media_info.get('playlist_duration_ms'),
                declared_sample_rate=declared_sr,
                variant_sample_rate=variant_sr,
                expected_stream_bytes=media_info.get('expected_ranged_bytes'),
                is_hls_stream=True,
            )
            for warn in verification['warnings']:
                _log.warning('verify: {}', warn)
            if verification['ok'] and (verification['actual'].get('duration_ms') or verification['actual'].get('sample_rate')):
                _log.info(
                    'verify: ok (duration={}, sample_rate={}, bytes={})',
                    f"{verification['actual']['duration_ms'] / 1000.0:.2f}s" if verification['actual'].get('duration_ms') else '-',
                    verification['actual'].get('sample_rate') or '-',
                    out_bytes,
                )
            _log.info('done: wrote {} ({}, {} bytes)', path, format_bytes(out_bytes), out_bytes)
            return {
                'source': normalized_source,
                'link': link.to_dict(),
                'quality': quality,
                'variant': variant.uri,
                'key_uri': material.key_uri,
                'key_uris': [material.key_uri],
                'output': str(path),
                'bytes': out_bytes,
                'metadata_applied': meta_info['metadata_applied'],
                'artwork_embedded': meta_info['artwork_embedded'],
                'lyrics_status': meta_info['lyrics_status'],
                'faststart': bool(faststart),
                'concurrency': concurrency,
                'relogged_in': bool(ctx.get('relogged_in', False)),
                'precheck': ctx.get('precheck'),
                'verification': verification,
                'control_requests': ctx['control_requests'],
                'media_request_count': ctx['stats']['media_request_count'],
                'fps_cert': cert_info,
            }

    def run(self, url: str, quality: str = 'alac', out: str | None = None, *,
            store_state=None, source: str = 'subplayback',
            session_path=None, cert_path=None,
            tracks: str | None = None, overwrite: bool = False,
            name_template: str | None = None,
            embed_metadata: bool = True, embed_artwork: bool = True,
            artwork_size: int = DEFAULT_ARTWORK_SIZE,
            fetch_lyrics: bool = True, media_user_token: str | None = None,
            faststart: bool = True,
            concurrency: int = DEFAULT_CONCURRENCY,
            relogin: bool = False, email: str | None = None,
            password_file=None, password_provider=None,
            two_factor=None,
            skip_precheck: bool = False,
            lease: bool = False,
            video_quality: str = 'best',
            duration: float | None = None,
            track_limit: int = DEFAULT_RADIO_TRACK_LIMIT) -> dict:
        """Resolve, download, decrypt, and tag a single track, collection, or radio station URL."""
        link = parse_link(url)
        if link.kind == 'station':
            return self.run_radio(
                url,
                quality=quality,
                out=out,
                duration=duration,
                storefront=link.storefront,
                store_state=store_state,
                session_path=session_path,
                cert_path=cert_path,
                overwrite=overwrite,
                embed_metadata=embed_metadata,
                embed_artwork=embed_artwork,
                artwork_size=artwork_size,
                media_user_token=media_user_token,
                faststart=faststart,
                relogin=relogin,
                email=email,
                password_file=password_file,
                password_provider=password_provider,
                two_factor=two_factor,
                skip_precheck=skip_precheck,
                video_quality=video_quality,
                concurrency=concurrency,
                track_limit=track_limit,
                name_template=name_template,
                fetch_lyrics=fetch_lyrics,
                source=source,
                lease=lease,
            )
        quality = validate_quality(quality)
        video_quality = validate_video_quality(video_quality)
        concurrency = validate_concurrency(concurrency)
        if name_template is not None:
            validate_name_template(name_template)
        effective_template = DEFAULT_NAME_TEMPLATE if name_template is None else name_template
        ctx = self._prepare_run_context(
            store_state=store_state, source=source,
            session_path=session_path, cert_path=cert_path,
            relogin=relogin, email=email,
            password_file=password_file, password_provider=password_provider,
            two_factor=two_factor,
            skip_precheck=skip_precheck,
            lease=lease,
        )
        self._run_subscription_precheck(ctx)
        if media_user_token:
            ctx['media_user_token'] = media_user_token
            ctx['media_user_token_source'] = 'explicit'
        link = parse_link(url)
        if link.kind == 'artist':
            raise LinkError(
                'artist links are not directly downloadable; provide an album, playlist, or song link',
                kind=link.kind,
                id=link.resource_id,
            )

        if _is_collection_link(link):
            if tracks is not None:
                parse_track_selection(tracks)
            out_dir = _resolve_batch_output_dir(out)
            _log.info(
                'link: kind={} id={} quality={} source={} (collection)',
                link.kind,
                link.resource_id,
                quality,
                ctx['normalized_source'],
            )
            _, cert_info = self._ensure_run_certificate(ctx)
            collection = self._resolve_catalog(ctx, link)
            selected = select_tracks(collection.tracks, tracks)
            _log.info(
                'catalog: {} {} ({}) -> {}/{} tracks via {}',
                collection.kind,
                collection.resource_id,
                collection.title or 'untitled',
                len(selected),
                len(collection.tracks),
                collection.source,
            )
            succeeded: list[dict] = []
            failed: list[dict] = []
            used_names: set[str] = set()
            lease_summary = None
            try:
                if selected:
                    self._start_lease(ctx)
                for pos, track in enumerate(selected, 1):
                    self._renew_lease_if_needed(ctx)
                    target = _unique_batch_target(out_dir, track, effective_template, used_names)
                    _log.info(
                        'track {}/{}: id={}{} -> {}',
                        pos,
                        len(selected),
                        track.adam_id,
                        f' title={track.title!r}' if track.title else '',
                        target,
                    )
                    track_link = StoreLink(
                        kind='music-video' if track.kind in ('music-video', 'music-videos') else 'song',
                        resource_id=track.adam_id,
                        storefront=collection.storefront,
                        url=link.url,
                        track_id=track.adam_id,
                    )
                    try:
                        result = self._execute_single_track(
                            ctx, link=track_link, adam_id=track.adam_id,
                            quality=quality, target=target,
                            overwrite=overwrite, track_meta=track,
                            embed_metadata=embed_metadata, embed_artwork=embed_artwork,
                            artwork_size=artwork_size, fetch_lyrics=fetch_lyrics,
                            faststart=faststart,
                            concurrency=concurrency,
                            video_quality=video_quality,
                        )
                        succeeded.append({
                            'index': pos,
                            'adam_id': track.adam_id,
                            'title': track.title,
                            'output': result['output'],
                            'bytes': result['bytes'],
                            'variant': result['variant'],
                            'key_uri': result['key_uri'],
                            'metadata_applied': result['metadata_applied'],
                            'artwork_embedded': result['artwork_embedded'],
                            'lyrics_status': result['lyrics_status'],
                            'faststart': result['faststart'],
                        })
                    except Exception as exc:
                        _log.error(
                            'track {}/{} failed (id={}): {}',
                            pos,
                            len(selected),
                            track.adam_id,
                            exc,
                        )
                        failed.append({
                            'index': pos,
                            'adam_id': track.adam_id,
                            'title': track.title,
                            'output': str(target),
                            'error_type': type(exc).__name__,
                            'error': str(exc),
                        })
            finally:
                lease_summary = self._stop_lease(ctx)
            _log.info(
                'batch done: {}/{} succeeded, {} failed (dir={})',
                len(succeeded),
                len(selected),
                len(failed),
                out_dir,
            )
            return {
                'mode': 'batch',
                'source': ctx['normalized_source'],
                'link': link.to_dict(),
                'collection': {
                    **collection.to_dict(),
                    'selected_tracks': len(selected),
                },
                'quality': quality,
                'name_template': effective_template,
                'output_dir': str(out_dir),
                'total': len(selected),
                'succeeded_count': len(succeeded),
                'failed_count': len(failed),
                'succeeded': succeeded,
                'failed': failed,
                'concurrency': concurrency,
                'relogged_in': bool(ctx.get('relogged_in', False)),
                'precheck': ctx.get('precheck'),
                'lease': lease_summary,
                'control_requests': ctx['control_requests'],
                'media_request_count': ctx['stats']['media_request_count'],
                'fps_cert': cert_info,
            }

        adam_id = link.track_id or link.resource_id
        if tracks is not None:
            select_tracks([adam_id], tracks)
        _log.info(
            'link: kind={} id={} quality={} source={}',
            link.kind,
            adam_id,
            quality,
            ctx['normalized_source'],
        )
        single_meta: CatalogTrack | None = None
        out_is_dir = _is_directory_output(out)
        if out_is_dir or (out is None and name_template is not None):
            single_meta = self._resolve_song_meta(ctx, link, adam_id)
        target = _resolve_single_output(
            out, adam_id, link.kind,
            track=single_meta,
            name_template=effective_template if (out_is_dir or name_template is not None) else None,
        )
        lease_summary = None
        try:
            self._start_lease(ctx)
            result = self._execute_single_track(
                ctx, link=link, adam_id=adam_id, quality=quality,
                target=target, overwrite=overwrite,
                track_meta=single_meta,
                embed_metadata=embed_metadata, embed_artwork=embed_artwork,
                artwork_size=artwork_size, fetch_lyrics=fetch_lyrics,
                faststart=faststart,
                concurrency=concurrency,
                video_quality=video_quality,
            )
        finally:
            lease_summary = self._stop_lease(ctx)
        if isinstance(result, dict):
            result['lease'] = lease_summary
        return result

    def run_radio(
        self,
        station: str,
        quality: str = 'auto',
        out: str | None = None,
        *,
        duration: float | None = None,
        storefront: str | None = None,
        store_state=None,
        session_path=None,
        cert_path=None,
        overwrite: bool = False,
        embed_metadata: bool = True,
        embed_artwork: bool = True,
        artwork_size: int = DEFAULT_ARTWORK_SIZE,
        media_user_token: str | None = None,
        faststart: bool = True,
        relogin: bool = False,
        email: str | None = None,
        password_file=None,
        password_provider=None,
        two_factor=None,
        skip_precheck: bool = False,
        list_variants: bool = False,
        dry_run: bool = False,
        event: str = RADIO_DEFAULT_EVENT,
        video_quality: str = 'best',
        concurrency: int = DEFAULT_CONCURRENCY,
        track_limit: int = DEFAULT_RADIO_TRACK_LIMIT,
        name_template: str | None = None,
        fetch_lyrics: bool = True,
        source: str = 'subplayback',
        lease: bool = False,
        used_names: set[str] | None = None,
    ) -> dict:
        """Resolve any Apple Music ``ra.`` station (tracks queue, VOD episode, or live stream)."""
        station_id, url_storefront = normalize_station_id(station)
        quality = validate_quality(quality)
        video_quality = validate_video_quality(video_quality)
        concurrency_val = validate_concurrency(concurrency)
        duration_val = validate_radio_duration(duration) if duration is not None else None
        limit_val = validate_radio_track_limit(track_limit)
        if name_template is not None:
            validate_name_template(name_template)
        effective_template = DEFAULT_NAME_TEMPLATE if name_template is None else name_template
        ctx = self._prepare_run_context(
            store_state=store_state,
            source=source,
            session_path=session_path,
            cert_path=cert_path,
            relogin=relogin,
            email=email,
            password_file=password_file,
            password_provider=password_provider,
            two_factor=two_factor,
            skip_precheck=skip_precheck,
            lease=lease,
        )
        if media_user_token:
            ctx['media_user_token'] = media_user_token
            ctx['media_user_token_source'] = 'explicit'

        api_token, mut, token_err = self._ensure_amp_lyrics_tokens(ctx)
        if not api_token or not mut:
            api_token, mut, token_err = self._ensure_amp_lyrics_tokens(ctx, force_refresh=True)
        if not api_token or not mut:
            raise FpsError(
                'failed to acquire Android AMP tokens for radio; run `hiro login` to refresh session',
                detail=token_err or 'unavailable',
            )

        session = ctx['session']
        client = ctx['client']
        http = ctx['traced_http']
        ua = str(getattr(session, 'user_agent', '') or getattr(client, 'user_agent', '') or BUNDLE_VERSION)
        sf = storefront or url_storefront or storefront_country_code(getattr(session, 'storefront', '') or '143441')

        try:
            station_info = fetch_station_info(
                http, station_id, sf, api_token, mut, user_agent=ua, artwork_size=artwork_size
            )
        except PlaylistError as exc:
            if exc.detail.get('status') == 401:
                api_token, mut, token_err = self._ensure_amp_lyrics_tokens(ctx, force_refresh=True)
                if not api_token or not mut:
                    raise FpsError(
                        'failed to refresh Android AMP tokens after 401 on station lookup',
                        detail=token_err or 'unavailable',
                    ) from exc
                station_info = fetch_station_info(
                    http, station_id, sf, api_token, mut, user_agent=ua, artwork_size=artwork_size
                )
            else:
                raise

        station_type = station_info.station_type
        if station_type != 'tracks' and station_info.requires_subscription is False:
            ctx['precheck'] = {
                'skipped': True,
                'ok': True,
                'state': 'not_required',
                'source': 'station_catalog',
                'requests': 0,
            }
        else:
            self._run_subscription_precheck(ctx)
        _log.info(
            'radio: station={} ({}) storefront={} type={} is_live={} is_video={} (android native)',
            station_info.station_id,
            station_info.name or 'untitled',
            station_info.storefront,
            station_type,
            station_info.is_live,
            station_info.is_video,
        )

        # Tracks-based stations (personal, editorial, artistSeeded, query):
        # dynamically fetch upcoming songs via /v1/me/stations/next-tracks and run the normal track pipeline.
        if station_type == 'tracks':
            try:
                tracks = fetch_station_next_tracks(
                    http,
                    station_info.station_id,
                    api_token,
                    mut,
                    limit=limit_val,
                    user_agent=ua,
                )
            except PlaylistError as exc:
                if exc.detail.get('status') == 401:
                    api_token, mut, token_err = self._ensure_amp_lyrics_tokens(ctx, force_refresh=True)
                    if not api_token or not mut:
                        raise FpsError(
                            'failed to refresh Android AMP tokens after 401 on station next-tracks',
                            detail=token_err or 'unavailable',
                        ) from exc
                    tracks = fetch_station_next_tracks(
                        http,
                        station_info.station_id,
                        api_token,
                        mut,
                        limit=limit_val,
                        user_agent=ua,
                    )
                else:
                    raise

            planned_dir = Path('out') if out is None else Path(out).expanduser()
            if list_variants or dry_run:
                return {
                    'mode': 'list-variants' if list_variants else 'dry-run',
                    'kind': 'station',
                    'station_type': 'tracks',
                    'dry_run': bool(dry_run),
                    'auth_path': 'android_native',
                    'station': station_info.to_dict(),
                    'requested_quality': quality,
                    'track_limit': limit_val,
                    'planned_output_dir': str(planned_dir),
                    'total': len(tracks),
                    'tracks': [t.to_dict() for t in tracks],
                    'precheck': ctx.get('precheck'),
                    'control_requests': ctx['control_requests'],
                    'media_request_count': ctx['stats']['media_request_count'],
                }

            out_dir = _resolve_batch_output_dir(out)
            _, cert_info = self._ensure_run_certificate(ctx)
            _log.info(
                'radio: tracks station {} ({}) -> fetched {} track(s) -> {}',
                station_info.station_id,
                station_info.name or 'untitled',
                len(tracks),
                out_dir,
            )
            succeeded: list[dict] = []
            failed: list[dict] = []
            local_used_names: set[str] = used_names if used_names is not None else set()
            lease_summary = None
            station_url = station_info.url or f'https://music.apple.com/{station_info.storefront}/station/{station_info.station_id}'
            try:
                if tracks:
                    self._start_lease(ctx)
                for pos, track in enumerate(tracks, 1):
                    self._renew_lease_if_needed(ctx)
                    target = _unique_batch_target(out_dir, track, effective_template, local_used_names)
                    _log.info(
                        'track {}/{}: id={}{} -> {}',
                        pos,
                        len(tracks),
                        track.adam_id,
                        f' title={track.title!r}' if track.title else '',
                        target,
                    )
                    track_link = StoreLink(
                        kind='music-video' if track.kind in ('music-video', 'music-videos') else 'song',
                        resource_id=track.adam_id,
                        storefront=station_info.storefront,
                        url=station_url,
                        track_id=track.adam_id,
                    )
                    try:
                        result = self._execute_single_track(
                            ctx,
                            link=track_link,
                            adam_id=track.adam_id,
                            quality=quality,
                            target=target,
                            overwrite=overwrite,
                            track_meta=track,
                            embed_metadata=embed_metadata,
                            embed_artwork=embed_artwork,
                            artwork_size=artwork_size,
                            fetch_lyrics=fetch_lyrics,
                            faststart=faststart,
                            concurrency=concurrency_val,
                            video_quality=video_quality,
                        )
                        succeeded.append({
                            'index': pos,
                            'adam_id': track.adam_id,
                            'title': track.title,
                            'output': result['output'],
                            'bytes': result['bytes'],
                            'variant': result['variant'],
                            'key_uri': result['key_uri'],
                            'metadata_applied': result['metadata_applied'],
                            'artwork_embedded': result['artwork_embedded'],
                            'lyrics_status': result['lyrics_status'],
                            'faststart': result['faststart'],
                        })
                    except Exception as exc:  # noqa: BLE001
                        _log.error(
                            'track {}/{} failed (id={}): {}',
                            pos,
                            len(tracks),
                            track.adam_id,
                            exc,
                        )
                        failed.append({
                            'index': pos,
                            'adam_id': track.adam_id,
                            'title': track.title,
                            'output': str(target),
                            'error_type': type(exc).__name__,
                            'error': str(exc),
                        })
            finally:
                lease_summary = self._stop_lease(ctx)
            _log.info(
                'radio tracks done: {}/{} succeeded, {} failed (dir={})',
                len(succeeded),
                len(tracks),
                len(failed),
                out_dir,
            )
            return {
                'mode': 'radio',
                'kind': 'station',
                'station_type': 'tracks',
                'auth_path': 'android_native',
                'station_id': station_info.station_id,
                'station_name': station_info.name,
                'storefront': station_info.storefront,
                'is_live': False,
                'quality': quality,
                'name_template': effective_template,
                'output_dir': str(out_dir),
                'total': len(tracks),
                'succeeded_count': len(succeeded),
                'failed_count': len(failed),
                'succeeded': succeeded,
                'failed': failed,
                'concurrency': concurrency_val,
                'precheck': ctx.get('precheck'),
                'lease': lease_summary,
                'control_requests': ctx['control_requests'],
                'media_request_count': ctx['stats']['media_request_count'],
                'fps_cert': cert_info,
            }

        # Stream-based stations (VOD episodes, live linear radio, video episodes/broadcasts).
        asset = fetch_radio_play_asset(
            http, station_info.play_params, api_token, mut, user_agent=ua
        )
        resolved = resolve_radio_playlist(
            http,
            asset.hls_url,
            quality=quality,
            video_quality=video_quality,
            prefer_video=station_info.is_video,
            headers={'User-Agent': ua},
        )
        is_video = bool(resolved.is_video or station_info.is_video)
        from urllib.parse import urljoin as _urljoin
        ext = '.mp4' if is_video else '.m4a'
        default_name = sanitize_filename(station_info.name or station_info.station_id) + ext
        if out is None:
            if used_names is not None:
                target = _unique_station_target(Path('.'), default_name, station_info.station_id, used_names)
            else:
                target = Path(default_name)
        elif _is_directory_output(out) or used_names is not None:
            target_dir = Path(out).expanduser()
            if used_names is not None:
                target = _unique_station_target(target_dir, default_name, station_info.station_id, used_names)
            else:
                target = target_dir / default_name
        else:
            target = Path(out)

        if list_variants or dry_run:
            peeked_playlist = resolved.direct_playlist
            if peeked_playlist is None and resolved.media_url:
                try:
                    pl_resp = http(
                        resolved.media_url,
                        b'',
                        {'User-Agent': ua, 'Accept': '*/*'},
                        'GET',
                    )
                    if pl_resp.status == 200 and pl_resp.body:
                        parsed_peek = parse_radio_media_playlist(
                            pl_resp.body.decode('utf-8', errors='replace'),
                            resolved.media_url,
                        )
                        if parsed_peek.segments or parsed_peek.endlist:
                            peeked_playlist = parsed_peek
                except Exception as exc:  # noqa: BLE001
                    _log.debug('radio inspect playlist peek skipped: {}', exc)
            if peeked_playlist is not None:
                detected_vod = bool(peeked_playlist.endlist)
            else:
                detected_vod = (station_type == 'episode') or (not station_info.is_live)
            planned_duration = (
                duration_val
                if duration_val is not None
                else (None if detected_vod else DEFAULT_RADIO_DURATION)
            )
            serialized_variants = [
                {
                    'bandwidth': v.bandwidth,
                    'codecs': v.codecs,
                    'audio': v.audio,
                    'resolution': v.resolution,
                    'describe': v.describe(),
                    'uri': _urljoin(asset.hls_url, v.uri),
                }
                for v in resolved.variants
            ]
            serialized_audio = [
                {
                    'group_id': r.group_id,
                    'name': r.name,
                    'language': r.language,
                    'channels': r.channels,
                    'default': r.default,
                    'uri': _urljoin(asset.hls_url, r.uri),
                }
                for r in resolved.audio_renditions
            ]
            if resolved.selected_variant is not None:
                selected_variant_dict: dict[str, Any] = {
                    'bandwidth': resolved.selected_variant.bandwidth,
                    'codecs': resolved.selected_variant.codecs,
                    'audio': resolved.selected_variant.audio,
                    'resolution': resolved.selected_variant.resolution,
                    'describe': resolved.describe,
                    'uri': resolved.media_url,
                }
            else:
                selected_variant_dict = {
                    'bandwidth': 0,
                    'codecs': '',
                    'audio': '',
                    'resolution': '',
                    'describe': resolved.describe,
                    'uri': resolved.media_url,
                }
            result_inspect: dict[str, Any] = {
                'mode': 'list-variants' if list_variants else 'dry-run',
                'kind': 'station',
                'station_type': station_type,
                'is_vod': detected_vod,
                'is_video': is_video,
                'is_dual_track': resolved.is_dual_track,
                'is_direct_media': resolved.is_direct_media,
                'is_geoblocked': is_geoblocked_radio_url(resolved.media_url),
                'has_drm': asset.has_drm,
                'dry_run': bool(dry_run),
                'auth_path': 'android_native',
                'station': station_info.to_dict(),
                'key_server_url': asset.key_server_url,
                'cert_url': asset.cert_url,
                'hls_url': asset.hls_url,
                'requested_quality': quality,
                'requested_video_quality': video_quality if is_video else None,
                'duration_requested': planned_duration,
                'planned_output': str(target),
                'selected_variant': selected_variant_dict,
                'variants': serialized_variants,
                'precheck': ctx.get('precheck'),
                'control_requests': ctx['control_requests'],
                'media_request_count': ctx['stats']['media_request_count'],
            }
            if peeked_playlist is not None:
                result_inspect['playlist_segments'] = len(peeked_playlist.segments)
                result_inspect['playlist_duration_sec'] = round(
                    sum(seg.duration for seg in peeked_playlist.segments), 3
                )
            if serialized_audio:
                result_inspect['audio_renditions'] = serialized_audio
            if resolved.is_dual_track and resolved.selected_audio_rendition is not None:
                result_inspect['selected_audio_rendition'] = {
                    'group_id': resolved.selected_audio_rendition.group_id,
                    'name': resolved.selected_audio_rendition.name,
                    'uri': resolved.audio_url,
                }
            return result_inspect

        cert_der: bytes | None = None
        if not asset.has_drm:
            cert_info = {'source': 'none', 'reason': 'clear-stream'}
        elif cert_path is not None or asset.cert_url == FPS_CERT_URL:
            cert_der, cert_info = self._ensure_run_certificate(ctx)
        else:
            safe_id = sanitize_filename(station_info.station_id)
            cached_radio_cert = self._path(f'radio_cert_{safe_id}.der')
            if cached_radio_cert.is_file():
                cert_der = cached_radio_cert.read_bytes()
                cert_info = {'source': 'cache', 'path': str(cached_radio_cert)}
            else:
                cert_der = fetch_radio_certificate(http, asset.cert_url, user_agent=ua)
                _write_bytes_atomic(cached_radio_cert, cert_der)
                cert_info = {'source': 'fetched', 'path': str(cached_radio_cert)}

        track_meta: TrackMetadata | None = None
        artwork_embedded = False
        if embed_metadata:
            art_bytes = None
            art_mime = ''
            if embed_artwork and station_info.artwork_url:
                try:
                    art_res = fetch_artwork(http, station_info.artwork_url)
                    if art_res is not None:
                        art_bytes, art_mime = art_res
                        artwork_embedded = bool(art_bytes)
                except Exception as exc:  # noqa: BLE001
                    _log.debug('radio artwork fetch skipped: {}', exc)
            track_meta = station_info.to_track_metadata(artwork=art_bytes, artwork_mime=art_mime)

        if resolved.is_dual_track:
            rec = record_radio_dual_stream(
                http,
                client,
                session,
                resolved.media_url,
                resolved.audio_url,
                cert_der,
                target,
                duration=duration_val,
                key_server_url=asset.key_server_url,
                event=event,
                headers={'User-Agent': ua},
                overwrite=overwrite,
                metadata=track_meta,
                faststart=faststart,
                concurrency=concurrency_val,
                station_id=station_info.station_id,
                key_server_query_parameters=asset.key_server_query_parameters,
            )
        else:
            rec = record_radio_stream(
                http,
                client,
                session,
                resolved.media_url,
                cert_der,
                target,
                duration=duration_val,
                key_server_url=asset.key_server_url,
                event=event,
                headers={'User-Agent': ua},
                overwrite=overwrite,
                metadata=track_meta,
                faststart=faststart,
                concurrency=concurrency_val,
                station_id=station_info.station_id,
                key_server_query_parameters=asset.key_server_query_parameters,
                initial_playlist=resolved.direct_playlist,
            )
        actual_info = inspect_mp4_artifact(target)
        _log.info(
            'radio: wrote {} ({}, {:.1f}s, {} segs, {} key(s))',
            rec['output'],
            format_bytes(int(rec['bytes'])),
            float(rec['duration_recorded']),
            int(rec['segments_recorded']),
            len(rec['key_uris']),
        )
        return {
            'mode': 'radio',
            'kind': 'station',
            'station_type': station_type,
            'is_video': is_video,
            'is_vod': bool(rec.get('is_vod', False)),
            'is_dual_track': resolved.is_dual_track,
            'is_geoblocked': is_geoblocked_radio_url(resolved.media_url),
            'has_drm': asset.has_drm,
            'auth_path': 'android_native',
            'station_id': station_info.station_id,
            'station_name': station_info.name,
            'storefront': station_info.storefront,
            'is_live': station_info.is_live,
            'key_server_url': asset.key_server_url,
            'output': rec['output'],
            'bytes': rec['bytes'],
            'quality': quality,
            'variant': resolved.describe,
            'duration_requested': rec['duration_requested'],
            'duration_recorded': rec['duration_recorded'],
            'segments_recorded': rec['segments_recorded'],
            'key_uris': rec['key_uris'],
            'key_rotations': rec['key_rotations'],
            'polls': rec['polls'],
            'metadata_applied': bool(embed_metadata),
            'artwork_embedded': artwork_embedded,
            'faststart': bool(faststart),
            'verification': {'actual': actual_info, 'warnings': []},
            'precheck': ctx.get('precheck'),
            'control_requests': ctx['control_requests'],
            'media_request_count': ctx['stats']['media_request_count'],
            'fps_cert': cert_info,
        }

    def run_batch(self, urls: list[str] | tuple[str, ...], quality: str = 'alac',
                  out: str | None = None, *, store_state=None,
                  source: str = 'subplayback', session_path=None,
                  cert_path=None, tracks: str | None = None,
                  overwrite: bool = False, name_template: str | None = None,
                  embed_metadata: bool = True, embed_artwork: bool = True,
                  artwork_size: int = DEFAULT_ARTWORK_SIZE,
                  fetch_lyrics: bool = True, media_user_token: str | None = None,
                  faststart: bool = True,
                  concurrency: int = DEFAULT_CONCURRENCY,
                  relogin: bool = False, email: str | None = None,
                  password_file=None, password_provider=None,
                  two_factor=None,
                  skip_precheck: bool = False,
                  lease: bool = False,
                  video_quality: str = 'best',
                  duration: float | None = None,
                  track_limit: int = DEFAULT_RADIO_TRACK_LIMIT) -> dict:
        """Process multiple media URLs sequentially under shared session/lease state and return a summary."""
        quality = validate_quality(quality)
        video_quality = validate_video_quality(video_quality)
        concurrency = validate_concurrency(concurrency)
        duration_val = validate_radio_duration(duration) if duration is not None else None
        limit_val = validate_radio_track_limit(track_limit)
        if name_template is not None:
            validate_name_template(name_template)
        effective_template = DEFAULT_NAME_TEMPLATE if name_template is None else name_template
        url_list = [u.strip() for u in (urls or ()) if isinstance(u, str) and u.strip()]
        if not url_list:
            raise ConfigError('at least one URL is required for batch run')
        if tracks is not None:
            parse_track_selection(tracks)
        out_dir = _resolve_batch_output_dir(out)
        ctx = self._prepare_run_context(
            store_state=store_state, source=source,
            session_path=session_path, cert_path=cert_path,
            relogin=relogin, email=email,
            password_file=password_file, password_provider=password_provider,
            two_factor=two_factor,
            skip_precheck=skip_precheck,
            lease=lease,
        )
        if media_user_token:
            ctx['media_user_token'] = media_user_token
            ctx['media_user_token_source'] = 'explicit'

        succeeded: list[dict] = []
        failed: list[dict] = []
        collections: list[dict] = []
        queue: list[tuple[StoreLink, str, CatalogTrack | None, str]] = []
        station_links: list[StoreLink] = []
        parsed_links: list[StoreLink] = []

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
            parsed_links.append(link)

        all_stations = bool(parsed_links) and all(lk.kind == 'station' for lk in parsed_links) and not failed
        cert_info: dict[str, Any] | None = None
        if not all_stations:
            self._run_subscription_precheck(ctx)
            _, cert_info = self._ensure_run_certificate(ctx)

        for link in parsed_links:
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
                    collection = self._resolve_catalog(ctx, link)
                    selected = select_tracks(collection.tracks, tracks)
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
                collections.append({
                    **collection.to_dict(),
                    'selected_tracks': len(selected),
                })
                _log.info(
                    'catalog: {} {} ({}) -> {}/{} tracks via {}',
                    collection.kind,
                    collection.resource_id,
                    collection.title or 'untitled',
                    len(selected),
                    len(collection.tracks),
                    collection.source,
                )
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
                single_meta = self._resolve_song_meta(ctx, link, adam_id)
                queue.append((link, adam_id, single_meta, link.kind))

        used_names: set[str] = set()
        lease_summary = None
        try:
            if queue:
                self._start_lease(ctx)
            for pos, (track_link, adam_id, track_meta, kind) in enumerate(queue, 1):
                self._renew_lease_if_needed(ctx)
                title = track_meta.title if track_meta is not None else ''
                naming_track = track_meta if track_meta is not None else CatalogTrack(adam_id=adam_id, kind=kind)
                target = _unique_batch_target(out_dir, naming_track, effective_template, used_names)
                _log.info(
                    'track {}/{}: id={}{} -> {}',
                    pos,
                    len(queue),
                    adam_id,
                    f' title={title!r}' if title else '',
                    target,
                )
                try:
                    result = self._execute_single_track(
                        ctx, link=track_link, adam_id=adam_id,
                        quality=quality, target=target,
                        overwrite=overwrite, track_meta=track_meta,
                        embed_metadata=embed_metadata, embed_artwork=embed_artwork,
                        artwork_size=artwork_size, fetch_lyrics=fetch_lyrics,
                        faststart=faststart,
                        concurrency=concurrency,
                        video_quality=video_quality,
                    )
                    succeeded.append({
                        'index': pos,
                        'url': track_link.url,
                        'adam_id': adam_id,
                        'title': title,
                        'output': result['output'],
                        'bytes': result['bytes'],
                        'variant': result['variant'],
                        'key_uri': result['key_uri'],
                        'metadata_applied': result['metadata_applied'],
                        'artwork_embedded': result['artwork_embedded'],
                        'lyrics_status': result['lyrics_status'],
                        'faststart': result['faststart'],
                    })
                except Exception as exc:
                    _log.error('track {}/{} failed (id={}): {}', pos, len(queue), adam_id, exc)
                    failed.append({
                        'index': pos,
                        'url': track_link.url,
                        'adam_id': adam_id,
                        'title': title,
                        'output': str(target),
                        'error_type': type(exc).__name__,
                        'error': str(exc),
                    })
        finally:
            lease_summary = self._stop_lease(ctx)

        station_prechecks: list[dict[str, Any]] = []
        for station_link in station_links:
            try:
                station_res = self.run_radio(
                    station_link.url,
                    quality=quality,
                    out=str(out_dir),
                    duration=duration_val,
                    storefront=station_link.storefront,
                    store_state=store_state,
                    session_path=session_path,
                    cert_path=cert_path,
                    overwrite=overwrite,
                    embed_metadata=embed_metadata,
                    embed_artwork=embed_artwork,
                    artwork_size=artwork_size,
                    media_user_token=media_user_token,
                    faststart=faststart,
                    relogin=False,
                    email=email,
                    password_file=password_file,
                    password_provider=password_provider,
                    two_factor=two_factor,
                    skip_precheck=skip_precheck,
                    video_quality=video_quality,
                    concurrency=concurrency,
                    track_limit=limit_val,
                    name_template=name_template,
                    fetch_lyrics=fetch_lyrics,
                    source=source,
                    lease=lease,
                    used_names=used_names,
                )
                raw_ctrl = station_res.get('control_requests')
                if isinstance(ctx.get('control_requests'), list) and isinstance(raw_ctrl, list):
                    ctx['control_requests'].extend(raw_ctrl)
                ctx['stats']['media_request_count'] += int(station_res.get('media_request_count') or 0)
                if cert_info is None and isinstance(station_res.get('fps_cert'), dict):
                    cert_info = station_res.get('fps_cert')
                if isinstance(station_res.get('precheck'), dict):
                    station_prechecks.append(station_res['precheck'])
                if station_res.get('station_type') == 'tracks':
                    for item in station_res.get('succeeded') or []:
                        entry = dict(item)
                        entry.setdefault('url', station_link.url)
                        succeeded.append(entry)
                    for item in station_res.get('failed') or []:
                        entry = dict(item)
                        entry.setdefault('url', station_link.url)
                        failed.append(entry)
                else:
                    raw_keys = station_res.get('key_uris')
                    first_key = raw_keys[0] if isinstance(raw_keys, list) and raw_keys else None
                    succeeded.append({
                        'index': len(succeeded) + len(failed) + 1,
                        'url': station_link.url,
                        'adam_id': station_res.get('station_id') or station_link.resource_id,
                        'title': station_res.get('station_name') or '',
                        'output': station_res.get('output'),
                        'bytes': station_res.get('bytes'),
                        'variant': station_res.get('variant'),
                        'key_uri': first_key,
                        'metadata_applied': station_res.get('metadata_applied'),
                        'artwork_embedded': station_res.get('artwork_embedded'),
                        'lyrics_status': None,
                        'faststart': station_res.get('faststart'),
                        'station_type': station_res.get('station_type'),
                    })
            except Exception as exc:
                _log.error('station failed (id={}): {}', station_link.resource_id, exc)
                failed.append({
                    'url': station_link.url,
                    'adam_id': station_link.resource_id,
                    'title': '',
                    'error_type': type(exc).__name__,
                    'error': str(exc),
                })

        if ctx.get('precheck') is None and station_prechecks:
            ctx['precheck'] = _summarize_station_prechecks(station_prechecks)
        total_items = len(succeeded) + len(failed)

        _log.info(
            'batch done: {}/{} succeeded, {} failed (dir={})',
            len(succeeded),
            total_items,
            len(failed),
            out_dir,
        )
        return {
            'mode': 'batch',
            'source': ctx['normalized_source'],
            'inputs': url_list,
            'collections': collections,
            'quality': quality,
            'name_template': effective_template,
            'output_dir': str(out_dir),
            'total': total_items,
            'succeeded_count': len(succeeded),
            'failed_count': len(failed),
            'succeeded': succeeded,
            'failed': failed,
            'concurrency': concurrency,
            'relogged_in': bool(ctx.get('relogged_in', False)),
            'precheck': ctx.get('precheck'),
            'lease': lease_summary,
            'control_requests': ctx['control_requests'],
            'media_request_count': ctx['stats']['media_request_count'],
            'fps_cert': cert_info,
        }


def _is_collection_link(link: StoreLink) -> bool:
    return (link.kind == 'album' and link.track_id is None) or link.kind == 'playlist'


def _merge_catalog_tracks(primary: CatalogTrack | None, fallback: CatalogTrack | None) -> CatalogTrack | None:
    if primary is None:
        return fallback
    if fallback is None:
        return primary
    return CatalogTrack(
        adam_id=primary.adam_id or fallback.adam_id,
        title=primary.title or fallback.title,
        track_number=primary.track_number if primary.track_number is not None else fallback.track_number,
        disc_number=primary.disc_number if primary.disc_number is not None else fallback.disc_number,
        kind=primary.kind or fallback.kind,
        artist=primary.artist or fallback.artist,
        album=primary.album or fallback.album,
        album_artist=primary.album_artist or fallback.album_artist,
        release_date=primary.release_date or fallback.release_date,
        genre=primary.genre or fallback.genre,
        composer=primary.composer or fallback.composer,
        track_total=primary.track_total if primary.track_total is not None else fallback.track_total,
        disc_total=primary.disc_total if primary.disc_total is not None else fallback.disc_total,
        artwork_url=primary.artwork_url or fallback.artwork_url,
        artwork_width=primary.artwork_width or fallback.artwork_width,
        artwork_height=primary.artwork_height or fallback.artwork_height,
        has_lyrics=primary.has_lyrics or fallback.has_lyrics,
        isrc=primary.isrc or fallback.isrc,
        duration_ms=primary.duration_ms if primary.duration_ms is not None else fallback.duration_ms,
        sample_rate=primary.sample_rate if primary.sample_rate is not None else fallback.sample_rate,
        bit_rate=primary.bit_rate if primary.bit_rate is not None else fallback.bit_rate,
    )


def _is_directory_output(out: str | None) -> bool:
    if out is None:
        return False
    raw = str(out)
    path = Path(raw).expanduser()
    return raw.endswith(('/', '\\')) or path.is_dir()


def _track_filename(
    adam_id: str,
    kind: str = 'songs',
    *,
    track: CatalogTrack | None = None,
    name_template: str | None = None,
) -> str:
    ext = '.mp4' if kind in ('music-video', 'music-videos') else '.m4a'
    if name_template is not None:
        target_track = track if track is not None else CatalogTrack(adam_id=adam_id, kind=kind)
        return format_track_filename(target_track, template=name_template, ext=ext)
    return f'{adam_id}{ext}'


def _unique_batch_target(
    out_dir: Path,
    track: CatalogTrack,
    name_template: str,
    used_names: set[str],
) -> Path:
    name = _track_filename(track.adam_id, track.kind, track=track, name_template=name_template)
    key = name.lower()
    if key in used_names:
        stem, dot, ext = name.rpartition('.')
        if dot:
            name = f'{stem} ({track.adam_id}).{ext}'
        else:
            name = f'{name} ({track.adam_id})'
        key = name.lower()
    used_names.add(key)
    return out_dir / name


def _unique_station_target(
    out_dir: Path,
    default_name: str,
    station_id: str,
    used_names: set[str],
) -> Path:
    name = default_name
    key = name.lower()
    if key in used_names:
        stem, dot, ext = name.rpartition('.')
        candidate = f'{stem} ({station_id}).{ext}' if dot else f'{name} ({station_id})'
        suffix_idx = 2
        while candidate.lower() in used_names:
            candidate = f'{stem} ({station_id}-{suffix_idx}).{ext}' if dot else f'{name} ({station_id}-{suffix_idx})'
            suffix_idx += 1
        name = candidate
        key = name.lower()
    used_names.add(key)
    return out_dir / name


def _summarize_station_prechecks(prechecks: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not prechecks:
        return None
    if len(prechecks) == 1:
        return dict(prechecks[0])
    states = [str(item['state']) for item in prechecks if item.get('state')]
    unique_states = list(dict.fromkeys(states))
    sources = [str(item['source']) for item in prechecks if item.get('source')]
    unique_sources = list(dict.fromkeys(sources))
    return {
        'skipped': all(bool(item.get('skipped', False)) for item in prechecks),
        'ok': all(bool(item.get('ok', True)) for item in prechecks),
        'state': unique_states[0] if len(unique_states) == 1 else ('mixed' if unique_states else 'unknown'),
        'states': unique_states,
        'source': unique_sources[0] if len(unique_sources) == 1 else 'station_batch',
        'requests': sum(int(item.get('requests') or 0) for item in prechecks),
        'stations': len(prechecks),
    }


def _resolve_single_output(
    out: str | None,
    adam_id: str,
    kind: str,
    *,
    track: CatalogTrack | None = None,
    name_template: str | None = None,
) -> Path:
    if out is None:
        if name_template is not None:
            return Path(_track_filename(adam_id, kind, track=track, name_template=name_template))
        return Path('out.mp4')
    raw = str(out)
    path = Path(raw).expanduser()
    if raw.endswith(('/', '\\')) or path.is_dir():
        path.mkdir(parents=True, exist_ok=True)
        return path / _track_filename(adam_id, kind, track=track, name_template=name_template)
    return path


def _resolve_batch_output_dir(out: str | None) -> Path:
    target = Path('out') if out is None else Path(out).expanduser()
    if target.exists() and not target.is_dir():
        raise ConfigError(
            'output path for album/playlist/batch download must be a directory',
            path=str(target),
        )
    target.mkdir(parents=True, exist_ok=True)
    return target


def _normalize_run_source(source: str) -> str:
    if source == 'subplayback':
        return 'subplayback'
    if source == 'enhanced-hls':
        return 'enhanced-hls'
    raise ConfigError('unknown playback source: ' + str(source))


def _validate_der_certificate(data: bytes) -> None:
    if not data:
        raise ValueError('certificate payload is empty')
    offset = 0
    total = len(data)
    count = 0
    while offset < total:
        if offset + 2 > total or data[offset] != 0x30:
            raise ValueError(f'missing ASN.1 DER SEQUENCE tag (0x30) at offset {offset}')
        length_byte = data[offset + 1]
        if length_byte < 0x80:
            header_len = 2
            content_len = length_byte
        elif length_byte == 0x80:
            raise ValueError(f'indefinite-length BER encoding is not valid DER at offset {offset}')
        else:
            num_len_bytes = length_byte & 0x7F
            if num_len_bytes > 4 or offset + 2 + num_len_bytes > total:
                raise ValueError(f'truncated DER length header at offset {offset}')
            content_len = int.from_bytes(data[offset + 2:offset + 2 + num_len_bytes], 'big')
            header_len = 2 + num_len_bytes
        if content_len <= 0 or offset + header_len + content_len > total:
            raise ValueError(
                f'DER length mismatch at offset {offset} (needs {offset + header_len + content_len} bytes, got {total})'
            )
        offset += header_len + content_len
        count += 1
    if count == 0:
        raise ValueError('certificate payload contained no DER structures')


def _write_bytes_atomic(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f'.{target.name}.',
        suffix='.part',
        dir=str(target.parent),
    )
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _resolve_fps_certificate(
    runtime: 'Runtime',
    cert_path=None,
    *,
    http=None,
) -> tuple[bytes, dict]:
    if cert_path is not None:
        path = Path(cert_path).expanduser()
        if not path.exists():
            raise ConfigError(
                f'FPS certificate file not found at {path}. '
                'Pass a valid DER file via --cert <path>, or omit --cert to auto-fetch and cache it.'
            )
        return path.read_bytes(), {'source': 'explicit', 'path': str(path)}

    cache_path = runtime.state_dir / 'fps_cert.der'
    if cache_path.is_file():
        cached = cache_path.read_bytes()
        if cached:
            return cached, {'source': 'cache', 'path': str(cache_path)}

    http_call = http or runtime._http_callable()
    headers = {'User-Agent': runtime.user_agent} if getattr(runtime, 'user_agent', None) else None
    # Static CDN responses (e.g. s.mzstatic.com) may carry a cached Date header
    # that lags real time by hours; never let it skew the auth/OTP clock.
    clock = getattr(runtime, 'clock', None)
    saved_offset = getattr(clock, 'offset', None)
    try:
        fetched = fetch_fps_certificate(http_call, headers=headers)
    except Exception as error:
        raise FpsError(
            f'failed to auto-fetch FPS certificate from {FPS_CERT_URL}: {error}. '
            f'Place a valid DER certificate manually at {cache_path} or pass --cert <path>.'
        ) from error
    finally:
        if clock is not None and saved_offset is not None and hasattr(clock, 'offset'):
            clock.offset = saved_offset

    try:
        _validate_der_certificate(fetched)
    except ValueError as error:
        raise FpsError(
            f'auto-fetched FPS certificate from {FPS_CERT_URL} is invalid ({error}). '
            f'Place a valid DER certificate manually at {cache_path} or pass --cert <path>.'
        ) from error

    _write_bytes_atomic(cache_path, fetched)
    return fetched, {'source': 'fetched', 'path': str(cache_path)}

