"""Environment, TLS, dependency, and state diagnostics for `hiro doctor`."""

from __future__ import annotations

import contextlib
import io
import json
import socket
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .backends.port import (
    STORE_BAG_URL,
    DeviceProfile,
    describe_profile_kind,
    load_store_session,
    validate_store_profile,
)
from .errors import ConfigError, NetError
from .live import FPS_CERT_URL, PLAY_HOST
from .urls import STORE_HOST

GSA_LOOKUP = 'https://gsa.apple.com/grandslam/GsService2/lookup'
AMP_WEB = f'https://{STORE_HOST}'


@dataclass(frozen=True)
class PlaybackSource:
    """Descriptor for a named playback dispatch source and its availability."""

    name: str
    available: bool
    missing: tuple[str, ...] = ()


ENHANCED_HLS = PlaybackSource(name='enhanced-hls', available=True)
SUBPLAYBACK = PlaybackSource(name='subplayback', available=True)
PLAYBACK_SOURCES = {source.name: source for source in (ENHANCED_HLS, SUBPLAYBACK)}

def tls_report(host: str, timeout: float = 10.0) -> dict:
    """Perform a TLS handshake against *host* on port 443 and return verification status."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                return {'host': host, 'verified': True, 'version': tls.version()}
    except ssl.SSLCertVerificationError as error:
        return {'host': host, 'verified': False, 'error': 'certificate: ' + str(getattr(error, 'reason', None) or error)}
    except OSError as error:
        return {'host': host, 'verified': False, 'error': type(error).__name__ + ': ' + str(error)[:80]}


def probe_endpoints(http, timeout: float = 15.0) -> dict:
    """Probe store, auth, play, and certificate CDN endpoints."""
    report = {}
    checks = {
        'bag': STORE_BAG_URL,
        'gsa_lookup': GSA_LOOKUP,
        'amp_web': AMP_WEB,
        'play': PLAY_HOST,
        'fps_cert': FPS_CERT_URL,
    }
    for name, url in checks.items():
        host = urlparse(url).hostname or ''
        entry: dict[str, Any] = {'url': url, 'tls': tls_report(host, timeout)}
        try:
            response = http.get(url, headers={'User-Agent': 'akd/1.0'})
            entry['status'] = response.status
            entry['bytes'] = len(response.body)
            entry['ok'] = 200 <= response.status < 300
        except NetError as error:
            entry['status'] = None
            entry['ok'] = False
            entry['error'] = str(error)[:160]
        report[name] = entry
    return report


def check_kotone() -> tuple[bool, str | None]:
    """Return whether the optional/external kotone module can be imported."""
    try:
        import kotone  # noqa: F401
        return True, None
    except Exception as exc:  # noqa: BLE001
        return False, f'{type(exc).__name__}: {exc}'


def run_kotone_selftest() -> dict:
    """Run kotone's offline SPC/GUID self-test and return a structured summary."""
    try:
        from kotone import cli as kotone_cli
    except Exception as exc:  # noqa: BLE001
        return {
            'available': False,
            'ok': False,
            'checks': {},
            'error': f'{type(exc).__name__}: {exc}',
        }

    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            exit_code = int(kotone_cli.main(['selftest', '--json']))
        payload = json.loads(buf.getvalue())
    except Exception as exc:  # noqa: BLE001
        return {
            'available': True,
            'ok': False,
            'checks': {},
            'error': f'{type(exc).__name__}: {exc}',
        }
    checks = dict(payload.get('checks') or {})
    return {
        'available': True,
        'ok': bool(payload.get('ok')) and exit_code == 0,
        'exit_code': exit_code,
        'checks': checks,
    }

def _validate_der_bytes(data: bytes) -> str | None:
    if not data:
        return 'certificate payload is empty'
    offset = 0
    total = len(data)
    count = 0
    while offset < total:
        if offset + 2 > total or data[offset] != 0x30:
            return f'missing ASN.1 DER SEQUENCE tag (0x30) at offset {offset}'
        length_byte = data[offset + 1]
        if length_byte < 0x80:
            header_len = 2
            content_len = length_byte
        elif length_byte == 0x80:
            return f'indefinite-length BER encoding is not allowed at offset {offset}'
        else:
            len_octets = length_byte & 0x7F
            if offset + 2 + len_octets > total:
                return f'truncated DER length header at offset {offset}'
            header_len = 2 + len_octets
            content_len = int.from_bytes(data[offset + 2 : offset + header_len], 'big')
        if offset + header_len + content_len > total:
            return (
                f'DER length mismatch at offset {offset} '
                f'(needs {offset + header_len + content_len} bytes, got {total})'
            )
        offset += header_len + content_len
        count += 1
    if count == 0:
        return 'certificate payload contained no DER structures'
    return None


def inspect_cert_state(state_dir: Path | str, cert_path: Path | str | None = None) -> dict:
    """Inspect FPS certificate readiness from explicit --cert or <state>/fps_cert.der cache."""
    if cert_path is not None:
        target = Path(cert_path).expanduser()
        if not target.is_file():
            return {
                'mode': 'explicit',
                'path': str(target),
                'exists': False,
                'valid': False,
                'ready': False,
                'auto_fetch': False,
                'error': f'certificate file not found: {target}',
            }
        try:
            data = target.read_bytes()
        except OSError as exc:
            return {
                'mode': 'explicit',
                'path': str(target),
                'exists': True,
                'valid': False,
                'ready': False,
                'auto_fetch': False,
                'error': f'{type(exc).__name__}: {str(exc)[:160]}',
            }
        err = _validate_der_bytes(data)
        result = {
            'mode': 'explicit',
            'path': str(target),
            'exists': True,
            'valid': err is None,
            'ready': err is None,
            'auto_fetch': False,
            'bytes': len(data),
        }
        if err is not None:
            result['error'] = err
        return result

    cache_path = Path(state_dir).expanduser() / 'fps_cert.der'
    if cache_path.is_file():
        try:
            data = cache_path.read_bytes()
        except OSError as exc:
            return {
                'mode': 'cache',
                'path': str(cache_path),
                'exists': True,
                'valid': False,
                'ready': False,
                'auto_fetch': True,
                'url': FPS_CERT_URL,
                'error': f'{type(exc).__name__}: {str(exc)[:160]}',
            }
        if data:
            err = _validate_der_bytes(data)
            result = {
                'mode': 'cache',
                'path': str(cache_path),
                'exists': True,
                'valid': err is None,
                'ready': err is None,
                'auto_fetch': True,
                'url': FPS_CERT_URL,
                'bytes': len(data),
            }
            if err is not None:
                result['error'] = err
            return result

    return {
        'mode': 'auto-fetch',
        'path': str(cache_path),
        'exists': cache_path.is_file(),
        'valid': False,
        'ready': True,
        'auto_fetch': True,
        'url': FPS_CERT_URL,
    }


def inspect_device_state(state_dir: Path | str) -> dict:
    """Check <state>/device.json existence, schema validity, and store-profile readiness."""
    device_path = Path(state_dir).expanduser() / 'device.json'
    if not device_path.is_file():
        return {
            'path': str(device_path),
            'exists': False,
            'valid': False,
            'store_ready': False,
        }
    try:
        data = json.loads(device_path.read_text(encoding='utf-8'))
        if not isinstance(data, dict):
            raise ValueError('device.json must contain a JSON object')
        profile = DeviceProfile.from_dict(data)
    except Exception as exc:  # noqa: BLE001
        return {
            'path': str(device_path),
            'exists': True,
            'valid': False,
            'store_ready': False,
            'error': f'{type(exc).__name__}: {str(exc)[:160]}',
        }

    kind = describe_profile_kind(profile)
    try:
        validate_store_profile(profile)
        store_ready = True
        error = None
    except Exception as exc:  # noqa: BLE001
        store_ready = False
        error = str(exc)[:160]
    result = {
        'path': str(device_path),
        'exists': True,
        'valid': True,
        'store_ready': store_ready,
        'profile_kind': kind,
    }
    if error is not None:
        result['error'] = error
    return result


def inspect_session_state(state_dir: Path | str) -> dict:
    """Check <state>/session.json existence and consumable session readiness without leaking secrets."""
    session_path = Path(state_dir).expanduser() / 'session.json'
    if not session_path.is_file():
        return {
            'path': str(session_path),
            'exists': False,
            'valid': False,
            'ready': False,
            'has_dsid': False,
            'has_password_token': False,
            'has_cookies': False,
        }
    try:
        session = load_store_session(session_path)
    except (ConfigError, KeyError, TypeError, ValueError, OSError) as exc:
        return {
            'path': str(session_path),
            'exists': True,
            'valid': False,
            'ready': False,
            'has_dsid': False,
            'has_password_token': False,
            'has_cookies': False,
            'error': f'{type(exc).__name__}: {str(exc)[:160]}',
        }
    has_dsid = bool(session.dsid)
    has_password_token = bool(session.password_token)
    has_cookies = bool(session.cookies and len(session.cookies.cookies) > 0)
    return {
        'path': str(session_path),
        'exists': True,
        'valid': True,
        'ready': has_dsid and (has_password_token or has_cookies),
        'has_dsid': has_dsid,
        'has_password_token': has_password_token,
        'has_cookies': has_cookies,
    }


def inspect_state_readiness(state_dir: Path | str, cert_path: Path | str | None = None) -> dict:
    """Inspect device.json, session.json, and fps_cert.der readiness in a state directory."""
    base = Path(state_dir).expanduser()
    device = inspect_device_state(base)
    session = inspect_session_state(base)
    cert = inspect_cert_state(base, cert_path=cert_path)
    return {
        'state_dir': str(base),
        'device': device,
        'session': session,
        'fps_cert': cert,
        'ready': bool(device['store_ready'] and session['ready'] and cert['ready']),
    }


def inspect_key_sources(
    state_dir: Path | str = 'state',
    cert_path: Path | str | None = None,
    *,
    cert_info: dict | None = None,
) -> dict:
    """Check dynamic key-source capabilities (kotone importability, FPS cert, classic-fpc gaps)."""
    def _classic_available() -> bool:
        try:
            from .classic import is_classic_vm_available
            return bool(is_classic_vm_available())
        except Exception:
            return False
    kotone_ok, kotone_error = check_kotone()
    resolved_cert = cert_info if cert_info is not None else inspect_cert_state(state_dir, cert_path=cert_path)
    fps_missing: list[str] = []
    if not kotone_ok:
        fps_missing.append('kotone')
    if not resolved_cert.get('ready', False):
        fps_missing.append('fps_cert')
    kotone_entry: dict = {'available': kotone_ok}
    if kotone_error is not None:
        kotone_entry['error'] = kotone_error
    return {
        'fps': {
            'available': kotone_ok and bool(resolved_cert.get('ready', False)),
            'missing': fps_missing,
            'kotone': kotone_entry,
            'fps_cert': resolved_cert,
        },
        'classic-fpc': {
            'available': _classic_available(),
            'missing': [] if _classic_available() else ['classic_vm.xz'],
        },
    }


def build_doctor_report(
    state_dir: Path | str = 'state',
    cert_path: Path | str | None = None,
    *,
    selftest: bool = False,
) -> dict:
    """Build the complete local capability and state-readiness report for `hiro doctor`."""
    from .backends import available_backends

    sources: dict[str, dict] = {}
    for name, source in PLAYBACK_SOURCES.items():
        sources[name] = {'available': source.available, 'missing': list(source.missing)}

    backends: dict[str, dict[str, Any]] = {
        name: {'available': ok, 'missing': list(missing)}
        for name, (ok, missing) in available_backends().items()
    }
    port_backend = backends.get('port', {'available': False, 'missing': ['port']})
    port_ok = bool(port_backend.get('available', False))
    port_missing = list(port_backend.get('missing', []))

    state = inspect_state_readiness(state_dir, cert_path=cert_path)
    key_sources = inspect_key_sources(state_dir, cert_path=cert_path, cert_info=state['fps_cert'])

    return {
        'playback_sources': sources,
        'backends': backends,
        'key_sources': key_sources,
        'login': {
            'available': port_ok,
            'missing': port_missing,
            'session_output': 'session.json',
            'flows': ['store-password'],
            'deprecated_flows': ['gsa-pet'],
            'two_factor': ['trusted-device'],
            'platforms': ['android'],
        },
        'device': {
            'available': True,
            'missing': [],
            'commands': ['new', 'import', 'list', 'show', 'verify', 'export', 'remove'],
            'formats': ['hiro', 'reference'],
        },
        'state': state,
        **({'kotone_selftest': run_kotone_selftest()} if selftest else {}),
    }
