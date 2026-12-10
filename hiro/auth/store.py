"""Store URL bag, HTTP cookie jar, session persistence, and signed store client."""

from __future__ import annotations

import json
import plistlib
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..crypto import b64encode
from ..errors import service_error_hint
from .adi_state import PROFILE_GRANDSLAM, PROFILE_STORE

STORE_BAG_URL = 'https://init.itunes.apple.com/bag.xml?ix=6'
DEFAULT_STOREFRONT = '143441'
DEFAULT_AGENT = 'Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)'


class StoreError(Exception):
    """Error raised when a store bag, profile, login, or signed request fails."""
    pass


@dataclass
class Cookie:
    """Single HTTP cookie entry with domain, path, and optional expiry timestamp."""

    name: str
    value: str
    domain: str
    path: str = '/'
    expires: float | None = None

    def matches(self, host: str, path: str, now: float) -> bool:
        """Return ``True`` if this cookie is valid at ``now`` for ``host`` and ``path``."""
        if self.expires is not None and self.expires <= now:
            return False
        domain = self.domain.lstrip('.').lower()
        if not (host.lower() == domain or host.lower().endswith('.' + domain)):
            return False
        return path.startswith(self.path)


def _dump_store_reply(body: bytes, attempt: str) -> None:
    # Diagnostic hook: keep the raw reply when the caller asks for it.
    import os
    from pathlib import Path

    directory = os.environ.get('HIRO_STORE_DUMP')
    if not directory:
        return
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    (target / ('store_login_%s.bin' % attempt)).write_bytes(bytes(body))


class CookieJar:
    """Minimal in-memory cookie jar supporting Set-Cookie updates and header formatting."""

    def __init__(self) -> None:
        self.cookies: list[Cookie] = []
        self._lock = threading.RLock()

    def update_from_headers(self, url: str, headers) -> None:
        """Parse ``Set-Cookie`` headers from a response for ``url`` into the jar."""
        parsed = urlparse(url)
        host = parsed.hostname or ''
        path = parsed.path or '/'
        items = headers.items() if hasattr(headers, 'items') else headers
        for name, value in items:
            if name.lower() != 'set-cookie':
                continue
            parts = [item.strip() for item in value.split(';')]
            if not parts or '=' not in parts[0]:
                continue
            key, _, cookie_value = parts[0].partition('=')
            cookie = Cookie(name=key.strip(), value=cookie_value.strip(), domain=host, path=path)
            for attribute in parts[1:]:
                lowered = attribute.lower()
                if lowered.startswith('domain='):
                    cookie.domain = attribute.split('=', 1)[1].strip()
                elif lowered.startswith('path='):
                    cookie.path = attribute.split('=', 1)[1].strip()
                elif lowered.startswith('expires='):
                    cookie.expires = _parse_cookie_time(attribute.split('=', 1)[1].strip())
                elif lowered.startswith('max-age='):
                    try:
                        cookie.expires = time.time() + int(attribute.split('=', 1)[1])
                    except ValueError:
                        pass
            with self._lock:
                self.cookies = [c for c in self.cookies if c.name != cookie.name or c.domain != cookie.domain]
                self.cookies.append(cookie)

    def header_for(self, url: str, now: float | None = None) -> str:
        """Build the ``Cookie`` request header value matching ``url`` at ``now``."""
        now = time.time() if now is None else now
        parsed = urlparse(url)
        host = parsed.hostname or ''
        path = parsed.path or '/'
        with self._lock:
            matching = [cookie for cookie in self.cookies if cookie.matches(host, path, now)]
        matching.sort(key=lambda cookie: len(cookie.path), reverse=True)
        return '; '.join(cookie.name + '=' + cookie.value for cookie in matching)

    def to_list(self) -> list:
        """Serialize all cookies in the jar into a list of dictionaries."""
        with self._lock:
            return [
                {'name': c.name, 'value': c.value, 'domain': c.domain, 'path': c.path, 'expires': c.expires}
                for c in self.cookies
            ]

    @classmethod
    def from_list(cls, items) -> 'CookieJar':
        """Restore a ``CookieJar`` from a serialized list of cookie dictionaries."""
        jar = cls()
        for item in items or []:
            jar.cookies.append(Cookie(
                name=item['name'], value=item['value'], domain=item.get('domain', ''),
                path=item.get('path', '/'), expires=item.get('expires'),
            ))
        return jar


def _parse_cookie_time(value: str) -> float | None:
    from email.utils import parsedate_to_datetime
    try:
        return parsedate_to_datetime(value).timestamp()
    except (TypeError, ValueError):
        return None


@dataclass
class StoreSession:
    """Authenticated store session carrying device headers, cookies, and account metadata."""

    guid: str
    user_agent: str
    machine_id: str
    storefront: str
    cookies: CookieJar
    account: dict = field(default_factory=dict)

    @property
    def dsid(self) -> str:
        """Return the account directory-services identifier (DSID)."""
        return str(self.account.get('dsPersonId', ''))

    @property
    def password_token(self) -> str:
        """Return the store password token from ``account`` metadata."""
        return str(self.account.get('passwordToken', ''))

    def to_dict(self) -> dict:
        """Serialize the store session into a JSON-compatible dictionary."""
        return {
            'guid': self.guid,
            'user_agent': self.user_agent,
            'machine_id': self.machine_id,
            'storefront': self.storefront,
            'cookies': self.cookies.to_list(),
            'account': self.account,
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'StoreSession':
        """Deserialize a ``StoreSession`` from a persisted session dictionary."""
        return cls(
            guid=data['guid'],
            user_agent=data.get('user_agent', DEFAULT_AGENT),
            machine_id=data.get('machine_id', ''),
            storefront=data.get('storefront', DEFAULT_STOREFRONT),
            cookies=CookieJar.from_list(data.get('cookies')),
            account=data.get('account', {}),
        )


def decode_store_body(body: bytes):
    """Decode a JSON or XML plist store HTTP response body."""
    text = body.lstrip()
    if not text:
        raise StoreError('empty store response')
    if text[:1] in (b'{', b'['):
        return json.loads(text.decode('utf-8'))
    if text[:1] == b'<':
        return plistlib.loads(body)
    raise StoreError('unrecognised store response format')


def storefront_from_bag(bag: dict) -> str:
    """Format the storefront header string from a store URL bag dictionary."""
    if 'storeFrontId' not in bag:
        return DEFAULT_STOREFRONT
    suffix = bag.get('storefront-header-suffix', '')
    return str(bag['storeFrontId']) + str(suffix)


def describe_profile_kind(profile) -> str:
    """Return a human-readable label describing the device profile type."""
    state = getattr(profile, 'state', None)
    if state is None:
        return 'unknown profile (missing state)'
    kind = getattr(state, 'profile', None)
    if kind == PROFILE_STORE:
        return 'store'
    if kind == PROFILE_GRANDSLAM:
        secondary = getattr(state, 'secondary', b'')
        return f'GSA (secondary={len(secondary)}B)'
    if isinstance(kind, int):
        return f'unknown profile (0x{kind:016X})'
    return f'unknown profile ({kind!r})'


def validate_store_profile(profile) -> None:
    """Ensure ``profile`` is a store-capable device profile, raising ``StoreError`` otherwise."""
    state = getattr(profile, 'state', None)
    if state is None or getattr(state, 'profile', None) != PROFILE_STORE:
        raise StoreError(
            'Store login requires a store device profile, got ' + describe_profile_kind(profile) + '. Next: provision or select a store profile via --store-state <dir>.'
        )


class StoreClient:
    """HTTP store client handling URL bags, login flows, cookies, and SAP request signing."""

    def __init__(self, http, *, guid: str | None = None, machine_id_header: str | None = None,
                 otp_header=None, sap=None, clock=None,
                 user_agent: str = DEFAULT_AGENT, protocol: str = 'android_amp',
                 bag_url: str = STORE_BAG_URL, profile=None) -> None:
        if profile is not None:
            validate_store_profile(profile)
            if guid is None:
                guid = profile.store_id
            if machine_id_header is None:
                machine_id_header = profile.machine_id_header()
            if otp_header is None:
                otp_header = (
                    (lambda: profile.otp_header(clock()))
                    if callable(clock)
                    else (lambda: profile.otp_header())
                )
        elif guid is None or machine_id_header is None or otp_header is None:
            raise TypeError(
                'StoreClient requires profile or guid, machine_id_header, and otp_header'
            )
        self.http = http
        self.profile = profile
        self.guid = guid
        self.machine_id_header = machine_id_header
        self.otp_header = otp_header
        self.sap = sap
        self.clock = clock
        self.user_agent = user_agent
        self.protocol = protocol
        self.bag_url = bag_url
        self.bag: dict | None = None
        self.storefront = DEFAULT_STOREFRONT

    def load_bag(self, extra_headers: dict[str, str] | None = None) -> dict:
        """Fetch and cache the store URL bag dictionary and storefront identifier."""
        if self.bag is not None:
            return self.bag
        headers = {'User-Agent': self.user_agent}
        if extra_headers:
            headers.update(extra_headers)
        response = self.http(self.bag_url, b'', headers, 'GET')
        if response.status != 200:
            raise StoreError('bag request failed (HTTP %d)' % response.status)
        bag = decode_store_body(response.body)
        if not isinstance(bag, dict):
            raise StoreError('bag is not a dictionary')
        if 'urlBag' in bag and isinstance(bag['urlBag'], dict):
            bag = bag['urlBag']
        self.bag = bag
        self.storefront = storefront_from_bag(self.bag)
        return self.bag

    def base_headers(self) -> dict:
        """Build default store request headers including storefront and AMD proofs."""
        return {
            'User-Agent': self.user_agent,
            'Content-Type': 'application/x-apple-plist',
            'Accept-Language': 'en-US',
            'X-Apple-Store-Front': self.storefront,
            'X-Apple-AMD-M': self.machine_id_header,
            'X-Apple-AMD': self.otp_header(),
        }

    def login(self, email: str, password: str, two_factor=None, *,
              guid: str | None = None, platform: str | None = None) -> StoreSession:
        if not email or not password:
            raise StoreError('store login requires account name and password')
        bag = self.load_bag()
        url = bag.get('authenticateAccount')
        if not isinstance(url, str) or not url.startswith('https://'):
            raise StoreError('bag has no usable authenticateAccount URL')
        is_android = (platform == 'android') or (platform is None and self.protocol == 'android_amp')
        profile_guid = getattr(self.profile, 'guid', '')
        if guid is not None:
            effective_guid = guid
        elif is_android and profile_guid:
            effective_guid = profile_guid
        else:
            effective_guid = self.guid
        jar = CookieJar()
        code = ''
        retried = False
        redirects = 0
        while True:
            attempt = '1' if not code and not retried else '2'
            payload = {
                'attempt': attempt,
                'appleId': email,
                'password': password + code,
                'rmp': '0',
                'createSession': 'true',
                'why': 'signIn',
                'guid': effective_guid,
            }
            body = plistlib.dumps(payload, fmt=plistlib.FMT_XML)
            headers = self.base_headers()
            cookie_header = jar.header_for(url)
            if cookie_header:
                headers['Cookie'] = cookie_header
            headers['X-Apple-ActionSignature'] = b64encode(self.sap.sign(body))
            response = self.http(url, body, headers, 'POST')
            jar.update_from_headers(url, _response_headers(response))
            if response.status in (302, 307):
                location = _header(_response_headers(response), 'location')
                redirects += 1
                if not location or redirects > 3:
                    raise StoreError('invalid store authentication redirect')
                if location.startswith('/'):
                    parsed = urlparse(url)
                    location = parsed.scheme + '://' + parsed.netloc + location
                url = location
                continue
            if response.status != 200:
                raise StoreError('store authentication HTTP %d' % response.status)
            result = decode_store_body(response.body)
            _dump_store_reply(response.body, attempt)
            if not isinstance(result, dict):
                raise StoreError('store authentication response is not a dictionary')
            action = result.get('action')
            action_kind = action.get('kind') if isinstance(action, dict) else None
            error_val = result.get('errorCode')
            status_val = result.get('status')
            has_failure = (
                bool(result.get('failureType'))
                or (error_val not in (None, '', 0, '0') or isinstance(error_val, bool))
                or (status_val not in (None, '', 0, '0') or isinstance(status_val, bool))
            )
            accepted = (
                bool(result.get('m-allowed'))
                and not has_failure
                and (not action_kind or action_kind == 'SetUserAndReset')
            )
            if accepted and result.get('dsPersonId') and result.get('passwordToken'):
                storefront = _header(_response_headers(response), 'x-set-apple-store-front')
                if not storefront:
                    storefront = _header(_response_headers(response), 'x-apple-store-front') or self.storefront
                return StoreSession(
                    guid=effective_guid,
                    user_agent=self.user_agent,
                    machine_id=self.machine_id_header,
                    storefront=storefront,
                    cookies=jar,
                    account=result,
                )
            failure = str(result.get('failureType') if result.get('failureType') is not None else '')
            if _is_native_2fa_challenge(result):
                if code:
                    hint = service_error_hint('-22947')
                    raise StoreError(
                        'store login verification code rejected (attempt=2, errorCode=-22947)'
                        + (f' — {hint}' if hint else '')
                    )
                if two_factor is None:
                    hint = service_error_hint('-22947')
                    raise StoreError(
                        'store login requires a fresh verification code (errorCode=-22947)'
                        + (f' — {hint}' if hint else '')
                    )
                code = _clean_code(two_factor())
                continue
            if failure == '-5000' and not retried and not code:
                retried = True
                continue
            raise StoreError(_format_store_rejection(result))

    def request(self, session: StoreSession, url: str, body: bytes = b'', method: str = 'GET',
                headers: dict | None = None, *, sign_data: bytes | None = None,
                sign: bool = True):
        """Send an authenticated store request, optionally signing payload/headers with SAP."""
        if '://' not in url:
            bag = self.load_bag()
            target = bag.get(url)
            if not isinstance(target, str):
                raise StoreError('unknown store bag endpoint: ' + url)
            url = target
        signature = (
            b64encode(self.sap.sign(body if sign_data is None else sign_data))
            if (sign and self.sap is not None)
            else None
        )
        extra = dict(headers or {})
        has_explicit_ct = any(key.lower() == 'content-type' for key in extra)
        for name in ('x-token', 'x-dsid', 'cookie', 'x-apple-actionsignature',
                     'x-apple-amd', 'x-apple-amd-m'):
            for key in list(extra):
                if key.lower() == name:
                    extra.pop(key)
        final = self.base_headers()
        if method.upper() == 'GET' and not has_explicit_ct:
            final.pop('Content-Type', None)
        final.update(extra)
        final['X-Dsid'] = session.dsid
        final['X-Token'] = session.password_token
        final['X-Apple-Store-Front'] = session.storefront
        cookie_header = session.cookies.header_for(url)
        if cookie_header:
            final['Cookie'] = cookie_header
        if signature is not None:
            final['X-Apple-ActionSignature'] = signature
        response = self.http(url, body, final, method)
        session.cookies.update_from_headers(url, _response_headers(response))
        return response


def _response_headers(response):
    raw = getattr(response, 'raw_headers', None)
    return raw if raw else response.headers


def _header(headers, name: str) -> str:
    items = headers.items() if hasattr(headers, 'items') else headers
    for key, value in items:
        if key.lower() == name.lower():
            return value
    return ''


def _is_native_2fa_challenge(result: dict) -> bool:
    error_code = str(result.get('errorCode') if result.get('errorCode') is not None else '')
    failure = str(result.get('failureType') if result.get('failureType') is not None else '')
    if error_code == '-22947':
        return True
    if not failure and result.get('customerMessage') == 'MZFinance.BadLogin.Configurator_message':
        return True
    return False


def _format_store_rejection(result: dict, *, prefix: str = 'store authentication rejected') -> str:
    action = result.get('action') or {}
    failure = str(result.get('failureType') if result.get('failureType') is not None else '')
    error_code = str(result.get('errorCode') if result.get('errorCode') is not None else '')
    status = result.get('status')
    parts = [f"failure {failure or 'unknown'}"]
    if error_code:
        parts.append(f'errorCode {error_code}')
    parts.append(f"customer {result.get('customerMessage') or '-'}")
    parts.append(f"action {action.get('kind') or '-'}")
    message = f"{prefix} ({', '.join(parts)})"
    hint = service_error_hint(error_code, failure, status)
    if hint:
        message += ' — ' + hint
    return message


def _clean_code(value: str) -> str:
    code = ''.join(str(value).split())
    if len(code) != 6 or not code.isdigit():
        raise StoreError('the verification code must contain six digits')
    return code