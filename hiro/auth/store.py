"""Store URL bag, HTTP cookie jar, session persistence, and signed store client."""

from __future__ import annotations

import base64
import json
import plistlib
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..crypto import b64encode
from ..errors import service_error_hint
from ..identity import normalize_android_user_agent
from .adi_state import PROFILE_GRANDSLAM, PROFILE_STORE
from .profile import storefront_region

STORE_BAG_URL = 'https://init.itunes.apple.com/bag.xml?ix=6'
DEFAULT_STOREFRONT = '143441'
AMD_DATA_HEADER = 'X-Apple-AMD-Data'
AMD_ACTION_HEADER = 'X-Apple-AMD-Action'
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
            user_agent=normalize_android_user_agent(str(data.get('user_agent', DEFAULT_AGENT) or DEFAULT_AGENT)),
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
                 bag_url: str = STORE_BAG_URL, profile=None, provisioner=None) -> None:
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
        # Optional login-time AMD provisioner called with (spim_bytes, result,
        # response) when native reports an AMD-Action::SP challenge; it returns a
        # ready DeviceProfile this client adopts before retrying native.
        self.provisioner = provisioner
        self.guid = guid
        self.machine_id_header = machine_id_header
        self.otp_header = otp_header
        self.sap = sap
        self.clock = clock
        # A store profile carries a per-device agent; only an explicit,
        # caller-supplied agent overrides it. The constant stays the
        # fallback for profile-less clients.
        if (user_agent is None or user_agent == DEFAULT_AGENT) and profile is not None:
            resolver = getattr(profile, 'user_agent', None)
            self.user_agent = resolver() if callable(resolver) else (user_agent or DEFAULT_AGENT)
        else:
            self.user_agent = user_agent or DEFAULT_AGENT
        self.protocol = protocol
        self.bag_url = bag_url
        self.bag: dict | None = None
        self.storefront = DEFAULT_STOREFRONT

    def bag_request_url(self) -> str:
        """Return the bag URL with the JSON/locale query a real Android client sends."""
        if self.protocol == 'windows' or 'format=json' in self.bag_url:
            return self.bag_url
        storefront = getattr(self.profile, 'storefront', None) or self.storefront
        locale, _tz_name = storefront_region(storefront)
        separator = '&' if '?' in self.bag_url else '?'
        return self.bag_url + separator + 'format=json&locale=' + locale.replace('_', '-')

    def load_bag(self, extra_headers: dict[str, str] | None = None) -> dict:
        """Fetch and cache the store URL bag dictionary and storefront identifier."""
        if self.bag is not None:
            return self.bag
        headers = {'User-Agent': self.user_agent}
        if extra_headers:
            headers.update(extra_headers)
        response = self.http(self.bag_request_url(), b'', headers, 'GET')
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
        """Build default store request headers with storefront, AMD proofs and a locale-matched language."""
        if self.protocol == 'windows':
            locale = 'en_US'
        else:
            locale, _tz_name = storefront_region(self.storefront)
        headers = {
            'User-Agent': self.user_agent,
            'Content-Type': 'application/x-apple-plist',
            'Accept-Language': locale.replace('_', '-'),
            'X-Apple-Store-Front': self.storefront,
        }
        # A first-boot client has no ADI yet: send native without AMD proofs so
        # the server returns the SP provisioning challenge. Provisioned clients
        # still carry both headers exactly as before.
        if self.machine_id_header:
            headers['X-Apple-AMD-M'] = self.machine_id_header
        amd = self.otp_header() if callable(self.otp_header) else self.otp_header
        if amd:
            headers['X-Apple-AMD'] = amd
        return headers

    def _adopt_profile(self, profile) -> None:
        """Rebind AMD proofs and identity from a freshly provisioned profile."""
        self.profile = profile
        guid = getattr(profile, 'guid', '')
        if guid:
            self.guid = guid
        self.machine_id_header = profile.machine_id_header()
        clock = self.clock

        def _otp() -> str:
            seconds = clock() if callable(clock) else None
            return profile.otp_header(seconds)

        self.otp_header = _otp
        resolver = getattr(profile, 'user_agent', None)
        agent = resolver() if callable(resolver) else ''
        if agent:
            self.user_agent = agent

    def login(self, email: str, password: str, two_factor=None, *,
              guid: str | None = None, platform: str | None = None) -> StoreSession:
        """Sign in to the store with account credentials and optional two-factor callback."""
        if not email or not password:
            raise StoreError('store login requires account name and password')
        bag = self.load_bag()
        url = bag.get('authenticateAccount')
        if not isinstance(url, str) or not url.startswith('https://'):
            raise StoreError('bag has no usable authenticateAccount URL')
        is_android = (platform == 'android') or (platform is None and self.protocol == 'android_amp')
        jar = CookieJar()
        code = ''
        retried = False
        storefront_switched = False
        redirects = 0
        # A client that already carries a valid ADI must never bootstrap via SP:
        # re-provisioning would overwrite a working device.json and can mint an
        # identity the account was never authorized for (root cause of repeat 5113).
        provisioned = bool(
            self.profile is not None
            and getattr(self.profile, 'state', None) is not None
            and bool(self.machine_id_header)
        )
        while True:
            profile_guid = getattr(self.profile, 'guid', '')
            if guid is not None:
                effective_guid = guid
            elif is_android and profile_guid:
                effective_guid = profile_guid
            else:
                effective_guid = self.guid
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
            response_headers = _response_headers(response)
            if not provisioned and self.provisioner is not None and _is_sp_challenge(result, response_headers):
                blob = _header(response_headers, AMD_DATA_HEADER).strip()
                if not blob:
                    raise StoreError('AMD provisioning challenge carried no amd-data header')
                spim_bytes = base64.b64decode(blob + '=' * (-len(blob) % 4))
                new_profile = self.provisioner(spim_bytes, result, response)
                self._adopt_profile(new_profile)
                if getattr(new_profile, 'guid', ''):
                    guid = new_profile.guid
                provisioned = True
                continue
            action = result.get('action') or {}
            # The native endpoint may confirm a session directly (m-allowed
            # plus dsPersonId/passwordToken) without a SetUserAndReset action.
            accepted = bool(result.get('m-allowed')) and (
                action.get('kind') == 'SetUserAndReset' or not action
            )
            if accepted and 'dsPersonId' in result and 'passwordToken' in result:
                body_cookies = result.get('cookies')
                if isinstance(body_cookies, dict):
                    for cname, cdata in body_cookies.items():
                        if not isinstance(cdata, dict):
                            continue
                        cvalue = cdata.get('value')
                        if not isinstance(cvalue, str) or not cvalue:
                            continue
                        cdomain = str(cdata.get('domain') or urlparse(url).hostname or '')
                        cpath = str(cdata.get('path') or '/')
                        expires = _parse_cookie_time(str(cdata.get('expires') or ''))
                        with jar._lock:
                            jar.cookies = [c for c in jar.cookies if c.name != cname or c.domain != cdomain]
                            jar.cookies.append(Cookie(name=cname, value=cvalue, domain=cdomain, path=cpath, expires=expires))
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
            error_code = str(result.get('errorCode') if result.get('errorCode') is not None else '')
            next_storefront = _header(response_headers, 'x-set-apple-store-front').strip()
            # Cross-storefront first login (e.g. default US 143441 -> account TR 143480-2,31)
            # may return SetUserAndReset + x-set-apple-store-front + cookies without
            # m-allowed=true or passwordToken; switch storefront and retry once.
            if (
                not storefront_switched
                and action.get('kind') == 'SetUserAndReset'
                and not failure
                and not error_code
                and next_storefront
                and next_storefront != self.storefront
            ):
                self.storefront = next_storefront
                storefront_switched = True
                # Avoid re-submitting an already-consumed 2FA code on the
                # storefront-switched retry; if Apple still needs 2FA it will
                # issue a fresh challenge instead of rejecting a stale code.
                code = ''
                continue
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


def _is_sp_challenge(result: dict, headers) -> bool:
    """Return True when a native reply is an AMD store-provisioning (SP) challenge."""
    message = result.get('customerMessage')
    if isinstance(message, str) and message.startswith('AMD-Action::SP'):
        return True
    action = _header(headers, AMD_ACTION_HEADER)
    return action.strip().upper() == 'SP'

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
    if result.get('m-allowed') is False:
        parts.append('m-allowed false')
    elif action.get('kind') == 'SetUserAndReset':
        missing = [
            key for key in ('m-allowed', 'dsPersonId', 'passwordToken')
            if not result.get(key)
        ]
        if missing:
            parts.append('missing ' + '/'.join(missing))
    if status is not None and str(status) not in ('', '0'):
        parts.append(f'status {status}')
    # A 200 reply may carry a dialog-style soft rejection (terms, account
    # unlock, risk verification) with no failureType at all. Surface its
    # kind and human-readable text instead of reporting 'unknown'.
    dialog = result.get('dialog')
    if isinstance(dialog, dict):
        kind = dialog.get('kind') or dialog.get('type')
        if kind:
            parts.append(f'dialog {kind}')
        for key in ('message', 'explanation', 'title'):
            text = dialog.get(key)
            if isinstance(text, str) and text.strip():
                parts.append(f'{key} {text.strip()[:200]!r}')
                break
    elif isinstance(dialog, str) and dialog.strip():
        parts.append(f'dialog {dialog.strip()[:200]!r}')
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