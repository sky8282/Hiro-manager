"""Deprecated GrandSlam (GSA) + PET store login flow archived from the active runtime."""

from __future__ import annotations

import base64
import datetime
import json
import plistlib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .. import session as session_mod
from ..auth.profile import DeviceProfile
from ..auth.sap_driver import open_sap_session
from ..auth.store import (
    CookieJar,
    DEFAULT_AGENT,
    DEFAULT_AGENT,
    STORE_BAG_URL,
    StoreClient,
    StoreError,
    StoreSession,
    _dump_store_reply,
    _format_store_rejection,
    _header,
    _response_headers,
    decode_store_body,
    storefront_from_bag,
    validate_store_profile,
)
from ..auth_types import StoreSessionInfo
from ..crypto import b64encode
from ..errors import ConfigError
from . import login_flow
from .gsa import GrandSlamClient

PET_CLIENT_APPLICATION = 'com.apple.TestFlight'
MACOS_BAG_URL = (
    'https://bag.itunes.apple.com/'
    'bag.xml?os=OS%20X&osVersion=13.1&deviceClass=Macintosh&product=TestFlight&'
    'productVersion=4.4.0&profile=Accounts&profileVersion=1&format=json'
)
MACOS_USER_AGENT = (
    'MacAppStore/3.0 TestFlight/4.4.0 (Macintosh; OS X 13.1; 22C65) '
    'AppleWebKit/8614.3.7.1.5 AMS/1 (dt:1)'
)


@dataclass(frozen=True)
class AccountSession:
    """First leg (deprecated GSA): account identity plus extracted PET store credentials."""

    email: str
    adsid: str
    store_credentials: dict | None = None
    raw: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Serialize the account session summary without raw transport blobs."""
        return {
            'email': self.email,
            'adsid': self.adsid,
            'store_credentials': self.store_credentials,
        }


def _json_safe(value):
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode('ascii')
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _read_json(path: Path) -> dict | None:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding='utf-8'))


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding='utf-8')


def build_identity_headers(profile: DeviceProfile, now_fn):
    """Build ``(gsa_headers, pet_headers)`` callables for a GrandSlam device profile."""
    user_agent, client_info, app_name = profile.client_environment()
    local_user_hash = profile.local_user_hash or base64.b64encode(
        profile.store_device_id.encode()).decode('ascii')
    routing_info = profile.routing_info or '17106176'

    def identity_headers() -> dict:
        now = float(now_fn())
        return {
            'X-Apple-I-MD': profile.otp_header(now),
            'X-Apple-I-MD-M': profile.machine_id_header(),
            'X-Apple-I-MD-LU': local_user_hash,
            'X-Apple-I-MD-RINFO': routing_info,
            'X-Apple-I-Client-Time': datetime.datetime.fromtimestamp(
                now, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'X-Apple-I-TimeZone': 'UTC',
            'X-Apple-I-Locale': 'en_US',
        }

    def gsa_headers() -> dict:
        headers = identity_headers()
        headers.update({
            'X-Apple-Client-App-Name': app_name,
            'X-Mme-Device-Id': profile.store_device_id,
            'User-Agent': user_agent,
            'X-MMe-Client-Info': client_info,
        })
        return headers

    def pet_headers() -> dict:
        headers = identity_headers()
        headers['X-Apple-Locale'] = headers.pop('X-Apple-I-Locale')
        return headers

    return gsa_headers, pet_headers


def resolve_store_platform(profile, *, use_pet: bool = True, platform: str | None = None) -> str:
    """Resolve store login platform domain (``android`` or ``macos``) for legacy PET flows."""
    if platform in ('android', 'macos'):
        return platform
    if platform not in (None, 'auto'):
        raise ConfigError('unsupported store login platform: ' + repr(platform))
    if not use_pet:
        return 'android'
    profile_platform = str(getattr(profile, 'platform_name', '') or '').lower()
    if profile_platform in ('android', 'store'):
        return 'android'
    return 'macos'


def login_with_pet(client: StoreClient, email: str, dsid: str, pet: str, extra_headers=None,
                   *, guid: str | None = None, platform: str | None = None) -> StoreSession:
    """Sign in to the store using a GrandSlam password-equivalent token (PET)."""
    if not email or not dsid or not pet:
        raise StoreError('store PET login requires account name, dsid, and password token')
    bag = client.load_bag()
    url = bag.get('authenticateAccount')
    if not isinstance(url, str) or not url.startswith('https://'):
        raise StoreError('bag has no usable authenticateAccount URL')
    is_android = platform == 'android'
    profile_guid = getattr(client.profile, 'guid', '')
    if guid is not None:
        effective_guid = guid
    elif is_android and profile_guid:
        effective_guid = profile_guid
    else:
        effective_guid = client.guid
    if is_android:
        payload = {
            'attempt': '1',
            'createSession': 'true',
            'credentialSource': 5,
            'guid': effective_guid,
            'isSilentAuthentication': False,
            'password': pet,
            'rmp': '0',
            'appleId': email,
            'why': 'signIn',
        }
    else:
        payload = {
            'createSession': True,
            'credentialSource': 5,
            'guid': effective_guid,
            'isSilentAuthentication': False,
            'password': pet,
            'rmp': '0',
            'passwordSettings': {'free': 'always', 'paid': 'always'},
            'appleId': email,
            'deviceOffersCheck': 'true',
        }
    body = plistlib.dumps(payload, fmt=plistlib.FMT_XML)
    jar = CookieJar()
    redirects = 0
    while True:
        headers = client.base_headers()
        extra = extra_headers() if callable(extra_headers) else extra_headers
        if is_android:
            if extra:
                headers.update(extra)
            headers['X-DSID'] = dsid
        else:
            headers.pop('X-Apple-Store-Front', None)
            if extra:
                headers.update(extra)
                if 'X-Apple-I-Locale' in headers:
                    headers.setdefault('X-Apple-Locale',
                                       headers.pop('X-Apple-I-Locale'))
                for forbidden in ('X-Apple-Store-Front',
                                  'X-Apple-Client-App-Name',
                                  'X-Mme-Device-Id'):
                    headers.pop(forbidden, None)
            headers.setdefault('X-Apple-Client-Application', PET_CLIENT_APPLICATION)
            headers['X-DSID'] = dsid
            headers['X-Apple-Tz'] = '0'
            headers['Accept'] = '*/*'
        cookie_header = jar.header_for(url)
        if cookie_header:
            headers['Cookie'] = cookie_header
        headers['X-Apple-ActionSignature'] = b64encode(client.sap.sign(body))
        response = client.http(url, body, headers, 'POST')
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
        _dump_store_reply(response.body, 'pet')
        if not isinstance(result, dict):
            raise StoreError('store authentication response is not a dictionary')
        status = result.get('status')
        action = result.get('action') or {}
        status_ok = status == 0 and not isinstance(status, bool)
        android_ok = bool(result.get('m-allowed')) and action.get('kind') == 'SetUserAndReset'
        accepted = (
            (status_ok or android_ok)
            and str(result.get('dsPersonId', '')) == str(dsid)
            and bool(result.get('passwordToken'))
        )
        if accepted:
            storefront = _header(_response_headers(response), 'x-set-apple-store-front')
            if not storefront:
                storefront = _header(_response_headers(response), 'x-apple-store-front') or client.storefront
            return StoreSession(
                guid=effective_guid,
                user_agent=client.user_agent,
                machine_id=client.machine_id_header,
                storefront=storefront,
                cookies=jar,
                account=result,
            )
        raise StoreError(_format_store_rejection(result))


def _load_device_profile(state_dir: Path) -> DeviceProfile:
    data = _read_json(Path(state_dir) / 'device.json')
    if data is None:
        raise ConfigError('missing device.json in ' + str(state_dir))
    return DeviceProfile.from_dict(data)


def _load_store_profile(state_dir: Path, store_state: Path | None = None) -> DeviceProfile:
    base = store_state or Path(state_dir)
    data = _read_json(Path(base) / 'device.json')
    if data is None:
        raise ConfigError(
            'store 状态目录缺少 device.json，请先置备 store 档案: ' + str(Path(base) / 'device.json')
        )
    profile = DeviceProfile.from_dict(data)
    validate_store_profile(profile)
    return profile


def _load_store_bag(client: StoreClient) -> dict:
    bag = client.load_bag()
    if isinstance(bag, dict) and isinstance(bag.get('urlBag'), dict):
        bag = bag['urlBag']
        client.bag = bag
        if 'storeFrontId' in bag:
            client.storefront = storefront_from_bag(bag)
    return bag


def _open_pet_sap(http, client: StoreClient, platform: str):
    bag = _load_store_bag(client)
    headers = {
        key: value for key, value in client.base_headers().items()
        if key not in ('X-Apple-AMD', 'X-Apple-AMD-M', 'X-Apple-Store-Front')
    }
    if platform == 'macos':
        headers.setdefault('X-Apple-Client-Application', PET_CLIENT_APPLICATION)
    return open_sap_session(http, bag, headers, platform=platform)


def gsa_account_login(http, state_dir: Path | str, email: str, password: str, *, clock=None,
                      store_state: Path | str | None = None, two_factor=None,
                      verification=None) -> AccountSession:
    """Sign in via deprecated GrandSlam SRP and persist ``account.json`` in ``state_dir``."""
    now_fn = clock or (lambda: 0.0)
    state_path = Path(state_dir)
    store_path = Path(store_state).expanduser() if store_state else None
    profile = _load_device_profile(state_path)
    gsa_headers, _ = build_identity_headers(profile, now_fn)
    client = GrandSlamClient(http, anisette=gsa_headers, clock=now_fn)
    account = client.login(email, password, two_factor, verification)
    store_profile = None
    try:
        store_profile = _load_store_profile(state_path, store_path)
    except ConfigError:
        store_profile = None
    credentials = None
    if store_profile is not None:
        credentials = login_flow.build_store_call(account.session, store_profile.store_id)
    raw = {'session': _json_safe(getattr(account, 'session', {}))}
    _write_json(state_path / 'account.json', {
        'email': email,
        'adsid': account.adsid,
        'session': raw['session'],
    })
    return AccountSession(email=email, adsid=account.adsid,
                          store_credentials=credentials, raw=raw)


def pet_store_login(http, *, state_dir: Path | str, out: Path | str,
                    account: AccountSession | None, email: str = "",
                    platform: str = 'auto', store_state: Path | str | None = None,
                    clock=None, user_agent: str | None = None,
                    sap_opener=None, client_factory=None) -> StoreSessionInfo:
    """Execute the deprecated GSA PET store login leg and persist ``store.json``/``session.json``."""
    now_fn = clock or (lambda: 0.0)
    state_path = Path(state_dir)
    store_path = Path(store_state).expanduser() if store_state else None
    profile = _load_store_profile(state_path, store_path)
    credentials = account.store_credentials if account else None
    if credentials is None:
        raise ConfigError(
            'PET 登录缺少 GSA 凭据（PET）；请先完成 GSA 登录并确认主设备与商店档案有效'
        )
    resolved_platform = resolve_store_platform(profile, use_pet=True, platform=platform)
    use_macos_pet = resolved_platform == 'macos'
    if client_factory is not None:
        try:
            client = client_factory(profile, None, platform=resolved_platform)
        except TypeError:
            client = client_factory(profile, None)
        if use_macos_pet and isinstance(client, StoreClient) and client.bag_url == STORE_BAG_URL:
            client.bag_url = MACOS_BAG_URL
            client.protocol = 'macos-accounts'
            client.user_agent = MACOS_USER_AGENT
    elif use_macos_pet:
        client = StoreClient(http, profile=profile, sap=None,
                             clock=now_fn, user_agent=MACOS_USER_AGENT,
                             protocol='macos-accounts', bag_url=MACOS_BAG_URL)
    else:
        client = StoreClient(http, profile=profile, sap=None,
                             clock=now_fn, user_agent=user_agent or DEFAULT_AGENT)
    if sap_opener is not None:
        client.sap = sap_opener(client, resolved_platform)
    else:
        client.sap = _open_pet_sap(http, client, resolved_platform)
    login_email = email or (account.email if account else '')
    if resolved_platform == 'android':
        android_guid = getattr(profile, 'guid', '') or credentials['guid']
        session = login_with_pet(client, login_email,
                                 credentials['dsid'], credentials['pet'],
                                 guid=android_guid, platform='android')
    else:
        _, pet_headers = build_identity_headers(_load_device_profile(state_path), now_fn)
        session = login_with_pet(client, login_email,
                                 credentials['dsid'], credentials['pet'],
                                 extra_headers=pet_headers, guid=credentials['guid'])
    data = session.to_dict()
    out_path = Path(out)
    if out_path.name == session_mod.DEFAULT_SESSION_FILENAME:
        session_mod.write_run_session(out_path, session)
    else:
        _write_json(out_path, data)
        session_mod.write_run_session(session_mod.session_path_for(out_path), session)
    return StoreSessionInfo(
        dsid=session.dsid,
        password_token=session.password_token,
        storefront=session.storefront,
        cookies={'list': data.get('cookies', [])},
        user_agent=session.user_agent,
        raw=data,
    )
