"""Windows-variant GrandSlam SRP -> PET -> Store session authentication flow."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import plistlib
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from ..crypto import b64encode, cbc_decrypt, hmac_sha256
from .adi_state import PROFILE_GRANDSLAM
from .profile import CLIENT_ENVIRONMENTS, DeviceProfile, GSA_LOOKUP, provision_windows_device
from .sap import SapEntropy, SapSession
from .sap_driver import open_sap_session
from .store import (
    CookieJar,
    StoreClient,
    StoreError,
    StoreSession,
    _dump_store_reply,
    _format_store_rejection,
    _header,
    _response_headers,
    decode_store_body,
    describe_profile_kind,
    storefront_from_bag,
    validate_store_profile,
)

WINDOWS_BAG_URL = 'https://init.itunes.apple.com/bag.xml?ix=6&os=windows'
WINDOWS_CLIENT_APPLICATION = 'com.apple.AMPLibraryAgent'
WINDOWS_FAST_BAG: dict[str, str] = {
    'sign-sap-setup-cert': 'https://s.mzstatic.com/sap/setupCert.plist',
    'sign-sap-setup': 'https://fpinit.itunes.apple.com/v1/signSapSetup/legacy',
    'authenticateAccount': 'https://auth.itunes.apple.com/auth/v1/native/fast',
}
WINDOWS_AMD_SYNC_URL = 'https://auth.itunes.apple.com/auth/v1/otp/1.5/sync'
WINDOWS_USER_AGENT = (
    'AMPLibraryAgent/1.7 (Windows 10.0.26300 x64; x64) '
    'Chromium/158.0.4370.45 build/156 (dt:2)'
)
WINDOWS_SAP_DEVICE_TYPE = 1
WINDOWS_SAP_PLATFORM = 'windows'
WINDOWS_DEFAULT_TZ = '28800'
WINDOWS_SECONDARY_SIZE = 208

AUTOMATIC = 'automatic'
TRUSTED_DEVICE = 'trusted_device'
SMS = 'sms'

XCODE_APP_INFO = 'com.apple.gs.xcode.auth'
XCODE_USER_AGENT = 'Xcode'
XCODE_VERSION = '27.2 (27B52)'

ANISETTE_KEYS = (
    'X-Apple-I-MD',
    'X-Apple-I-MD-M',
    'X-Apple-I-MD-LU',
    'X-Apple-I-MD-RINFO',
    'X-Mme-Device-Id',
    'X-MMe-Client-Info',
)
CPD_KEYS = ANISETTE_KEYS + (
    'X-Apple-I-Client-Time',
    'X-Apple-I-TimeZone',
    'X-Apple-Locale',
)
WINDOWS_STORE_ANISETTE_KEYS = (
    'X-Apple-I-MD',
    'X-Apple-I-MD-M',
    'X-Apple-I-MD-RINFO',
)
WINDOWS_FAST_ANISETTE_KEYS = WINDOWS_STORE_ANISETTE_KEYS + (
    'X-Apple-I-MD-LU',
    'X-Apple-I-Client-Time',
    'X-Apple-I-TimeZone',
    'X-Apple-Locale',
)
WINDOWS_AUTH_ANISETTE_KEYS = WINDOWS_FAST_ANISETTE_KEYS + (
    'X-Mme-Device-Id',
    'X-MMe-Client-Info',
)

_GROUP_PRIME_HEX = (
    'AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4A099ED8193E0757767A1'
    '3DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B'
    '93B855F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A43'
    '6C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB37861602790'
    '04E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB694B5C803D89F7AE435DE23'
    '6D525F54759B65E372FCD68EF20FA7111F9E4AFF73'
)
_GROUP_PRIME = int(_GROUP_PRIME_HEX, 16)
_GENERATOR = 2


class WindowsAuthError(StoreError):
    """Error raised when Windows GrandSlam SRP, two-factor, or PET store auth fails."""


@dataclass(frozen=True)
class TrustedPhoneNumber:
    """Trusted phone number entry offered during SMS two-factor authentication."""

    id: int
    number: str = ''


@dataclass(frozen=True)
class VerificationOptions:
    """Configuration controlling interactive two-factor channel and phone selection."""

    method: str = AUTOMATIC
    phone_number_id: int = 0
    select_phone: Callable[[list[TrustedPhoneNumber]], int] | None = None


class WindowsTwoFactorChallenge(WindowsAuthError):
    """Exception raised when GrandSlam requires interactive 2FA and no callback was supplied."""

    def __init__(
        self,
        channel: str,
        *,
        already_sent: bool,
        adsid: str,
        status: dict[str, Any],
        session: dict[str, Any],
        urls: dict[str, str],
        trusted_phones: tuple[TrustedPhoneNumber, ...] = (),
    ) -> None:
        super().__init__(f'two-factor verification required ({channel})')
        self.channel = channel
        self.already_sent = already_sent
        self.adsid = adsid
        self.status = dict(status)
        self.session = dict(session)
        self.urls = dict(urls)
        self.trusted_phones = trusted_phones


@dataclass(frozen=True)
class WindowsGsaLoginResult:
    """Authenticated GrandSlam session dictionary, account identifiers, and PET token."""

    session: dict[str, Any]
    adsid: str
    dsid: str
    pet: str


@dataclass
class WindowsSessionBundle:
    """Composite Windows session holding dual ADI profiles, store client, and store session."""

    windows_profile: DeviceProfile
    store_profile: DeviceProfile
    store_client: StoreClient
    store_session: StoreSession
    gsa: WindowsGsaLoginResult


def _encode_number(value: int) -> bytes:
    if value == 0:
        return b'\x00'
    return value.to_bytes((value.bit_length() + 7) // 8, 'big')


def _sha256(*parts: bytes) -> bytes:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part)
    return digest.digest()


def _password_key(password: str, salt: bytes, iterations: int, hex_password: bool = False) -> bytes:
    if not password or len(password) > 4096 or not salt or len(salt) > 1024:
        raise ValueError('invalid password derivation input')
    if not 0 < iterations <= 1000000:
        raise ValueError('invalid password derivation iterations')
    hashed = hashlib.sha256(password.encode('utf-8')).digest()
    if hex_password:
        hashed = hashed.hex().encode('ascii')
    return hashlib.pbkdf2_hmac('sha256', hashed, salt, iterations, 32)


class _SrpClient:
    def __init__(self, secret: bytes | None = None) -> None:
        secret = secret or os.urandom(32)
        if len(secret) > 32:
            raise ValueError('SRP ephemeral must be at most 32 bytes')
        self.secret = secret
        self.a = int.from_bytes(secret, 'big')
        if self.a == 0:
            raise ValueError('invalid SRP ephemeral')
        self.public = pow(_GENERATOR, self.a, _GROUP_PRIME)

    def public_bytes(self) -> bytes:
        return _encode_number(self.public)

    def compute_proof(
        self,
        server_public: bytes,
        salt: bytes,
        iterations: int,
        username: str,
        password: str,
        protocol: str = 's2k',
    ) -> tuple[bytes, bytes, bytes]:
        if protocol not in ('s2k', 's2k_fo'):
            raise ValueError('invalid SRP challenge')
        server = int.from_bytes(server_public, 'big')
        if server % _GROUP_PRIME == 0:
            raise ValueError('invalid SRP server public key')
        encoded_client = _encode_number(self.public)
        encoded_server = _encode_number(server)
        encoded_modulus = _encode_number(_GROUP_PRIME)
        padded_generator = bytearray(len(encoded_modulus))
        padded_generator[-1] = _GENERATOR
        scrambling = int.from_bytes(_sha256(encoded_client, encoded_server), 'big')
        if scrambling == 0:
            raise ValueError('invalid SRP scrambling parameter')
        multiplier = int.from_bytes(_sha256(encoded_modulus, bytes(padded_generator)), 'big')
        derived = _password_key(password, salt, iterations, protocol == 's2k_fo')
        password_hash = _sha256(b':', derived)
        exponent = int.from_bytes(_sha256(salt, password_hash), 'big')
        verifier = pow(_GENERATOR, exponent, _GROUP_PRIME)
        shared_base = (server - multiplier * verifier) % _GROUP_PRIME
        shared_exponent = self.a + scrambling * exponent
        premaster = pow(shared_base, shared_exponent, _GROUP_PRIME)
        session_key = _sha256(_encode_number(premaster))
        group_hash = _sha256(encoded_modulus)
        generator_hash = _sha256(bytes(padded_generator))
        mixed = bytes(a ^ b for a, b in zip(group_hash, generator_hash))
        username_hash = _sha256(username.encode('utf-8'))
        client_proof = _sha256(mixed, username_hash, salt, encoded_client, encoded_server, session_key)
        server_proof = _sha256(encoded_client, client_proof, session_key)
        return client_proof, server_proof, session_key


def iso_timestamp(seconds: float) -> str:
    """Format Unix epoch ``seconds`` as UTC ISO-8601 ``YYYY-MM-DDTHH:MM:SSZ``."""
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def validate_windows_profile(profile: DeviceProfile) -> None:
    """Ensure ``profile`` is a Windows GrandSlam (208B secondary) device profile."""
    state = getattr(profile, 'state', None)
    if state is None or getattr(state, 'profile', None) != PROFILE_GRANDSLAM:
        raise WindowsAuthError(
            'Windows GrandSlam auth requires a GrandSlam device profile, got ' + describe_profile_kind(profile)
        )
    secondary = getattr(state, 'secondary', b'')
    if len(secondary) != WINDOWS_SECONDARY_SIZE:
        raise WindowsAuthError(
            f'Windows GrandSlam auth requires a 208B secondary profile, got {len(secondary)}B'
        )


def build_windows_gsa_headers(
    profile: DeviceProfile,
    clock: Callable[[], float] | None = None,
) -> Callable[[], dict[str, str]]:
    """Return a callable generating fresh Windows GrandSlam Anisette headers."""
    validate_windows_profile(profile)
    now_fn = clock or time.time

    def _headers() -> dict[str, str]:
        now = float(now_fn())
        headers = profile.anisette_headers(now)
        headers.setdefault('X-Apple-Locale', 'en_US')
        headers.setdefault('X-Apple-I-TimeZone', 'UTC')
        headers['X-Apple-I-Client-Time'] = iso_timestamp(now)
        return headers

    return _headers


def build_windows_store_headers(
    profile: DeviceProfile,
    clock: Callable[[], float] | None = None,
    *,
    include_full_anisette: bool = False,
    tz_offset: str | None = WINDOWS_DEFAULT_TZ,
    accept_language: str | None = None,
) -> dict[str, str]:
    """Build Windows GrandSlam Anisette headers to overlay on Store and Play requests."""
    validate_windows_profile(profile)
    now = float(clock()) if callable(clock) else time.time()
    full = profile.anisette_headers(now)
    keys = WINDOWS_AUTH_ANISETTE_KEYS if include_full_anisette else WINDOWS_STORE_ANISETTE_KEYS
    headers = {key: full[key] for key in keys if full.get(key)}
    if tz_offset is not None:
        headers['X-Apple-Tz'] = str(tz_offset)
    if accept_language is not None:
        headers['Accept-Language'] = accept_language
    return headers


def lookup_gsa_urls(http: Any, headers: dict[str, str] | None = None) -> dict[str, str]:
    """Fetch the GrandSlam URL bag once for shared provisioning and SRP authentication."""
    req_headers = dict(headers or {})
    if 'User-Agent' not in req_headers:
        user_agent, client_info, app_name = CLIENT_ENVIRONMENTS['windows']
        req_headers.setdefault('User-Agent', user_agent)
        req_headers.setdefault('X-MMe-Client-Info', client_info)
        req_headers.setdefault('X-Apple-Client-App-Name', app_name)
    req_headers.setdefault('Accept', '*/*')
    response = http(GSA_LOOKUP, b'', req_headers, 'GET')
    if response.status != 200:
        raise WindowsAuthError('GrandSlam URL bag lookup failed (HTTP %d)' % response.status)
    document = plistlib.loads(response.body)
    urls = document.get('urls')
    if not isinstance(urls, dict) or not urls:
        raise WindowsAuthError('GrandSlam URL bag has no urls table')
    return {str(k): str(v) for k, v in urls.items() if isinstance(v, str)}


def _authentication_headers(anisette: dict[str, str], seconds: float) -> dict[str, str]:
    missing = [key for key in ANISETTE_KEYS if not anisette.get(key)]
    if missing:
        raise WindowsAuthError('missing fresh anisette headers: ' + ', '.join(missing))
    headers = dict(anisette)
    headers['X-Apple-I-Client-Time'] = iso_timestamp(seconds)
    headers['Content-Type'] = 'text/x-xml-plist'
    headers['Accept'] = '*/*'
    headers.setdefault('User-Agent', CLIENT_ENVIRONMENTS['windows'][0])
    return headers


def _client_data(headers: dict[str, str]) -> dict[str, Any]:
    data: dict[str, Any] = {
        'bootstrap': True,
        'icscrec': True,
        'pbe': False,
        'prkgen': True,
        'svct': 'iCloud',
    }
    for key in CPD_KEYS:
        data[key] = headers.get(key, '')
    serial = headers.get('X-Apple-I-SRL-NO')
    if serial:
        data['X-Apple-I-SRL-NO'] = serial
    return data


def _parse_session(clear: bytes) -> dict[str, Any]:
    text = clear.lstrip()
    if text.startswith(b'<dict>'):
        wrapped = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">' + clear + b'</plist>'
        return plistlib.loads(wrapped)
    return plistlib.loads(clear)


def _decrypt_session_blob(blob: bytes, key: bytes) -> bytes:
    cipher_key = hmac_sha256(key, b'extra data key:')
    iv = hmac_sha256(key, b'extra data iv:')[:16]
    padded = cbc_decrypt(cipher_key, iv, blob)
    if not padded:
        raise WindowsAuthError('empty session blob')
    pad = padded[-1]
    if pad < 1 or pad > 16 or padded[-pad:] != bytes([pad]) * pad:
        raise WindowsAuthError('invalid session padding')
    return padded[:-pad]


def _check_status(response: dict[str, Any]) -> None:
    status = response.get('Status')
    if not isinstance(status, dict):
        return
    code = status.get('ec', 0)
    if code != 0:
        em = status.get('em', '')
        suffix = f': {em}' if em else ''
        raise WindowsAuthError(f'GrandSlam authentication rejected (code {code}{suffix})')


def _trusted_device_code_already_sent(response: dict[str, Any], session: dict[str, Any]) -> bool:
    status = response.get('Status') or {}
    if status.get('au'):
        return False
    session_status = session.get('status-code', 0)
    return session_status == 409 or (session_status in (0, 200) and status.get('hsc', 0) == 409)


def _two_factor_state(response: dict[str, Any], session: dict[str, Any]) -> str:
    status = response.get('Status') or {}
    mode = status.get('au', '')
    if mode == 'secondaryAuth':
        return 'sms'
    session_status = session.get('status-code', 0)
    if (
        mode == 'trustedDeviceSecondaryAuth'
        or session_status == 409
        or (session_status in (0, 200) and status.get('hsc', 0) == 409)
    ):
        return 'two-factor'
    if session_status not in (0, 200):
        raise WindowsAuthError('GrandSlam session rejected (status %s)' % session_status)
    token = ((session.get('t') or {}).get('com.apple.gs.idms.pet') or {}).get('token')
    if not token:
        raise WindowsAuthError('GrandSlam session did not return a usable PET token')
    return 'authenticated'


def _identity_token(session: dict[str, Any]) -> str:
    adsid = str(session['adsid'])
    token = str(session['GsIdmsToken'])
    return b64encode((adsid + ':' + token).encode('utf-8'))


def _trusted_device_headers(headers: dict[str, str], token: str) -> dict[str, str]:
    out = dict(headers)
    out['X-Apple-Identity-Token'] = token
    out['X-Apple-App-Info'] = XCODE_APP_INFO
    out['User-Agent'] = XCODE_USER_AGENT
    if not any(key.lower() == 'x-xcode-version' for key in out):
        out['X-Xcode-Version'] = XCODE_VERSION
    out['Accept'] = 'text/x-xml-plist'
    return out


def _clean_code(value: str) -> str:
    code = ''.join(str(value).split())
    if len(code) != 6 or not code.isdigit():
        raise WindowsAuthError('the verification code must contain six digits')
    return code


class WindowsGrandSlamClient:
    """GrandSlam SRP-6a and 2FA client adapted for Windows platform=2 Anisette profiles."""

    def __init__(
        self,
        http: Any,
        profile: DeviceProfile,
        *,
        clock: Callable[[], float] | None = None,
        urls: dict[str, str] | None = None,
    ) -> None:
        validate_windows_profile(profile)
        self.http = http
        self.profile = profile
        self.clock = clock or time.time
        self._anisette = build_windows_gsa_headers(profile, self.clock)
        self.urls: dict[str, str] = dict(urls or {})

    def headers(self) -> dict[str, str]:
        """Build fresh GrandSlam request headers for the current clock instant."""
        return _authentication_headers(self._anisette(), float(self.clock()))

    def lookup(self) -> dict[str, str]:
        """Fetch and cache the GrandSlam URL bag dictionary."""
        self.urls = lookup_gsa_urls(self.http, self.headers())
        return self.urls

    def _post(self, url: str, request: dict[str, Any]) -> dict[str, Any]:
        headers = self.headers()
        payload = dict(request)
        payload['cpd'] = _client_data(headers)
        body = plistlib.dumps({'Header': {'Version': '1.0.1'}, 'Request': payload}, fmt=plistlib.FMT_XML)
        response = self.http(url, body, headers, 'POST')
        if response.status != 200:
            raise WindowsAuthError('GrandSlam request failed (HTTP %d)' % response.status)
        parsed = plistlib.loads(response.body).get('Response')
        if not isinstance(parsed, dict):
            raise WindowsAuthError('GrandSlam response is missing Response dictionary')
        _check_status(parsed)
        return parsed

    def _json_headers(self, token: str) -> dict[str, str]:
        headers = _trusted_device_headers(self.headers(), token)
        headers['Content-Type'] = 'application/json'
        headers['Accept'] = 'application/json'
        return headers

    def _trusted_phones(
        self,
        url: str,
        headers: dict[str, str],
        options: VerificationOptions,
    ) -> tuple[int, bool, tuple[TrustedPhoneNumber, ...]]:
        reply = self.http(url, b'', headers, 'GET')
        if reply.status not in (200, 201):
            raise WindowsAuthError('cannot read SMS verification configuration (HTTP %d)' % reply.status)
        try:
            document = json.loads(reply.body.decode('utf-8', 'replace') or '{}')
        except json.JSONDecodeError as error:
            raise WindowsAuthError('SMS verification configuration is not JSON') from error
        container = document.get('phoneNumberVerification') if isinstance(document, dict) else None
        if not isinstance(container, dict):
            container = document if isinstance(document, dict) else {}
        phones = container.get('trustedPhoneNumbers')
        if not isinstance(phones, list) or not phones or len(phones) > 32:
            raise WindowsAuthError('no trusted SMS phone numbers are available')
        choices: list[TrustedPhoneNumber] = []
        for phone in phones:
            if not isinstance(phone, dict):
                raise WindowsAuthError('malformed trusted phone number')
            identifier = phone.get('id')
            if not isinstance(identifier, int) or identifier <= 0:
                raise WindowsAuthError('invalid trusted phone identifier')
            choices.append(TrustedPhoneNumber(identifier, str(phone.get('numberWithDialCode', ''))))
        if options.select_phone is not None:
            phone_id = options.select_phone(choices)
        else:
            if len(choices) != 1:
                raise WindowsAuthError('several SMS numbers are available; choose one')
            phone_id = choices[0].id
        if not any(choice.id == phone_id for choice in choices):
            raise WindowsAuthError('the chosen SMS number is not in the trusted list')
        already_sent = reply.status == 201 and phone_id == choices[0].id
        return phone_id, already_sent, tuple(choices)

    def _trigger_trusted_device(self, complete: dict[str, Any], session: dict[str, Any], token: str) -> bool:
        if _trusted_device_code_already_sent(complete, session):
            return True
        url = self.urls.get('trustedDeviceSecondaryAuth')
        if not url:
            raise WindowsAuthError('URL bag has no trustedDeviceSecondaryAuth entry')
        trigger = self.http(url, b'', _trusted_device_headers(self.headers(), token), 'GET')
        if trigger.status != 200:
            raise WindowsAuthError('could not request trusted-device verification (HTTP %d)' % trigger.status)
        return False

    def submit_trusted_device_code(self, session: dict[str, Any], code: str) -> None:
        """Submit a 6-digit trusted-device verification code to GrandSlam."""
        url = self.urls.get('validateCode')
        if not url:
            raise WindowsAuthError('URL bag has no validateCode entry')
        token = _identity_token(session)
        headers = _trusted_device_headers(self.headers(), token)
        headers['security-code'] = _clean_code(code)
        verified = self.http(url, b'', headers, 'GET')
        if verified.status != 200:
            raise WindowsAuthError('two-factor request failed (HTTP %d)' % verified.status)
        reply = plistlib.loads(verified.body)
        status = reply.get('Status', reply)
        if not isinstance(status, dict) or status.get('ec') != 0:
            raise WindowsAuthError('the verification code was not confirmed')

    def _verify_two_factor(
        self,
        complete: dict[str, Any],
        session: dict[str, Any],
        state: str,
        two_factor: Callable[[], str] | None,
        verification: VerificationOptions | None,
        *,
        trigger_push_when_missing_callback: bool,
    ) -> None:
        options = verification or VerificationOptions()
        token = _identity_token(session)
        use_sms = options.method == SMS or (options.method == AUTOMATIC and state == 'sms')
        if state == 'sms' and not use_sms:
            raise WindowsAuthError('the account requires SMS verification; choose the SMS method')
        if use_sms:
            url = self.urls.get('secondaryAuth')
            if not url:
                raise WindowsAuthError('URL bag has no secondaryAuth entry')
            phone_id = options.phone_number_id
            already_sent = False
            choices: tuple[TrustedPhoneNumber, ...] = ()
            if phone_id <= 0:
                phone_id, already_sent, choices = self._trusted_phones(url, self._json_headers(token), options)
            if two_factor is None:
                raise WindowsTwoFactorChallenge(
                    SMS,
                    already_sent=already_sent,
                    adsid=str(session.get('adsid', '')),
                    status=complete.get('Status') or {},
                    session=session,
                    urls=self.urls,
                    trusted_phones=choices,
                )
            if not already_sent:
                body = json.dumps({'phoneNumber': {'id': phone_id}, 'mode': 'sms'}).encode('utf-8')
                delivery = self.http(url + '/verify/phone', body, self._json_headers(token), 'PUT')
                if delivery.status not in (200, 201):
                    raise WindowsAuthError('cannot request SMS verification (HTTP %d)' % delivery.status)
            code = _clean_code(two_factor())
            body = json.dumps(
                {'phoneNumber': {'id': phone_id}, 'mode': 'sms', 'securityCode': {'code': code}}
            ).encode('utf-8')
            verified = self.http(url + '/verify/phone/securitycode', body, self._json_headers(token), 'POST')
            confirmed = bool(_header(_response_headers(verified), 'x-apple-pe-token'))
            if verified.status != 200 or not confirmed:
                raise WindowsAuthError('the SMS code was not confirmed (HTTP %d)' % verified.status)
            return

        already_sent = _trusted_device_code_already_sent(complete, session)
        if two_factor is None:
            if trigger_push_when_missing_callback and not already_sent:
                self._trigger_trusted_device(complete, session, token)
                already_sent = True
            raise WindowsTwoFactorChallenge(
                TRUSTED_DEVICE,
                already_sent=already_sent,
                adsid=str(session.get('adsid', '')),
                status=complete.get('Status') or {},
                session=session,
                urls=self.urls,
            )
        self._trigger_trusted_device(complete, session, token)
        self.submit_trusted_device_code(session, two_factor())

    def login(
        self,
        email: str,
        password: str,
        two_factor: Callable[[], str] | None = None,
        verification: VerificationOptions | None = None,
        *,
        trigger_push_when_missing_callback: bool = True,
    ) -> WindowsGsaLoginResult:
        """Execute GrandSlam SRP-6a authentication and return the decrypted PET result."""
        if not email or not password:
            raise WindowsAuthError('account name and password are required')
        if not self.urls:
            self.lookup()
        service = self.urls.get('gsService')
        if not service:
            raise WindowsAuthError('URL bag has no gsService entry')

        for attempt in range(2):
            srp = _SrpClient()
            initial = self._post(service, {
                'A2k': srp.public_bytes(),
                'o': 'init',
                'ps': ['s2k', 's2k_fo'],
                'u': email,
            })
            iterations = initial.get('i')
            if not isinstance(iterations, int) or not 0 < iterations <= 1000000:
                raise WindowsAuthError('missing or invalid SRP iteration count')
            salt = initial['s']
            server_public = initial['B']
            protocol = initial.get('sp')
            challenge = initial.get('c')
            if not isinstance(protocol, str) or not protocol:
                raise WindowsAuthError('missing SRP protocol name')
            if not isinstance(challenge, str) or not challenge:
                raise WindowsAuthError('missing SRP challenge identifier')
            client_proof, server_proof, session_key = srp.compute_proof(
                server_public, salt, iterations, email, password, protocol,
            )
            complete = self._post(service, {
                'M1': client_proof,
                'c': challenge,
                'o': 'complete',
                'u': email,
            })
            if complete.get('M2') != server_proof:
                raise WindowsAuthError('server proof is invalid')
            clear = _decrypt_session_blob(complete['spd'], session_key)
            session = _parse_session(clear)
            state = _two_factor_state(complete, session)
            if state == 'authenticated':
                return self._result(session)
            if attempt:
                raise WindowsAuthError('the account requested verification again after two-factor')
            self._verify_two_factor(
                complete,
                session,
                state,
                two_factor,
                verification,
                trigger_push_when_missing_callback=trigger_push_when_missing_callback,
            )
        raise WindowsAuthError('authentication did not complete')

    @staticmethod
    def _result(session: dict[str, Any]) -> WindowsGsaLoginResult:
        pet = ((session.get('t') or {}).get('com.apple.gs.idms.pet') or {}).get('token')
        adsid = session.get('adsid')
        dsid_raw = session.get('DsPrsId')
        dsid = str(dsid_raw) if dsid_raw is not None and not isinstance(dsid_raw, bool) else str(adsid or '')
        if not pet or not adsid or not dsid:
            raise WindowsAuthError('session is missing the account PET token or identifier')
        return WindowsGsaLoginResult(session=session, adsid=str(adsid), dsid=dsid, pet=str(pet))


def _rewrite_fast_bag(bag: dict[str, Any]) -> dict[str, Any]:
    updated = dict(bag)
    sap_url = updated.get('sign-sap-setup')
    if isinstance(sap_url, str) and sap_url.endswith('/v1/signSapSetup'):
        updated['sign-sap-setup'] = sap_url + '/legacy'
    auth_url = updated.get('authenticateAccount')
    if isinstance(auth_url, str) and auth_url.endswith('/auth/v1/native'):
        updated['authenticateAccount'] = auth_url + '/fast'
    return updated


def open_windows_sap_session(
    http: Any,
    bag: dict[str, Any],
    *,
    user_agent: str = WINDOWS_USER_AGENT,
    client_application: str | None = WINDOWS_CLIENT_APPLICATION,
    extra_headers: dict[str, str] | None = None,
    entropy: SapEntropy | None = None,
) -> SapSession:
    """Open a desktop Windows SAP session (device_type=1, application/x-plist)."""
    headers = {'User-Agent': user_agent}
    if client_application:
        headers['X-Apple-Client-Application'] = client_application
    if extra_headers:
        headers.update(extra_headers)
    return open_sap_session(
        http,
        bag,
        headers,
        device_type=WINDOWS_SAP_DEVICE_TYPE,
        entropy=entropy,
        platform=WINDOWS_SAP_PLATFORM,
    )


def login_windows_store_with_pet(
    http: Any,
    *,
    store_profile: DeviceProfile,
    windows_profile: DeviceProfile,
    email: str,
    dsid: str,
    pet: str,
    sap: SapSession | None = None,
    bag: dict[str, Any] | None = None,
    clock: Callable[[], float] | None = None,
    guid: str | None = None,
    user_agent: str = WINDOWS_USER_AGENT,
    bag_url: str = WINDOWS_BAG_URL,
    tz_offset: str = WINDOWS_DEFAULT_TZ,
    fast_native: bool = True,
    client_application: str | None = WINDOWS_CLIENT_APPLICATION,
    extra_payload: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[StoreClient, StoreSession]:
    """Exchange a GrandSlam PET for a Windows StoreSession carrying dual ADI headers."""
    if not email or not dsid or not pet:
        raise WindowsAuthError('Windows store PET login requires email, dsid, and pet')
    validate_store_profile(store_profile)
    validate_windows_profile(windows_profile)
    effective_guid = guid if guid is not None else (windows_profile.guid or store_profile.store_id)
    client = StoreClient(
        http,
        profile=store_profile,
        guid=effective_guid,
        sap=sap,
        clock=clock,
        user_agent=user_agent,
        protocol='windows',
        bag_url=bag_url,
    )
    if bag is not None:
        resolved_bag = bag['urlBag'] if isinstance(bag.get('urlBag'), dict) else bag
        client.bag = resolved_bag
        client.storefront = storefront_from_bag(resolved_bag)
    else:
        bag_headers = build_windows_store_headers(windows_profile, clock, tz_offset=tz_offset)
        resolved_bag = client.load_bag(extra_headers=bag_headers)
    effective_bag = _rewrite_fast_bag(resolved_bag) if fast_native else dict(resolved_bag)
    url = effective_bag.get('authenticateAccount')
    if not isinstance(url, str) or not url.startswith('https://'):
        raise WindowsAuthError('Windows bag has no usable authenticateAccount URL')
    if client.sap is None:
        client.sap = open_windows_sap_session(
            http,
            effective_bag,
            user_agent=user_agent,
            client_application=client_application if fast_native else None,
        )

    if fast_native:
        payload: dict[str, Any] = {
            'appleId': email,
            'createSession': True,
            'credentialSource': 5,
            'deviceOffersCheck': 'true',
            'guid': effective_guid,
            'isSilentAuthentication': False,
            'password': pet,
            'passwordSettings': {'free': 'always', 'paid': 'always'},
            'rmp': '0',
        }
    else:
        payload = {
            'attempt': '1',
            'createSession': 'true',
            'credentialSource': 5,
            'guid': effective_guid,
            'isSilentAuthentication': False,
            'password': pet,
            'passwordSettings': {'free': 'always', 'paid': 'always'},
            'rmp': '0',
            'appleId': email,
            'why': 'signIn',
        }
    if extra_payload:
        payload.update(extra_payload)
    body = plistlib.dumps(payload, fmt=plistlib.FMT_XML)
    jar = CookieJar()
    redirects = 0
    while True:
        headers = client.base_headers()
        if fast_native:
            headers.pop('X-Apple-Store-Front', None)
            now = float(clock()) if callable(clock) else time.time()
            full_anisette = windows_profile.anisette_headers(now)
            for key in WINDOWS_FAST_ANISETTE_KEYS:
                val = full_anisette.get(key)
                if val:
                    headers[key] = val
            if tz_offset is not None:
                headers['X-Apple-Tz'] = str(tz_offset)
            if client_application:
                headers['X-Apple-Client-Application'] = client_application
        else:
            headers.update(
                build_windows_store_headers(
                    windows_profile,
                    clock,
                    include_full_anisette=True,
                    tz_offset=tz_offset,
                )
            )
        headers['X-DSID'] = str(dsid)
        headers['Accept'] = '*/*'
        if extra_headers:
            headers.update(extra_headers)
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
                raise WindowsAuthError('invalid Windows store authentication redirect')
            if location.startswith('/'):
                parsed = urlparse(url)
                location = parsed.scheme + '://' + parsed.netloc + location
            url = location
            continue
        if response.status != 200:
            raise WindowsAuthError('Windows store authentication HTTP %d' % response.status)
        result = decode_store_body(response.body)
        _dump_store_reply(response.body, 'windows_pet')
        if not isinstance(result, dict):
            raise WindowsAuthError('Windows store authentication response is not a dictionary')
        status = result.get('status')
        action = result.get('action') or {}
        status_ok = status == 0 and not isinstance(status, bool)
        native_ok = bool(result.get('m-allowed')) and action.get('kind') == 'SetUserAndReset'
        accepted = (
            (status_ok or native_ok)
            and str(result.get('dsPersonId', '')) == str(dsid)
            and bool(result.get('passwordToken'))
        )
        if accepted:
            storefront = _header(_response_headers(response), 'x-set-apple-store-front')
            if not storefront:
                storefront = _header(_response_headers(response), 'x-apple-store-front') or client.storefront
            session = StoreSession(
                guid=effective_guid,
                user_agent=client.user_agent,
                machine_id=client.machine_id_header,
                storefront=storefront,
                cookies=jar,
                account=result,
            )
            return client, session
        raise WindowsAuthError(_format_store_rejection(result))


def request_windows_store(
    store_client: StoreClient,
    session: StoreSession,
    windows_profile: DeviceProfile,
    url: str,
    body: bytes = b'',
    method: str = 'POST',
    headers: dict[str, str] | None = None,
    *,
    clock: Callable[[], float] | None = None,
    sign: bool = False,
    tz_offset: str = WINDOWS_DEFAULT_TZ,
    accept_language: str = 'zh-cn',
):
    """Send an authenticated Windows Store/Play request with dual AMD + I-MD headers."""
    merged = build_windows_store_headers(
        windows_profile,
        clock,
        include_full_anisette=False,
        tz_offset=tz_offset,
        accept_language=accept_language,
    )
    if headers:
        merged.update(headers)
    return store_client.request(session, url, body, method, merged, sign=sign)


def establish_windows_session(
    http: Any,
    *,
    store_profile: DeviceProfile,
    email: str,
    password: str,
    windows_profile: DeviceProfile | None = None,
    clock: Callable[[], float] | None = None,
    two_factor: Callable[[], str] | None = None,
    verification: VerificationOptions | None = None,
    guid: str | None = None,
    user_agent: str = WINDOWS_USER_AGENT,
    bag_url: str = WINDOWS_BAG_URL,
    tz_offset: str = WINDOWS_DEFAULT_TZ,
    trigger_push_when_missing_callback: bool = True,
) -> WindowsSessionBundle:
    """Provision (if needed) a Windows profile, run GrandSlam SRP, and establish a StoreSession."""
    validate_store_profile(store_profile)
    now_fn = clock or time.time
    shared_urls: dict[str, str] | None = None
    if windows_profile is None:
        shared_urls = lookup_gsa_urls(http)
        windows_profile = provision_windows_device(
            http,
            now=float(now_fn()),
            start_url=shared_urls.get('midStartProvisioning'),
            finish_url=shared_urls.get('midFinishProvisioning'),
        )
    else:
        validate_windows_profile(windows_profile)
    gsa_client = WindowsGrandSlamClient(http, windows_profile, clock=now_fn, urls=shared_urls)
    gsa_result = gsa_client.login(
        email,
        password,
        two_factor=two_factor,
        verification=verification,
        trigger_push_when_missing_callback=trigger_push_when_missing_callback,
    )
    store_client, store_session = login_windows_store_with_pet(
        http,
        store_profile=store_profile,
        windows_profile=windows_profile,
        email=email,
        dsid=gsa_result.dsid,
        pet=gsa_result.pet,
        clock=now_fn,
        guid=guid,
        user_agent=user_agent,
        bag_url=bag_url,
        tz_offset=tz_offset,
    )
    return WindowsSessionBundle(
        windows_profile=windows_profile,
        store_profile=store_profile,
        store_client=store_client,
        store_session=store_session,
        gsa=gsa_result,
    )


@dataclass
class WindowsPlaybackContext:
    """Established Windows playback pre-context (lease + HLS playlist + key URIs)."""

    guid: str
    adam_id: str
    lease: Any | None = None
    hls_playlist_url: str | None = None
    key_server_url: str | None = None
    key_cert_url: str | None = None
    playlist_text: str | None = None
    hls_format: str | None = None
    key_uris: tuple[str, ...] = ()
    playback_session_id: str = ''
    lease_document: dict[str, Any] = field(default_factory=dict, repr=False)
    dispatch_document: dict[str, Any] = field(default_factory=dict, repr=False)


def build_windows_dispatch_body(
    guid: str,
    adam_id: str | int,
    *,
    action: str | None = 'lease-start',
    sbsync: str = '',
    kbsync: bytes = b'',
    spc: str = '',
) -> bytes:
    """Build the Windows AMPLibraryAgent XML plist payload for subPlaybackDispatch."""
    raw_id = str(adam_id).strip()
    if not raw_id:
        raise ValueError('adam_id must be non-empty')
    document: dict[str, Any] = {
        'guid': guid,
        'salableAdamId': int(raw_id) if raw_id.isdigit() else raw_id,
    }
    if action is not None and str(action).strip():
        document['action'] = str(action).strip()
    if sbsync:
        document['sbsync'] = sbsync
    if kbsync:
        document['kbsync'] = kbsync
    if spc:
        document['spc'] = spc
    return plistlib.dumps(document, fmt=plistlib.FMT_XML)


def _decode_dispatch_response(raw: bytes) -> dict[str, Any]:
    stripped = (raw or b'').lstrip()
    if stripped.startswith(b'{'):
        parsed = json.loads(raw.decode('utf-8'))
    else:
        parsed = plistlib.loads(raw)
    if not isinstance(parsed, dict):
        raise WindowsAuthError('subPlaybackDispatch returned a non-dict document')
    return parsed


def request_windows_sub_playback_dispatch(
    store_client: StoreClient,
    session: StoreSession,
    windows_profile: DeviceProfile,
    store_profile: DeviceProfile,
    adam_id: str | int,
    *,
    action: str | None = 'lease-start',
    sync_type: int | None = None,
    guid: str | None = None,
    spc: str = '',
    payload_format: str = 'plist',
    sign: bool = True,
    clock: Callable[[], float] | None = None,
    dispatch_url: str | None = None,
    tz_offset: str = WINDOWS_DEFAULT_TZ,
    accept_language: str = 'zh-cn',
    cuid: str | None = None,
) -> dict[str, Any]:
    """Send a Windows-header subPlaybackDispatch request (plist or JSON) using hiro sbsync."""
    from ..live import DISPATCH_URL, build_lease_body
    from ..subplayback import SYNC_TYPE_LEASE, SYNC_TYPE_TRACK, build_sbsync

    validate_store_profile(store_profile)
    validate_windows_profile(windows_profile)
    resolved_sync = (
        int(sync_type)
        if sync_type is not None
        else (SYNC_TYPE_LEASE if action else SYNC_TYPE_TRACK)
    )
    effective_guid = guid or store_profile.guid or session.guid
    packet = build_sbsync(store_profile, session.dsid, resolved_sync)
    sbsync_b64 = base64.b64encode(packet).decode('ascii')
    if payload_format == 'json':
        body = build_lease_body(
            effective_guid,
            action or 'lease-start',
            sbsync=sbsync_b64,
            adam_id=adam_id,
        )
        content_type = 'application/json'
    else:
        body = build_windows_dispatch_body(
            effective_guid,
            adam_id,
            action=action,
            sbsync=sbsync_b64,
            spc=spc,
        )
        content_type = 'application/x-apple-plist'
    extra_hdrs: dict[str, str] = {
        'Content-Type': content_type,
        'Cache-Control': 'no-cache',
        'Accept': '*/*',
    }
    if cuid:
        extra_hdrs['X-Apple-Cuid'] = cuid
    resp = request_windows_store(
        store_client,
        session,
        windows_profile,
        dispatch_url or DISPATCH_URL,
        body,
        'POST',
        extra_hdrs,
        clock=clock,
        sign=sign,
        tz_offset=tz_offset,
        accept_language=accept_language,
    )
    if resp.status != 200:
        raise WindowsAuthError('Windows subPlaybackDispatch HTTP %d' % resp.status)
    return _decode_dispatch_response(resp.body)


def fetch_windows_hls_playlist(
    store_client: StoreClient,
    session: StoreSession,
    playlist_url: str,
    *,
    playback_session_id: str | None = None,
) -> tuple[str, str]:
    """Fetch the HLS master playlist URL with AMPLibraryAgent headers and session cookies."""
    session_id = playback_session_id or str(uuid.uuid4()).upper()
    headers: dict[str, str] = {
        'User-Agent': session.user_agent or WINDOWS_USER_AGENT,
        'X-Dsid': session.dsid,
        'X-Playback-Session-Id': session_id,
        'Accept': '*/*',
        'Cache-Control': 'no-cache',
    }
    cookie_header = session.cookies.header_for(playlist_url)
    if cookie_header:
        headers['Cookie'] = cookie_header
    resp = store_client.http(playlist_url, b'', headers, 'GET')
    session.cookies.update_from_headers(playlist_url, _response_headers(resp))
    if resp.status != 200:
        raise WindowsAuthError('Windows HLS playlist HTTP %d' % resp.status)
    return resp.body.decode('utf-8', 'replace'), session_id


def _parse_playlist_hints(text: str) -> tuple[str | None, tuple[str, ...]]:
    hls_format: str | None = None
    key_uris: list[str] = []
    for line in text.splitlines():
        if 'com.apple.hls.format' in line and hls_format is None:
            m = re.search(r'VALUE="([^"]+)"', line)
            if m:
                hls_format = m.group(1)
        for m in re.finditer(r'skd://[^"\s,]+', line):
            uri = m.group(0)
            if uri not in key_uris:
                key_uris.append(uri)
    return hls_format, tuple(key_uris)


def establish_windows_playback_context(
    store_client: StoreClient,
    session: StoreSession,
    windows_profile: DeviceProfile,
    store_profile: DeviceProfile,
    adam_id: str | int,
    *,
    guid: str | None = None,
    spc: str = '',
    lease_format: str = 'json',
    sign: bool = True,
    clock: Callable[[], float] | None = None,
    dispatch_url: str | None = None,
    tz_offset: str = WINDOWS_DEFAULT_TZ,
    accept_language: str = 'zh-cn',
    cuid: str | None = None,
    fetch_playlist: bool = True,
    fallback_track_dispatch: bool = True,
) -> WindowsPlaybackContext:
    """Establish Windows playback pre-context: subPlaybackDispatch lease-start -> HLS playlist."""
    from ..live import DISPATCH_URL, build_dispatch_body, dispatch_hls_playlist_url
    from ..subplayback import (
        LEASE_ACTION_START,
        SYNC_TYPE_LEASE,
        SYNC_TYPE_TRACK,
        LeaseState,
        build_sbsync,
    )

    effective_guid = guid or store_profile.guid or session.guid
    now_ts = float(clock()) if callable(clock) else time.time()
    doc = request_windows_sub_playback_dispatch(
        store_client,
        session,
        windows_profile,
        store_profile,
        adam_id,
        action=LEASE_ACTION_START,
        sync_type=SYNC_TYPE_LEASE,
        guid=effective_guid,
        spc=spc,
        payload_format=lease_format,
        sign=sign,
        clock=clock,
        dispatch_url=dispatch_url,
        tz_offset=tz_offset,
        accept_language=accept_language,
        cuid=cuid,
    )
    lease: LeaseState | None = None
    raw_dur = doc.get('leaseDurationInSeconds')
    if isinstance(raw_dur, int) and not isinstance(raw_dur, bool) and raw_dur > 0:
        raw_bag = doc.get('subKeyBag')
        bag_bytes: bytes | None = None
        if isinstance(raw_bag, (bytes, bytearray)) and raw_bag:
            bag_bytes = bytes(raw_bag)
        elif isinstance(raw_bag, str) and raw_bag.strip():
            try:
                bag_bytes = base64.b64decode(raw_bag.strip())
            except Exception:
                bag_bytes = None
        raw_off = doc.get('offlineSlotAvailable')
        lease = LeaseState(
            guid=effective_guid,
            active=True,
            started_at=now_ts,
            renewed_at=now_ts,
            duration_seconds=int(raw_dur),
            expires_at=now_ts + int(raw_dur),
            offline_slot_available=raw_off if isinstance(raw_off, bool) else None,
            renew_count=0,
            sub_key_bag=bag_bytes,
            sub_key_bag_bytes=len(bag_bytes) if bag_bytes else 0,
            last_document=doc,
        )

    playlist_url = dispatch_hls_playlist_url(doc)
    active_doc = doc
    if playlist_url is None and fallback_track_dispatch:
        track_pkt = build_sbsync(store_profile, session.dsid, SYNC_TYPE_TRACK)
        track_body = build_dispatch_body(
            effective_guid,
            str(adam_id),
            sbsync=base64.b64encode(track_pkt).decode('ascii'),
        )
        track_hdrs: dict[str, str] = {
            'Content-Type': 'application/x-apple-plist',
            'Cache-Control': 'no-cache',
            'Accept': '*/*',
        }
        if cuid:
            track_hdrs['X-Apple-Cuid'] = cuid
        track_resp = request_windows_store(
            store_client,
            session,
            windows_profile,
            dispatch_url or DISPATCH_URL,
            track_body,
            'POST',
            track_hdrs,
            clock=clock,
            sign=sign,
            tz_offset=tz_offset,
            accept_language=accept_language,
        )
        if track_resp.status == 200:
            track_doc = _decode_dispatch_response(track_resp.body)
            active_doc = track_doc
            playlist_url = dispatch_hls_playlist_url(track_doc)

    song0 = (active_doc.get('songList') or [{}])[0] if isinstance(active_doc.get('songList'), list) and active_doc.get('songList') else {}
    key_server_url = song0.get('hls-key-server-url') or song0.get('mp-hls-key-server-url') if isinstance(song0, dict) else None
    key_cert_url = song0.get('hls-key-cert-url') or song0.get('mp-hls-key-cert-url') if isinstance(song0, dict) else None

    playlist_text: str | None = None
    hls_format: str | None = None
    key_uris: tuple[str, ...] = ()
    playback_session_id = ''
    if fetch_playlist and playlist_url:
        playlist_text, playback_session_id = fetch_windows_hls_playlist(
            store_client,
            session,
            playlist_url,
        )
        hls_format, key_uris = _parse_playlist_hints(playlist_text)

    return WindowsPlaybackContext(
        guid=effective_guid,
        adam_id=str(adam_id),
        lease=lease,
        hls_playlist_url=playlist_url,
        key_server_url=str(key_server_url) if isinstance(key_server_url, str) else None,
        key_cert_url=str(key_cert_url) if isinstance(key_cert_url, str) else None,
        playlist_text=playlist_text,
        hls_format=hls_format,
        key_uris=key_uris,
        playback_session_id=playback_session_id,
        lease_document=doc,
        dispatch_document=active_doc,
    )


def request_windows_fps_license(
    store_client: StoreClient,
    session: StoreSession,
    windows_profile: DeviceProfile,
    *,
    spc_bytes: bytes,
    key_uri: str,
    adam_id: str | int,
    guid: str | None = None,
    offline: str | bool = 'true',
    clock: Callable[[], float] | None = None,
    fps_url: str | None = None,
    tz_offset: str = WINDOWS_DEFAULT_TZ,
    accept_language: str = 'zh-cn',
    cuid: str | None = None,
    sign: bool = False,
) -> tuple[int, dict[str, Any], list[tuple[str, str]]]:
    """Send a FairPlay /fps license request over a Windows Store session with dual ADI headers."""
    from ..live import FPS_URL

    payload: dict[str, Any] = {
        'guid': guid or session.guid,
        'offline': offline,
        'adamId': str(adam_id),
        'spc': base64.b64encode(spc_bytes).decode('ascii'),
        'keyUri': key_uri,
    }
    extra_hdrs: dict[str, str] = {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-cache',
    }
    if cuid:
        extra_hdrs['X-Apple-Cuid'] = cuid
    resp = request_windows_store(
        store_client,
        session,
        windows_profile,
        fps_url or FPS_URL,
        json.dumps(payload).encode('utf-8'),
        'POST',
        extra_hdrs,
        clock=clock,
        sign=sign,
        tz_offset=tz_offset,
        accept_language=accept_language,
    )
    try:
        reply = json.loads(resp.body.decode('utf-8', 'replace'))
    except Exception:
        reply = {'raw_len': len(resp.body)}
    if not isinstance(reply, dict):
        reply = {'raw_type': type(reply).__name__, 'raw_len': len(resp.body)}
    raw_hdrs = _response_headers(resp)
    hdr_list = [(str(k), str(v)) for k, v in (raw_hdrs.items() if hasattr(raw_hdrs, 'items') else raw_hdrs)]
    return resp.status, reply, hdr_list
