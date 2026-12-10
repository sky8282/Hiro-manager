"""GrandSlam SRP authentication, two-factor verification, and session blob decryption."""

from __future__ import annotations

import datetime
import json
import plistlib
from collections.abc import Callable
from dataclasses import dataclass

from ..crypto import cbc_decrypt, hmac_sha256
from ..crypto import b64encode
from .srp import SrpClient

GSA_LOOKUP = 'https://gsa.apple.com/grandslam/GsService2/lookup'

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

# Verification channels named the way the reference client names them.
AUTOMATIC = 'automatic'
TRUSTED_DEVICE = 'trusted_device'
SMS = 'sms'

XCODE_APP_INFO = 'com.apple.gs.xcode.auth'
XCODE_USER_AGENT = 'Xcode'
XCODE_VERSION = '27.2 (27B52)'


class GrandSlamError(Exception):
    """Error raised when GrandSlam authentication or two-factor verification fails."""
    pass


@dataclass(frozen=True)
class TrustedPhoneNumber:
    """Trusted phone number entry offered during SMS two-factor authentication."""

    id: int
    number: str = ''


@dataclass(frozen=True)
class VerificationOptions:
    """Configuration controlling interactive two-factor channel and phone selection."""

    # method: AUTOMATIC follows whatever the server asks for, SMS forces the
    # SMS channel. phone_number_id pins one trusted number, select_phone picks
    # from the list the server returns.
    method: str = AUTOMATIC
    phone_number_id: int = 0
    select_phone: Callable[[list[TrustedPhoneNumber]], int] | None = None


def iso_timestamp(seconds: float) -> str:
    """Format Unix epoch ``seconds`` as a UTC ISO-8601 ``YYYY-MM-DDTHH:MM:SSZ`` string."""
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def authentication_headers(anisette: dict, seconds: float) -> dict:
    """Validate required Anisette headers and attach client timestamp and plist headers."""
    missing = [key for key in ANISETTE_KEYS if not anisette.get(key)]
    if missing:
        raise GrandSlamError('missing fresh anisette headers: ' + ', '.join(missing))
    headers = dict(anisette)
    headers['X-Apple-I-Client-Time'] = iso_timestamp(seconds)
    headers['Content-Type'] = 'text/x-xml-plist'
    headers['Accept'] = '*/*'
    headers.setdefault('User-Agent', 'iCloud/7.4')
    return headers


def apply_xcode_headers(headers: dict) -> dict:
    """Apply Xcode app-info and user-agent headers in-place for trusted-device requests."""
    headers['X-Apple-App-Info'] = XCODE_APP_INFO
    headers['User-Agent'] = XCODE_USER_AGENT
    if not any(key.lower() == 'x-xcode-version' for key in headers):
        headers['X-Xcode-Version'] = XCODE_VERSION
    return headers


def trusted_device_headers(headers: dict, token: str) -> dict:
    """Build headers carrying ``X-...-Identity-Token`` for trusted-device verification."""
    headers = dict(headers)
    headers['X-Apple-Identity-Token'] = token
    apply_xcode_headers(headers)
    headers['Accept'] = 'text/x-xml-plist'
    return headers


def trusted_device_code_already_sent(response: dict, session: dict) -> bool:
    """Return ``True`` when a 409 response indicates a trusted-device code was already pushed."""
    status = response.get('Status') or {}
    if status.get('au'):
        return False
    # A no-au 409 already pushed a code; avoid a second notification.
    session_status = session.get('status-code', 0)
    return session_status == 409 or (session_status in (0, 200) and status.get('hsc', 0) == 409)


def header_value(headers, name: str) -> str:
    """Perform a case-insensitive lookup of ``name`` in a dict or pair sequence."""
    wanted = name.lower()
    if isinstance(headers, dict):
        for key, value in headers.items():
            if key.lower() == wanted:
                return value or ''
        return ''
    for key, value in headers or ():
        if key.lower() == wanted:
            return value or ''
    return ''


def clean_code(code) -> str:
    """Strip whitespace from a 6-digit verification code and validate its format."""
    text = ''.join(str(code).split())
    if len(text) != 6 or not text.isdigit():
        raise GrandSlamError('the verification code must contain six digits')
    return text


def client_data(headers: dict) -> dict:
    """Build the ``cpd`` client-provided-data dictionary from Anisette headers."""
    data = {
        'bootstrap': True,
        'icscrec': True,
        'loc': headers.get('X-Apple-Locale') or 'en_US',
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


def parse_session(clear: bytes) -> dict:
    """Parse a decrypted GrandSlam session plist (wrapping bare ``<dict>`` fragments)."""
    text = clear.lstrip()
    if text.startswith(b'<dict>'):
        wrapped = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">' + clear + b'</plist>'
        return plistlib.loads(wrapped)
    return plistlib.loads(clear)


def check_status(response: dict) -> None:
    """Raise ``GrandSlamError`` if the response ``Status`` dictionary reports a non-zero ``ec``."""
    status = response.get('Status')
    if not isinstance(status, dict):
        return
    code = status.get('ec', 0)
    if code != 0:
        raise GrandSlamError('authentication rejected (code %s)' % code)


def two_factor_state(response: dict, session: dict) -> str:
    """Classify a GrandSlam login reply as ``authenticated``, ``two-factor``, or ``sms``."""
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
        raise GrandSlamError('session rejected (status %s)' % session_status)
    token = ((session.get('t') or {}).get('com.apple.gs.idms.pet') or {}).get('token')
    if not token:
        raise GrandSlamError('session did not return a usable account token')
    return 'authenticated'


def verify_two_factor(response: dict) -> None:
    """Validate that a two-factor submission reply succeeded (``ec == 0``)."""
    result = response.get('Status', response)
    if not isinstance(result, dict) or result.get('ec') != 0:
        raise GrandSlamError('the verification code was not confirmed')


def derive_session_cipher(key: bytes) -> tuple:
    """Derive the AES-CBC key and 16-byte IV used to decrypt GrandSlam ``spd`` blobs."""
    cipher_key = hmac_sha256(key, b'extra data key:')
    iv = hmac_sha256(key, b'extra data iv:')[:16]
    return cipher_key, iv


def decrypt_session_blob(blob: bytes, key: bytes) -> bytes:
    """Decrypt and strip PKCS#7 padding from a GrandSlam encrypted session blob."""
    cipher_key, iv = derive_session_cipher(key)
    padded = cbc_decrypt(cipher_key, iv, blob)
    if not padded:
        raise GrandSlamError('empty session blob')
    pad = padded[-1]
    if pad < 1 or pad > 16 or padded[-pad:] != bytes([pad]) * pad:
        raise GrandSlamError('invalid session padding')
    return padded[:-pad]


def identity_token(session: dict) -> str:
    """Encode ``adsid:GsIdmsToken`` as base64 for GrandSlam identity-token headers."""
    adsid = session['adsid']
    token = session['GsIdmsToken']
    return b64encode((adsid + ':' + token).encode('utf-8'))


@dataclass
class LoginResult:
    """Authenticated GrandSlam session dictionary, ``adsid``, and PET token."""

    session: dict
    adsid: str
    pet: str


class GrandSlamClient:
    """HTTP client executing GrandSlam SRP login and two-factor verification."""

    def __init__(self, http, anisette, clock, logger=None) -> None:
        self.http = http
        self.anisette = anisette
        self.clock = clock
        self.urls: dict = {}

    def headers(self) -> dict:
        """Build fresh GrandSlam request headers using current Anisette and clock state."""
        return authentication_headers(self.anisette(), self.clock())

    def lookup(self) -> dict:
        """Fetch and cache the GrandSlam URL bag dictionary."""
        response = self.http(GSA_LOOKUP, b'', self.headers(), 'GET')
        if response.status != 200:
            raise GrandSlamError('URL bag lookup failed (HTTP %d)' % response.status)
        document = plistlib.loads(response.body)
        urls = document.get('urls')
        if not isinstance(urls, dict):
            raise GrandSlamError('URL bag has no urls dictionary')
        self.urls = urls
        return urls

    def _post(self, url: str, fields: dict) -> dict:
        headers = self.headers()
        request = dict(fields)
        request['cpd'] = client_data(headers)
        body = plistlib.dumps({'Header': {'Version': '1.0.1'}, 'Request': request}, fmt=plistlib.FMT_XML)
        response = self.http(url, body, headers, 'POST')
        if response.status != 200:
            raise GrandSlamError('GrandSlam HTTP %d' % response.status)
        document = plistlib.loads(response.body)
        result = document.get('Response')
        if not isinstance(result, dict):
            raise GrandSlamError('malformed GrandSlam response')
        check_status(result)
        return result

    def login(self, email: str, password: str, two_factor=None, verification=None) -> LoginResult:
        """Authenticate ``email`` via SRP, handle two-factor if required, and return ``LoginResult``."""
        if not email or not password:
            raise GrandSlamError('account name and password are required')
        if not self.urls:
            self.lookup()
        service = self.urls.get('gsService')
        if not service:
            raise GrandSlamError('URL bag has no gsService entry')

        for attempt in range(2):
            srp = SrpClient()
            initial = self._post(service, {
                'A2k': srp.public_bytes(),
                'o': 'init',
                'ps': ['s2k', 's2k_fo'],
                'u': email,
            })
            iterations = initial.get('i')
            if not isinstance(iterations, int) or not 0 < iterations <= 1000000:
                raise GrandSlamError('missing or invalid SRP iteration count')
            salt = initial['s']
            server_public = initial['B']
            protocol = initial.get('sp')
            challenge = initial.get('c')
            if not isinstance(protocol, str) or not protocol:
                raise GrandSlamError('missing SRP protocol name')
            if not isinstance(challenge, str) or not challenge:
                raise GrandSlamError('missing SRP challenge identifier')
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
                raise GrandSlamError('server proof is invalid')
            clear = decrypt_session_blob(complete['spd'], session_key)
            session = parse_session(clear)
            state = two_factor_state(complete, session)
            if state == 'authenticated':
                return self._result(session)
            if attempt:
                raise GrandSlamError('the account requested verification again after two-factor')
            if two_factor is None:
                raise GrandSlamError('two-factor verification is required but no callback was given')
            self.verify_two_factor(complete, session, state, two_factor, verification)
        raise GrandSlamError('authentication did not complete')

    def verify_two_factor(self, complete: dict, session: dict, state: str, two_factor,
                          verification=None) -> None:
        """Drive trusted-device or SMS second-factor verification to completion."""
        options = verification or VerificationOptions()
        token = identity_token(session)
        use_sms = options.method == SMS or (options.method == AUTOMATIC and state == 'sms')
        if state == 'sms' and not use_sms:
            raise GrandSlamError('the account requires SMS verification; choose the SMS method')
        if use_sms:
            self._verify_sms(token, two_factor, options)
            return
        self._verify_trusted_device(complete, session, token, two_factor)

    def _json_headers(self, token: str) -> dict:
        headers = trusted_device_headers(self.headers(), token)
        headers['Content-Type'] = 'application/json'
        headers['Accept'] = 'application/json'
        return headers

    def _trusted_phones(self, url: str, headers: dict, options: VerificationOptions) -> tuple:
        reply = self.http(url, b'', headers, 'GET')
        if reply.status not in (200, 201):
            raise GrandSlamError('cannot read SMS verification configuration (HTTP %d)' % reply.status)
        try:
            document = json.loads(reply.body.decode('utf-8', 'replace') or '{}')
        except json.JSONDecodeError as error:
            raise GrandSlamError('SMS verification configuration is not JSON') from error
        container = document.get('phoneNumberVerification') if isinstance(document, dict) else None
        if not isinstance(container, dict):
            container = document if isinstance(document, dict) else {}
        phones = container.get('trustedPhoneNumbers')
        if not isinstance(phones, list) or not phones or len(phones) > 32:
            raise GrandSlamError('no trusted SMS phone numbers are available')
        choices = []
        for phone in phones:
            if not isinstance(phone, dict):
                raise GrandSlamError('malformed trusted phone number')
            identifier = phone.get('id')
            if not isinstance(identifier, int) or identifier <= 0:
                raise GrandSlamError('invalid trusted phone identifier')
            choices.append(TrustedPhoneNumber(identifier, phone.get('numberWithDialCode', '')))
        if options.select_phone is not None:
            phone_id = options.select_phone(choices)
        else:
            if len(choices) != 1:
                raise GrandSlamError('several SMS numbers are available; choose one')
            phone_id = choices[0].id
        if not any(choice.id == phone_id for choice in choices):
            raise GrandSlamError('the chosen SMS number is not in the trusted list')
        already_sent = reply.status == 201 and phone_id == choices[0].id
        return phone_id, already_sent

    def _verify_sms(self, token: str, two_factor, options: VerificationOptions) -> None:
        url = self.urls.get('secondaryAuth')
        if not url:
            raise GrandSlamError('URL bag has no secondaryAuth entry')
        phone_id = options.phone_number_id
        already_sent = False
        if phone_id <= 0:
            phone_id, already_sent = self._trusted_phones(url, self._json_headers(token), options)
        if not already_sent:
            body = json.dumps({'phoneNumber': {'id': phone_id}, 'mode': 'sms'}).encode('utf-8')
            delivery = self.http(url + '/verify/phone', body, self._json_headers(token), 'PUT')
            if delivery.status not in (200, 201):
                raise GrandSlamError('cannot request SMS verification (HTTP %d)' % delivery.status)
        code = clean_code(two_factor())
        body = json.dumps({'phoneNumber': {'id': phone_id}, 'mode': 'sms',
                           'securityCode': {'code': code}}).encode('utf-8')
        verified = self.http(url + '/verify/phone/securitycode', body,
                             self._json_headers(token), 'POST')
        confirmed = bool(header_value(verified.headers, 'x-apple-pe-token'))
        if verified.status != 200 or not confirmed:
            raise GrandSlamError('the SMS code was not confirmed (HTTP %d)' % verified.status)

    def _verify_trusted_device(self, complete: dict, session: dict, token: str, two_factor) -> None:
        if not trusted_device_code_already_sent(complete, session):
            url = self.urls.get('trustedDeviceSecondaryAuth')
            if not url:
                raise GrandSlamError('URL bag has no trustedDeviceSecondaryAuth entry')
            trigger = self.http(url, b'', trusted_device_headers(self.headers(), token), 'GET')
            if trigger.status != 200:
                raise GrandSlamError('could not request trusted-device verification (HTTP %d)' % trigger.status)
        url = self.urls.get('validateCode')
        if not url:
            raise GrandSlamError('URL bag has no validateCode entry')
        code = clean_code(two_factor())
        headers = trusted_device_headers(self.headers(), token)
        headers['security-code'] = code
        verified = self.http(url, b'', headers, 'GET')
        if verified.status != 200:
            raise GrandSlamError('two-factor request failed (HTTP %d)' % verified.status)
        verify_two_factor(plistlib.loads(verified.body))

    @staticmethod
    def _result(session: dict) -> LoginResult:
        pet = ((session.get('t') or {}).get('com.apple.gs.idms.pet') or {}).get('token')
        adsid = session.get('adsid')
        if not pet or not adsid:
            raise GrandSlamError('session is missing the account token or identifier')
        return LoginResult(session=session, adsid=adsid, pet=pet)

