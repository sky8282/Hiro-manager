"""Device profile representation, OTP/AMD header generation, and store provisioning."""

from __future__ import annotations

import base64
import hashlib
import os
import plistlib
from dataclasses import dataclass

from .adi_arithmetic import generate_store_otp
from .adi_core import generate_android_otp, otp_header as encode_otp_header, time_counter
from .adi_device import decode_android_device_key
from .adi_mac import decode_mac_device_key, generate_mac_otp
from .adi_state import PROFILE_GRANDSLAM, PROFILE_STORE, StateBody
from .adi_store import decode_store_device_key, decode_store_secondary
from .adi_windows import decode_windows_device_key, generate_windows_otp, windows_machine_guid
from ..identity import (
    DeviceIdentity,
    STORE_GUID_LEN,
    android_client_info,
    android_user_agent,
    device_id_from_android_id,
    normalize_android_user_agent,
    store_guid_from_android_id,
)
from .provisioning_session import (
    GrandSlamProvisioningSession,
    PLATFORM_WINDOWS,
    StoreProvisioningSession,
)
from .provisioning_messages import BodyEntropy

GSA_LOOKUP = 'https://gsa.apple.com/grandslam/GsService2/lookup'
STORE_BAG_URL = 'https://init.itunes.apple.com/bag.xml?ix=6'
CONTROL_AGENT = 'akd/1.0'
CLIENT_INFO = '<MacBookPro18,3> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>'

# The reference client pairs every platform with its own user agent and
# client info string; an anisette header set that mixes them reads as a
# forged device to GrandSlam.
CLIENT_ENVIRONMENTS = {
    'mac': (
        'akd/1.0',
        CLIENT_INFO,
        'akd',
    ),
    'iphone': (
        'akd/1.0',
        '<iPhone15,2> <iPhone OS;17.4;21E219> <com.apple.AuthKit/1 (com.apple.akd/1.0)>',
        'akd',
    ),
    'windows': (
        'iCloud/7.4',
        '<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/1 (com.apple.iCloud/1)>',
        'Setup',
    ),
    'android': (
        'AppleMusic/4.9.6',
        '<Pixel 8> <Android;14;UQ1A.240205.004> '
        '<com.apple.AuthKit/1 (com.apple.android.music/4.9.6)>',
        'Music',
    ),
}

# Numeric storefront header -> ISO country code, used to pick a locale and a
# time zone so store and provisioning headers follow the account's region
# instead of a single fixed UTC/en-US fingerprint.
STOREFRONT_COUNTRY_CODES: dict[str, str] = {
    '143441': 'us', '143442': 'fr', '143443': 'de', '143444': 'gb', '143445': 'at',
    '143446': 'be', '143447': 'fi', '143448': 'gr', '143449': 'ie', '143450': 'it',
    '143451': 'lu', '143452': 'nl', '143453': 'pt', '143454': 'es', '143455': 'ca',
    '143456': 'se', '143457': 'no', '143458': 'dk', '143459': 'ch', '143460': 'au',
    '143461': 'nz', '143462': 'jp', '143463': 'hk', '143464': 'sg', '143465': 'cn',
    '143466': 'kr', '143467': 'in', '143468': 'mx', '143469': 'ru', '143470': 'tw',
    '143471': 'vn', '143472': 'za', '143473': 'my', '143474': 'ph', '143475': 'th',
    '143476': 'id', '143478': 'pl', '143479': 'sa', '143480': 'tr', '143481': 'ae',
    '143482': 'hu', '143483': 'cl', '143489': 'cz', '143491': 'il', '143492': 'ua',
    '143501': 'co', '143503': 'br', '143505': 'ar', '143507': 'pe', '143515': 'mo',
    '143516': 'eg', '143561': 'ng',
}

STOREFRONT_REGION: dict[str, tuple[str, str]] = {
    'us': ('en_US', 'America/New_York'),
    'gb': ('en_GB', 'Europe/London'),
    'cn': ('zh_CN', 'Asia/Shanghai'),
    'jp': ('ja_JP', 'Asia/Tokyo'),
    'hk': ('zh_HK', 'Asia/Hong_Kong'),
    'mo': ('zh_MO', 'Asia/Macau'),
    'tw': ('zh_TW', 'Asia/Taipei'),
    'kr': ('ko_KR', 'Asia/Seoul'),
    'de': ('de_DE', 'Europe/Berlin'),
    'fr': ('fr_FR', 'Europe/Paris'),
    'au': ('en_AU', 'Australia/Sydney'),
    'ca': ('en_CA', 'America/Toronto'),
    'it': ('it_IT', 'Europe/Rome'),
    'es': ('es_ES', 'Europe/Madrid'),
    'nl': ('nl_NL', 'Europe/Amsterdam'),
    'br': ('pt_BR', 'America/Sao_Paulo'),
    'mx': ('es_MX', 'America/Mexico_City'),
    'in': ('en_IN', 'Asia/Kolkata'),
    'sg': ('en_SG', 'Asia/Singapore'),
    'nz': ('en_NZ', 'Pacific/Auckland'),
    'se': ('sv_SE', 'Europe/Stockholm'),
    'no': ('nb_NO', 'Europe/Oslo'),
    'dk': ('da_DK', 'Europe/Copenhagen'),
    'fi': ('fi_FI', 'Europe/Helsinki'),
    'at': ('de_AT', 'Europe/Vienna'),
    'ch': ('de_CH', 'Europe/Zurich'),
    'be': ('nl_BE', 'Europe/Brussels'),
    'ie': ('en_IE', 'Europe/Dublin'),
    'pt': ('pt_PT', 'Europe/Lisbon'),
    'gr': ('el_GR', 'Europe/Athens'),
    'lu': ('fr_LU', 'Europe/Luxembourg'),
    'tr': ('tr_TR', 'Europe/Istanbul'),
    'ru': ('ru_RU', 'Europe/Moscow'),
    'vn': ('vi_VN', 'Asia/Ho_Chi_Minh'),
    'za': ('en_ZA', 'Africa/Johannesburg'),
    'my': ('ms_MY', 'Asia/Kuala_Lumpur'),
    'ph': ('en_PH', 'Asia/Manila'),
    'th': ('th_TH', 'Asia/Bangkok'),
    'id': ('id_ID', 'Asia/Jakarta'),
    'pl': ('pl_PL', 'Europe/Warsaw'),
    'sa': ('ar_SA', 'Asia/Riyadh'),
    'ae': ('ar_AE', 'Asia/Dubai'),
    'hu': ('hu_HU', 'Europe/Budapest'),
    'cl': ('es_CL', 'America/Santiago'),
    'cz': ('cs_CZ', 'Europe/Prague'),
    'il': ('he_IL', 'Asia/Jerusalem'),
    'ua': ('uk_UA', 'Europe/Kyiv'),
    'co': ('es_CO', 'America/Bogota'),
    'ar': ('es_AR', 'America/Argentina/Buenos_Aires'),
    'pe': ('es_PE', 'America/Lima'),
    'eg': ('ar_EG', 'Africa/Cairo'),
    'ng': ('en_NG', 'Africa/Lagos'),
}




def storefront_country(storefront: str | None, fallback: str = 'us') -> str:
    """Reduce a numeric storefront header or a two-letter code to a country code."""
    if not storefront:
        return fallback
    raw = str(storefront).strip()
    if not raw:
        return fallback
    if len(raw) == 2 and raw.isalpha():
        return raw.lower()
    head = raw.split('-', 1)[0].split(',', 1)[0].strip()
    if head in STOREFRONT_COUNTRY_CODES:
        return STOREFRONT_COUNTRY_CODES[head]
    if len(head) == 2 and head.isalpha():
        return head.lower()
    return fallback


def storefront_region(storefront: str | None, fallback: str = 'us') -> tuple[str, str]:
    """Return the locale and IANA time zone for a storefront header."""
    return STOREFRONT_REGION.get(storefront_country(storefront, fallback), STOREFRONT_REGION['us'])





def hardware_hash(android_id: str) -> bytes:
    """Derive a deterministic 20-byte hardware binding digest from ``android_id``."""
    # Hiro's own binding domain. The value only has to be stable for a device:
    # it is hashed into the provisioning start body and never sent again.
    material = ('hiro:hardware:v1:' + android_id).encode('utf-8')
    return hashlib.sha1(material).digest()


@dataclass
class DeviceProfile:
    """Bound store or GrandSlam device profile used to sign account and store headers."""

    android_id: str
    guid: str
    state: StateBody
    storefront: str = '143441-1,29'
    store_guid: str = ''
    device_id: str = ''
    local_user_hash: str = ''
    routing_info: str = ''
    platform_name: str = 'store'
    agent: str = ''

    def client_environment(self) -> tuple[str, str, str]:
        """Return ``(user_agent, client_info, app_name)`` matched to ``platform_name``."""
        # User agent, client info and client app name for the login headers.
        return CLIENT_ENVIRONMENTS.get(self.platform_name, CLIENT_ENVIRONMENTS['mac'])

    def user_agent(self) -> str:
        """Return this profile's User-Agent, deriving a per-device Android agent when unset."""
        if self.agent:
            if (self.platform_name or '').lower() in ('', 'store', 'android'):
                return normalize_android_user_agent(self.agent)
            return self.agent
        if (self.platform_name or '').lower() in ('store', 'android'):
            return android_user_agent(self.android_id)
        return self.client_environment()[0]


    @property
    def store_device_id(self) -> str:
        """Return the 36-character UUID device identifier for store and control requests."""
        # The provisioning control channel sends a 36-character device
        # identifier; the GUID travels only inside the finish body.
        if len(self.device_id) == 36:
            return self.device_id
        if not self.android_id:
            raise ValueError('store requests need a 36-character device id')
        return device_id_from_android_id(self.android_id)
    @property
    def store_id(self) -> str:
        """Return the 12-character uppercase hex store GUID."""
        # Store requests carry the 12-character Android GUID; the wrapper GUID
        # that the 111-character identity carries is a different namespace.
        value = self.store_guid or (self.guid if len(self.guid) == STORE_GUID_LEN else '')
        if len(value) == STORE_GUID_LEN:
            return value.upper()
        if not self.android_id:
            raise ValueError('store requests need a 12-character store GUID')
        return store_guid_from_android_id(self.android_id)

    def device_key(self) -> bytes:
        """Recover the 16-byte AES-128 OTP device key for this profile."""
        if self.state.profile == PROFILE_STORE:
            return decode_store_device_key(decode_store_secondary(self.state.secondary))
        if len(self.state.secondary) == 384:
            return decode_android_device_key(self.state.secondary)
        if len(self.state.secondary) == 400:
            return decode_mac_device_key(self.state.secondary)
        if len(self.state.secondary) == 208:
            return decode_windows_device_key(self.state.secondary)
        raise ValueError(
            'device key decoding is not implemented for a %d-byte GSA profile'
            % len(self.state.secondary)
        )

    def machine_id_header(self) -> str:
        """Return the base64-encoded ``profile_data`` machine identifier header."""
        return base64.b64encode(self.state.profile_data).decode('ascii')

    def otp_header(self, seconds: float | None = None) -> str:
        """Generate a time-based base64 OTP header for ``seconds`` (default current time)."""
        import time
        now = time.time() if seconds is None else seconds
        if self.state.profile == PROFILE_STORE:
            # Store 档案走 arithmetic_hash 对应的 generate_store_otp
            payload = generate_store_otp(self.state.seed(), time_counter(int(now)), self.device_key())
            return encode_otp_header(payload, grandslam=False, platform=1)
        if len(self.state.secondary) == 400:
            payload = generate_mac_otp(self.state.seed(), time_counter(int(now)), self.device_key())
            return encode_otp_header(payload, grandslam=True, platform=1)
        if len(self.state.secondary) == 208:
            payload = generate_windows_otp(self.state.seed(), time_counter(int(now)), self.device_key())
            return encode_otp_header(payload, grandslam=True, platform=2)
        payload = generate_android_otp(self.state.seed(), time_counter(int(now)), self.device_key())
        grandslam = self.state.profile != PROFILE_STORE
        platform = 4 if len(self.state.secondary) == 384 else 1
        return encode_otp_header(payload, grandslam=grandslam, platform=platform)

    def anisette_headers(self, seconds: float | None = None) -> dict[str, str]:
        """Build the GrandSlam anisette header bundle (X-Apple-I-MD*) for this profile."""
        import time
        if self.state.profile != PROFILE_GRANDSLAM:
            raise ValueError('anisette_headers requires a GrandSlam ADI profile')
        now = time.time() if seconds is None else seconds
        user_agent, client_info, app_name = self.client_environment()
        headers = {
            'X-Apple-I-MD': self.otp_header(now),
            'X-Apple-I-MD-M': self.machine_id_header(),
            'X-Apple-I-Client-Time': _utc(now),
            'X-Apple-I-TimeZone': 'UTC',
            'X-Apple-Locale': 'en_US',
            'X-MMe-Client-Info': client_info,
            'X-Apple-Client-App-Name': app_name,
            'User-Agent': user_agent,
        }
        if self.routing_info:
            headers['X-Apple-I-MD-RINFO'] = self.routing_info
        if self.device_id:
            headers['X-Mme-Device-Id'] = self.device_id
        if self.local_user_hash:
            headers['X-Apple-I-MD-LU'] = self.local_user_hash
        return headers

    def to_dict(self) -> dict:
        """Serialize the device profile and embedded state body to a dictionary."""
        return {
            'android_id': self.android_id,
            'device_id': self.device_id,
            'store_guid': self.store_guid,
            'guid': self.guid,
            'storefront': self.storefront,
            'local_user_hash': self.local_user_hash,
            'routing_info': self.routing_info,
            'platform_name': self.platform_name,
            'user_agent': self.agent,
            'state': self.state.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'DeviceProfile':
        """Deserialize a ``DeviceProfile`` from a dictionary."""
        return cls(
            android_id=data['android_id'],
            guid=data['guid'],
            state=StateBody.from_dict(data['state']),
            storefront=data.get('storefront', '143441-1,29'),
            store_guid=data.get('store_guid', ''),
            device_id=data.get('device_id', ''),
            local_user_hash=data.get('local_user_hash', ''),
            routing_info=data.get('routing_info', ''),
            platform_name=data.get('platform_name', 'store'),
            agent=data.get('user_agent', ''),
        )


def _bytes_field(document: dict, key: str) -> bytes:
    # An XML plist reply carries binary as base64 text, a binary plist as
    # data; the reference client accepts both shapes for the same field.
    value = document.get(key)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        padded = value + '=' * (-len(value) % 4)
        return base64.b64decode(padded)
    raise ValueError('missing binary field: ' + key)


def _status_ok(response: dict) -> None:
    status = response.get('Status')
    if isinstance(status, dict) and status.get('ec', 0) != 0:
        raise ValueError('provisioning step rejected (code %s)' % status.get('ec'))


def provision_store(http, identity: DeviceIdentity, *, now: float, hardware: bytes | None = None,
                    entropy=None, storefront: str = '143441-1,29',
                    start_url: str | None = None, start_headers: dict | None = None) -> DeviceProfile:
    """Execute the start/finish store provisioning flow and return a ``DeviceProfile``."""
    # http(url, body, headers, method) -> response with status/body/headers
    hardware = hardware or hardware_hash(identity.android_id)
    if entropy is None:
        # The body carries 84 random bytes the server echoes inside the
        # finish packet; a fresh set per attempt is what the reference
        # client does too.
        entropy = BodyEntropy(os.urandom(32), os.urandom(20), os.urandom(20), os.urandom(12))
    store_guid = store_guid_from_android_id(identity.android_id)
    device_id = identity.device_id or device_id_from_android_id(identity.android_id)
    store_agent = android_user_agent(identity.android_id)
    locale, tz_name = storefront_region(storefront)
    local_user_hash = hashlib.sha256(device_id.encode('utf-8')).hexdigest()
    adi_headers = {
        'User-Agent': store_agent,
        'Content-Type': 'application/x-apple-plist',
        'Accept-Language': locale.replace('_', '-'),
    }
    control = {
        'User-Agent': 'AppleMusic/6.0',
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Mme-Device-Id': device_id,
        'X-Apple-I-MD-LU': local_user_hash,
        'X-Apple-Client-App-Name': 'Music',
        'X-Apple-I-Client-Time': _utc(now),
        'X-Apple-I-TimeZone': tz_name,
        'X-Apple-Locale': locale,
        'X-MMe-Client-Info': android_client_info(identity.android_id),
    }
    bag_response = http(STORE_BAG_URL, b'', adi_headers, 'GET')
    if bag_response.status != 200:
        raise ValueError('bag request failed (HTTP %d)' % bag_response.status)
    bag = _decode(bag_response.body)
    if isinstance(bag, dict) and isinstance(bag.get('urlBag'), dict):
        bag = bag['urlBag']
    # The start endpoint normally comes from the GrandSlam URL bag. It can be
    # supplied explicitly because some networks do not serve that lookup.
    if start_url is None:
        lookup_response = http(GSA_LOOKUP, b'', control, 'GET')
        if lookup_response.status != 200:
            raise ValueError('GS lookup failed (HTTP %d)' % lookup_response.status)
        urls = _decode(lookup_response.body).get('urls') or {}
        start_url = urls.get('midStartProvisioning')
    if start_headers:
        control = dict(control)
        control.update(start_headers)
    effective_lu = local_user_hash
    for key, value in control.items():
        if key.lower() == 'x-apple-i-md-lu' and isinstance(value, str):
            effective_lu = value
    finish_url = bag.get('amd-finish-provisioning')
    if not start_url or not finish_url:
        raise ValueError('provisioning endpoints are missing')
    empty = plistlib.dumps({'Header': {}, 'Request': {}}, fmt=plistlib.FMT_XML)
    start_response = http(start_url, empty, control, 'POST')
    if start_response.status != 200:
        raise ValueError('start provisioning failed (HTTP %d)' % start_response.status)
    started = _decode(start_response.body).get('Response') or {}
    _status_ok(started)
    spim = _bytes_field(started, 'spim')
    session = StoreProvisioningSession(
        spim, os.urandom(64), hardware, entropy, os.urandom(16), int(now),
    )
    return _finish_store_session(
        http, session, finish_url=finish_url, adi_headers=adi_headers,
        store_guid=store_guid, identity=identity, storefront=storefront, device_id=device_id,
        local_user_hash=effective_lu, agent=store_agent,
    )


def _finish_store_session(http, session, *, finish_url: str, adi_headers: dict,
                          store_guid: str, identity, storefront: str,
                          device_id: str, local_user_hash: str = '',
                          agent: str = '') -> DeviceProfile:
    """POST a store provisioning packet to ``finish_url`` and build the profile.

    Shared by the GSA-start ``provision_store`` flow and the login-triggered
    ``provision_store_from_challenge`` flow: both submit the same 260-byte
    ``clientData`` and extract the same 272-byte store secondary block.
    """
    finish_body = plistlib.dumps({
        'clientData': base64.b64encode(session.request()).decode('ascii'),
        'guid': store_guid,
    }, fmt=plistlib.FMT_XML)
    finish_response = http(finish_url, finish_body, adi_headers, 'POST')
    if finish_response.status != 200:
        raise ValueError('finish provisioning failed (HTTP %d)' % finish_response.status)
    finished = _decode(finish_response.body)
    trust_key = _bytes_field(finished, 'transportKey')
    setting_info = _bytes_field(finished, 'settingInfo')
    if len(trust_key) != 16:
        raise ValueError('transport key must be 16 bytes')
    state = session.finish(setting_info, trust_key)
    return DeviceProfile(
        android_id=getattr(identity, 'android_id', '') or '',
        guid=identity.guid,
        state=state,
        storefront=storefront,
        store_guid=store_guid,
        device_id=device_id,
        local_user_hash=local_user_hash,
        agent=agent,
    )


def _store_provision_identity_values(identity) -> tuple[bytes, str, str]:
    """Return ``(hardware_hash, store_guid, device_id)`` for a store identity."""
    android_id = getattr(identity, 'android_id', '') or ''
    hardware = getattr(identity, 'hardware_hash', None)
    if not isinstance(hardware, (bytes, bytearray)) or len(hardware) != 20:
        hardware = hardware_hash(android_id)
    if android_id:
        store_guid = store_guid_from_android_id(android_id)
    else:
        guid = getattr(identity, 'guid', '') or ''
        seed = getattr(identity, 'device_id', '') or guid
        if len(guid) == STORE_GUID_LEN:
            store_guid = guid.upper()
        else:
            store_guid = hashlib.sha1(
                ('hiro:store-guid:v1:' + seed).encode('utf-8')
            ).hexdigest()[:STORE_GUID_LEN].upper()
    device_id = getattr(identity, 'device_id', '') or (
        device_id_from_android_id(android_id) if android_id else '')
    if not device_id:
        raise ValueError('store provisioning needs a device id or android id')
    return bytes(hardware), store_guid, device_id


def provision_store_from_challenge(http, identity, spim, *, now: float,
                                   storefront: str = '143441-1,29',
                                   finish_url: str | None = None,
                                   hardware: bytes | None = None,
                                   entropy=None,
                                   user_agent: str | None = None,
                                   locale: str | None = None) -> DeviceProfile:
    """Provision a fresh store profile from an AMD SP challenge captured at login.

    ``spim`` is the decoded ``x-...-amd-data`` header (about 347 bytes) from the
    native ``AMD-Action::SP`` reply. The finish step posts the 260-byte
    ``clientData`` with Android adi headers only — real Android UA and the
    storefront locale, never the macOS control-agent header set — then reuses the
    same 272-byte store-secondary extraction as ``provision_store``.
    """
    if isinstance(spim, (bytes, bytearray)):
        challenge = bytes(spim)
    else:
        raw = str(spim)
        challenge = base64.b64decode(raw + '=' * (-len(raw) % 4))
    resolved_hardware, store_guid, device_id = _store_provision_identity_values(identity)
    if hardware is not None:
        if len(hardware) != 20:
            raise ValueError('hardware hash must be 20 bytes')
        resolved_hardware = bytes(hardware)
    if entropy is None:
        entropy = BodyEntropy(os.urandom(32), os.urandom(20), os.urandom(20), os.urandom(12))
    android_id = getattr(identity, 'android_id', '') or ''
    agent = (user_agent or (android_user_agent(android_id) if android_id else None)
             or CLIENT_ENVIRONMENTS['android'][0])
    language = locale or storefront_region(storefront)[0].replace('_', '-')
    adi_headers = {
        'User-Agent': agent,
        'Content-Type': 'application/x-apple-plist',
        'Accept-Language': language,
    }
    if finish_url is None:
        bag_response = http(STORE_BAG_URL, b'', adi_headers, 'GET')
        if bag_response.status != 200:
            raise ValueError('bag request failed (HTTP %d)' % bag_response.status)
        bag = _decode(bag_response.body)
        finish_url = bag.get('amd-finish-provisioning')
    if not isinstance(finish_url, str) or not finish_url:
        raise ValueError('store provisioning endpoint is missing')
    session = StoreProvisioningSession(
        challenge, os.urandom(64), resolved_hardware, entropy, os.urandom(16), int(now),
    )
    return _finish_store_session(
        http, session, finish_url=finish_url, adi_headers=adi_headers,
        store_guid=store_guid, identity=identity, storefront=storefront, device_id=device_id,
        agent=agent,
    )

def provision_windows_device(
    http,
    *,
    device_id: str | None = None,
    local_user_hash: str | None = None,
    hardware: bytes | None = None,
    machine_guid: str | None = None,
    storefront: str = '143441-1,29',
    now: float | None = None,
    start_url: str | None = None,
    finish_url: str | None = None,
    entropy: BodyEntropy | None = None,
    start_headers: dict | None = None,
) -> DeviceProfile:
    """Provision a fresh Windows GrandSlam ADI device profile (platform=2, 208-byte secondary)."""
    import time
    import uuid

    if now is None:
        now = time.time()
    resolved_device_id = (device_id or str(uuid.uuid4())).upper()
    resolved_lu_hash = (local_user_hash or os.urandom(32).hex()).upper()
    if hardware is None:
        hardware = hashlib.sha1(('hiro:win-hardware:v1:' + resolved_device_id).encode('utf-8')).digest()
    if len(hardware) != 20:
        raise ValueError('windows hardware hash must be 20 bytes')
    resolved_guid = machine_guid or windows_machine_guid(hardware)
    if entropy is None:
        entropy = BodyEntropy(os.urandom(32), os.urandom(20), os.urandom(20), os.urandom(12))
    user_agent, client_info, app_name = CLIENT_ENVIRONMENTS['windows']
    control = {
        'User-Agent': user_agent,
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Mme-Device-Id': resolved_device_id,
        'X-Apple-I-MD-LU': resolved_lu_hash,
        'X-MMe-Client-Info': client_info,
        'X-Apple-Client-App-Name': app_name,
        'X-Apple-I-Client-Time': _utc(now),
        'X-Apple-I-TimeZone': 'UTC',
        'X-Apple-Locale': 'en_US',
    }
    if start_headers:
        control.update(start_headers)
    if start_url is None or finish_url is None:
        lookup_response = http(GSA_LOOKUP, b'', control, 'GET')
        if lookup_response.status != 200:
            raise ValueError('GS lookup failed (HTTP %d)' % lookup_response.status)
        urls = _decode(lookup_response.body).get('urls') or {}
        start_url = start_url or urls.get('midStartProvisioning')
        finish_url = finish_url or urls.get('midFinishProvisioning')
    if not start_url or not finish_url:
        raise ValueError('windows provisioning endpoints are missing')
    empty = plistlib.dumps({'Header': {}, 'Request': {}}, fmt=plistlib.FMT_XML)
    start_response = http(start_url, empty, control, 'POST')
    if start_response.status != 200:
        raise ValueError('windows start provisioning failed (HTTP %d)' % start_response.status)
    started = _decode(start_response.body).get('Response') or {}
    _status_ok(started)
    spim = _bytes_field(started, 'spim')
    session = GrandSlamProvisioningSession(
        spim, os.urandom(64), hardware, entropy, os.urandom(16), int(now),
        platform=PLATFORM_WINDOWS,
    )
    finish_body = plistlib.dumps({
        'Header': {},
        'Request': {'cpim': base64.b64encode(session.request()).decode('ascii')},
    }, fmt=plistlib.FMT_XML)
    finish_response = http(finish_url, finish_body, control, 'POST')
    if finish_response.status != 200:
        raise ValueError('windows finish provisioning failed (HTTP %d)' % finish_response.status)
    finished = _decode(finish_response.body).get('Response') or {}
    _status_ok(finished)
    trust_key = _bytes_field(finished, 'tk')
    ptm = _bytes_field(finished, 'ptm')
    if len(trust_key) != 16:
        raise ValueError('trust key must be 16 bytes')
    routing_info = str(finished.get('X-Apple-I-MD-RINFO') or '')
    if not routing_info:
        raise ValueError('windows finish provisioning missing X-Apple-I-MD-RINFO')
    state = session.finish(ptm, trust_key)
    return DeviceProfile(
        android_id='',
        guid=resolved_guid,
        state=state,
        storefront=storefront,
        store_guid='',
        device_id=resolved_device_id,
        local_user_hash=resolved_lu_hash,
        routing_info=routing_info,
        platform_name='windows',
    )


def _decode(body: bytes):
    text = body.lstrip()
    if text[:1] == b'{':
        import json
        return json.loads(text.decode('utf-8'))
    return plistlib.loads(body)


def _utc(seconds: float) -> str:
    import datetime
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')