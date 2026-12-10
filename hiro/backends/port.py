"""Port backend: the pure-Python re-implementation, wrapped as a backend."""

from __future__ import annotations

import json
from pathlib import Path

from .. import session as session_mod
from ..auth.profile import DeviceProfile, provision_store
from ..auth.sap_driver import open_sap_session
from ..auth.store import (  # noqa: F401 - re-exported for the app layer
    DEFAULT_AGENT,
    DEFAULT_STOREFRONT,
    STORE_BAG_URL,
    StoreClient,
    StoreSession,
    describe_profile_kind,
    storefront_from_bag,
    validate_store_profile,
)
from ..auth_types import DeviceState, StoreSessionInfo
from ..errors import ConfigError
from ..identity import identity_from_username


def _read_json(path: Path) -> dict | None:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding='utf-8'))


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding='utf-8')


class PortBackend:
    """Implements AuthBackend on top of the hiro.auth port."""

    name = 'port'

    def __init__(self, http=None, clock=None, user_agent: str | None = None,
                 store_state: Path | str | None = None,
                 storefront: str = '143441-1,29',
                 sap_opener=None, client_factory=None) -> None:
        self.http = http
        self.clock = clock or (lambda: 0.0)
        self.user_agent = user_agent or DEFAULT_AGENT
        self.store_state = Path(store_state).expanduser() if store_state else None
        self.storefront = storefront
        self.sap_opener = sap_opener
        self.client_factory = client_factory

    # ---- helpers ----
    def _require_http(self):
        if self.http is None:
            raise ConfigError('PortBackend has no HTTP client configured. Next: supply an http instance when initializing PortBackend.')
        return self.http

    def _now(self) -> float:
        return float(self.clock())

    def _store_profile(self, state_dir: Path) -> DeviceProfile:
        base = self.store_state or Path(state_dir)
        data = _read_json(Path(base) / 'device.json')
        if data is None:
            raise ConfigError(
                'Store state directory is missing device.json: ' + str(Path(base) / 'device.json') + '. Next: provision a store profile with `hiro device new` or pass --store-state <dir>.'
            )
        profile = DeviceProfile.from_dict(data)
        validate_store_profile(profile)
        return profile

    def _load_store_bag(self, client: StoreClient) -> dict:
        bag = client.load_bag()
        if isinstance(bag, dict) and isinstance(bag.get('urlBag'), dict):
            bag = bag['urlBag']
            client.bag = bag
            if 'storeFrontId' in bag:
                client.storefront = storefront_from_bag(bag)
        return bag

    def _sap(self, client: StoreClient, platform: str = 'android'):
        bag = self._load_store_bag(client)
        headers = {
            key: value for key, value in client.base_headers().items()
            if key not in ('X-Apple-AMD', 'X-Apple-AMD-M', 'X-Apple-Store-Front')
        }
        return open_sap_session(self._require_http(), bag, headers, platform=platform)

    # ---- AuthBackend ----
    def availability(self) -> tuple[bool, tuple[str, ...]]:
        """Return ``(True, ())`` since the pure-Python port backend is always available."""
        return True, ()

    def provision(self, state_dir: Path, *, device: str = 'mac',
                  username: str = '', start_url: str | None = None,
                  start_headers: dict | None = None) -> DeviceState:
        """Provision a store device profile and persist identity/device JSON files."""
        target = Path(state_dir).expanduser()
        target.mkdir(parents=True, exist_ok=True)
        stored = _read_json(target / 'identity.json')
        if username:
            identity = identity_from_username(username)
        elif stored:
            identity = identity_from_username(stored['username'])
        else:
            raise ConfigError('provision needs a username when identity.json is absent')
        profile = provision_store(self._require_http(), identity, now=self._now(),
                                  storefront=self.storefront, start_url=start_url,
                                  start_headers=start_headers)
        _write_json(target / 'identity.json', {
            'username': username or (stored or {}).get('username', ''),
            'android_id': identity.android_id,
            'guid': identity.guid,
            'device_id': identity.device_id,
        })
        _write_json(target / 'device.json', profile.to_dict())
        return DeviceState(
            state_dir=target,
            guid=identity.guid,
            device_id=identity.device_id,
            hardware_hash=identity.hardware_hash.hex(),
            profile_kind=describe_profile_kind(profile),
        )

    def store_login(self, *, state_dir: Path, out: Path,
                    email: str = '', password: str = '',
                    two_factor=None) -> StoreSessionInfo:
        """商店登录：密码直连 Android native。"""
        profile = self._store_profile(Path(state_dir))
        if self.client_factory is not None:
            client = self.client_factory(profile, None)
        else:
            client = StoreClient(self._require_http(), profile=profile, sap=None,
                                 clock=self._now, user_agent=self.user_agent)
        if self.sap_opener is not None:
            client.sap = self.sap_opener(client, 'android')
        else:
            client.sap = self._sap(client, 'android')
        login_guid = getattr(profile, 'guid', '') or profile.store_id
        try:
            session = client.login(email, password, two_factor,
                                   guid=login_guid, platform='android')
        except TypeError:
            session = client.login(email, password, two_factor)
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


# ---- façade helpers ----
# Everything the runtime needs from the port lives behind this module, so the
# auth package has exactly one importer.


def load_profile(path: Path) -> DeviceProfile:
    """Load a ``DeviceProfile`` from a JSON state file, raising ``ConfigError`` if missing."""
    data = _read_json(Path(path))
    if data is None:
        raise ConfigError('missing device state: ' + str(path))
    return DeviceProfile.from_dict(data)


def require_store_profile(path: Path) -> DeviceProfile:
    """Load and validate that ``path`` holds a store-capable ``DeviceProfile``."""
    profile = load_profile(path)
    validate_store_profile(profile)
    return profile


def make_store_client(http, profile, *,
                      sap=None, clock=None, user_agent: str | None = None,
                      protocol: str = 'android_amp', bag_url: str | None = None):
    """Build a ``StoreClient`` from a ``DeviceProfile`` or session-backed profile."""
    if profile is None:
        raise ConfigError('store client needs a device profile')
    resolved_bag = bag_url or STORE_BAG_URL
    if getattr(profile, 'state', None) is not None:
        return StoreClient(http, profile=profile, sap=sap, clock=clock,
                           user_agent=user_agent or DEFAULT_AGENT,
                           protocol=protocol, bag_url=resolved_bag)
    # A reference-session profile: the device proofs live in the session file.
    return StoreClient(http, guid=profile.store_id,
                       machine_id_header=profile.machine_id_header(),
                       otp_header=profile.otp_header, sap=sap, clock=clock,
                       user_agent=user_agent or DEFAULT_AGENT,
                       protocol=protocol, bag_url=resolved_bag)


def open_sap(http, client, platform: str = 'android'):
    """Open an authenticated SAP signing session using the store bag and client headers."""
    bag = client.load_bag()
    headers = {
        key: value for key, value in client.base_headers().items()
        if key not in ('X-Apple-AMD', 'X-Apple-AMD-M', 'X-Apple-Store-Front')
    }
    return open_sap_session(http, bag, headers, platform=platform)


def load_store_session(path: Path):
    """Load a persisted ``StoreSession`` from ``path`` with default agent/storefront fallbacks."""
    data = session_mod.read_run_session_dict(
        path,
        default_agent=DEFAULT_AGENT,
        default_storefront=DEFAULT_STOREFRONT,
    )
    return StoreSession.from_dict(data)


def import_state_directory(directory, name: str = 'adi.pb',
                           storefront: str = '143441-1,29'):
    """Read a state directory written by the native client."""
    from ..auth.state_import import load_state_directory, profile_from
    identity, state = load_state_directory(Path(directory).expanduser(), name)
    return profile_from(identity, state, storefront), identity
