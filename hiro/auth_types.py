"""Shared data structures and backend protocol for authentication and sessions."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class DeviceState:
    """What provisioning leaves on disk, whoever produced it."""

    state_dir: Path
    guid: str
    device_id: str
    hardware_hash: str
    profile_kind: str

    def to_dict(self) -> dict:
        """Serialize the provisioned device state into a JSON-compatible dictionary."""
        return {
            'state_dir': str(self.state_dir),
            'guid': self.guid,
            'device_id': self.device_id,
            'hardware_hash': self.hardware_hash,
            'profile_kind': self.profile_kind,
        }


@dataclass(frozen=True)
class StoreSessionInfo:
    """Second leg: what the media pipeline needs."""

    dsid: str
    password_token: str = ''
    storefront: str = ''
    cookies: dict = field(default_factory=dict)
    user_agent: str = ''
    raw: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Serialize store session credentials and headers into a dictionary."""
        return {
            'dsid': self.dsid,
            'passwordToken': self.password_token,
            'storefront': self.storefront,
            'cookies': self.cookies,
            'userAgent': self.user_agent,
        }


@dataclass(frozen=True)
class SessionProfile:
    """A store-session view for backends whose session carries the device proofs."""

    guid: str
    machine_id: str
    storefront: str = ''
    user_agent: str = ''

    @property
    def store_id(self) -> str:
        """Return the uppercase GUID used as the store device identifier."""
        return self.guid.upper()

    def machine_id_header(self) -> str:
        """Return the ``X-...-AMD-M`` header value carried by the session."""
        return self.machine_id

    def otp_header(self, _now=None) -> str:
        """Return an empty OTP header string for reference-session profiles."""
        return ''

    def client_environment(self):
        """Return the ``(user_agent, "", "")`` client environment tuple."""
        return self.user_agent, '', ''


@runtime_checkable
class AuthBackend(Protocol):
    """Credential acquisition only. Request signing is not part of this surface."""

    name: str

    def availability(self) -> tuple[bool, tuple[str, ...]]:
        """(usable, missing pieces). Never raises."""

    def provision(self, state_dir: Path, *, device: str = 'mac',
                  username: str = '') -> DeviceState:
        """Create a device state directory and describe what was written."""

    def store_login(self, *, state_dir: Path, out: Path,
                    email: str = '', password: str = '',
                    two_factor=None) -> StoreSessionInfo:
        """Direct store password login; two_factor is a callable taking no arguments, or None."""