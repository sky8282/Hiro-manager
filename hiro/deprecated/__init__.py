"""Archived deprecated modules no longer exposed by the active Hiro CLI/runtime."""

from __future__ import annotations

from .gsa import (
    SMS,
    TRUSTED_DEVICE,
    GrandSlamClient,
    GrandSlamError,
    LoginResult,
    VerificationOptions,
)
from .login_flow import build_store_call, extract_credentials
from .pet_login import (
    AccountSession,
    MACOS_BAG_URL,
    MACOS_USER_AGENT,
    PET_CLIENT_APPLICATION,
    build_identity_headers,
    gsa_account_login,
    login_with_pet,
    pet_store_login,
    resolve_store_platform,
)
from .srp import SrpClient

__all__ = [
    'AccountSession',
    'GrandSlamClient',
    'GrandSlamError',
    'LoginResult',
    'MACOS_BAG_URL',
    'MACOS_USER_AGENT',
    'PET_CLIENT_APPLICATION',
    'SMS',
    'SrpClient',
    'TRUSTED_DEVICE',
    'VerificationOptions',
    'build_identity_headers',
    'build_store_call',
    'extract_credentials',
    'gsa_account_login',
    'login_with_pet',
    'pet_store_login',
    'resolve_store_platform',
]
