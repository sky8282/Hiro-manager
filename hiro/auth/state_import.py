"""导入参考实现写出的设备状态目录（identity.json + adi.pb）。"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .adi_state import StateBody
from .file_key import derive_file_key_digest
from .profile import DeviceProfile
from .state_file import (
    decode_bound_state_file,
    parse_state_body,
    parse_state_file,
    state_file_profile_hash,
)

STORE_PROFILE = 0xFFFFFFFFFFFFFFFF
IDENTITY_NAME = "identity.json"
STATE_NAME = "adi.pb"


@dataclass(frozen=True)
class StoreIdentity:
    """Parsed ``identity.json`` metadata from an external state directory."""

    version: int
    guid: str
    device_id: str
    hardware_hash: bytes
    platform: str = ""
    local_user_hash: str = ""
    routing_info: str = ""


SUPPORTED_VERSIONS = (1, 3, 4)


def derive_guid(seed: str) -> str:
    """Derive the 12 hex character store GUID when a document omits one."""
    return hashlib.sha1(("hiro:store-guid:v1:" + seed).encode("utf-8")).hexdigest()[:12].upper()


def parse_store_identity(document) -> StoreIdentity:
    """Parse the identity document of the reference store client."""
    if isinstance(document, (bytes, bytearray, str)):
        document = json.loads(document.decode("utf-8") if isinstance(document, (bytes, bytearray)) else document)
    if not isinstance(document, dict):
        raise ValueError("store identity must be a JSON object")
    version = document.get("version")
    if not isinstance(version, int) or version not in SUPPORTED_VERSIONS:
        raise ValueError("unsupported store identity version")
    device_id = document.get("device_id")
    if not isinstance(device_id, str) or len(device_id) != 36:
        raise ValueError("store identity device_id must be a UUID string")
    raw = document.get("hardware_hash")
    if not isinstance(raw, str):
        raise ValueError("store identity lacks hardware_hash")
    hardware = bytes.fromhex(raw)
    if len(hardware) != 20:
        raise ValueError("store identity hardware_hash must be 20 bytes")
    guid = document.get("guid")
    if guid is None:
        # Versions 3 and 4 (macOS and Android provisioning) carry no GUID;
        # the value only names a device locally, so derive a stable one.
        guid = derive_guid(device_id)
    elif not isinstance(guid, str) or len(guid) != 12:
        raise ValueError("store identity guid must be 12 hex characters")
    bytes.fromhex(guid)
    platform = document.get("platform")
    local_user_hash = document.get("local_user_hash")
    routing_info = document.get("routing_info")
    return StoreIdentity(version=version, guid=guid.upper(), device_id=device_id,
                         hardware_hash=hardware,
                         platform=platform if isinstance(platform, str) else "",
                         local_user_hash=local_user_hash if isinstance(local_user_hash, str) else "",
                         routing_info=routing_info if isinstance(routing_info, str) else "")


def load_state_directory(directory, name: str = STATE_NAME, *,
                        require_store: bool = False) -> tuple[StoreIdentity, StateBody]:
    """Read identity.json and the bound state file beside it."""
    root = Path(directory)
    identity = parse_store_identity((root / IDENTITY_NAME).read_bytes())
    data = (root / name).read_bytes()
    envelope = parse_state_file(data)
    digest = derive_file_key_digest(identity.hardware_hash, envelope.prefix, state_file_profile_hash(name))
    body = decode_bound_state_file(digest, data)
    state = parse_state_body(body)
    state.validate()
    if require_store and state.profile != STORE_PROFILE:
        raise ValueError("state file is not a store profile")
    return identity, state

def profile_from(identity: StoreIdentity, state: StateBody, storefront: str) -> DeviceProfile:
    """Construct a ``DeviceProfile`` combining ``identity``, ``state``, and ``storefront``."""
    platform_name = identity.platform or (
        "store" if state.profile == STORE_PROFILE else "grandslam")
    return DeviceProfile(android_id="", guid=identity.guid, state=state, storefront=storefront,
                         store_guid=identity.guid, device_id=identity.device_id,
                         local_user_hash=identity.local_user_hash,
                         routing_info=identity.routing_info,
                         platform_name=platform_name)
