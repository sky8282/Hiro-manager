"""Local device identity and remote account device slot management."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import plistlib
import re
import shutil
import tempfile
from typing import Any
from urllib.parse import quote, urlparse, urlunparse

from .backends.port import (
    DEFAULT_STOREFRONT,
    DeviceProfile,
    describe_profile_kind,
    import_state_directory,
)
from .errors import ConfigError, NetError, service_error_hint
from .identity import (
    DEVICE_ID_LEN,
    GUID_LEN,
    STORE_GUID_LEN,
    android_id_from_username,
    device_id_from_android_id,
    f4_from_android_id,
    hardware_hash_from_android_id,
)

DEVICE_FILE = "device.json"
IDENTITY_NAME = "identity.json"
STATE_NAME = "adi.pb"
STORE_IDENTITY_FILE = "store-identity.json"
SESSION_FILES = frozenset({"account.json", "store.json"})
REMOVED_MARKER = ".removed-"
SUPPORTED_IDENTITY_VERSIONS = (1, 3, 4)
SUPPORTED_ADI_VERSIONS = (1, 3)
PROFILE_STORE = 0xFFFFFFFFFFFFFFFF
PROFILE_GRANDSLAM = 0xFFFFFFFFFFFFFFFE

_HEX12_RE = re.compile(r"^[0-9a-fA-F]{12}$")
_HEX16_LOWER_RE = re.compile(r"^[0-9a-f]{16}$")
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_UUID36_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_ADI_FILE_RE = re.compile(r"^adi(?:-[0-9a-fA-F]{8})?\.pb$")


def is_adi_state_filename(name: str) -> bool:
    """Return whether *name* matches an ADI state filename (`adi.pb` or `adi-<hex>.pb`)."""
    return bool(_ADI_FILE_RE.match(name))


def is_identity_root_filename(name: str) -> bool:
    """Return whether *name* is a known device identity or ADI state filename."""
    return name in (DEVICE_FILE, IDENTITY_NAME, STORE_IDENTITY_FILE) or is_adi_state_filename(name)


def classify_guid_shape(value: str | None) -> str:
    """Classify a GUID or device identifier string by length and format."""
    if not value:
        return "absent"
    if len(value) == GUID_LEN and value.count(".") == 5:
        return "wrapper-111"
    if len(value) == STORE_GUID_LEN and _HEX12_RE.match(value):
        return "store-12hex"
    if len(value) == DEVICE_ID_LEN and _UUID36_RE.match(value):
        return "device-id-36"
    return f"unknown(len={len(value)})"


def _mask_identifier(value: str | None) -> str:
    if not value:
        return ""
    if len(value) <= 8:
        return value[:2] + "..." + value[-2:] if len(value) > 4 else "***"
    if len(value) <= 16:
        return value[:4] + "..." + value[-4:]
    return value[:6] + "..." + value[-4:]


def _sha256_prefix(path: Path, length: int = 8) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()[:length]


def _file_role(name: str) -> str:
    if is_identity_root_filename(name):
        return "identity-root"
    if name in SESSION_FILES:
        return "session"
    return "other"


def _read_json_dict(path: Path) -> tuple[dict | None, str | None]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"cannot read {path.name}: {exc}"
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        return None, f"invalid JSON in {path.name}: {exc}"
    if not isinstance(parsed, dict):
        return None, f"{path.name} must contain a JSON object"
    return parsed, None


def _find_adi_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(
        (p for p in directory.iterdir() if p.is_file() and is_adi_state_filename(p.name)),
        key=lambda p: p.name,
    )


def _is_reference_identity_dict(data: dict) -> bool:
    return "version" in data or "hardware_hash" in data


def _is_hiro_identity_dict(data: dict) -> bool:
    return any(k in data for k in ("username", "android_id")) and not _is_reference_identity_dict(data)


def _profile_kind(profile_value: int | None) -> str:
    if profile_value == PROFILE_STORE:
        return "store"
    if profile_value == PROFILE_GRANDSLAM:
        return "grandslam"
    if profile_value is None:
        return "unknown"
    return hex(profile_value)


def _derive_store_guid(device_id: str) -> str:
    return hashlib.sha1(("hiro:store-guid:v1:" + device_id).encode("utf-8")).hexdigest()[:12].upper()


def _parse_reference_identity_fields(data: dict) -> dict:
    version = data.get("version")
    if not isinstance(version, int) or version not in SUPPORTED_IDENTITY_VERSIONS:
        raise ValueError("unsupported store identity version")
    device_id = data.get("device_id")
    if not isinstance(device_id, str) or len(device_id) != DEVICE_ID_LEN:
        raise ValueError("store identity device_id must be a UUID string")
    raw_hw = data.get("hardware_hash")
    if not isinstance(raw_hw, str):
        raise ValueError("store identity lacks hardware_hash")
    hw = bytes.fromhex(raw_hw)
    if len(hw) != 20:
        raise ValueError("store identity hardware_hash must be 20 bytes")
    guid = data.get("guid")
    if guid is None:
        guid = _derive_store_guid(device_id)
    elif not isinstance(guid, str) or not _HEX12_RE.match(guid):
        raise ValueError("store identity guid must be 12 hex characters")
    return {
        "version": version,
        "device_id": device_id,
        "guid": guid.upper(),
        "hardware_hash": hw,
    }


def _parse_adi_envelope(data: bytes) -> dict:
    """Validate ADI state file framing: version (1 or 3), length, prefix boundary, and 16B block alignment."""
    minimum = 8 + 16 + 16 + 20
    if len(data) < minimum:
        raise ValueError("truncated ADI state file")
    version = int.from_bytes(data[0:4], "big")
    if version not in SUPPORTED_ADI_VERSIONS:
        raise ValueError("unsupported ADI state file version")
    prefix_size = int.from_bytes(data[4:8], "big")
    if prefix_size > len(data) - minimum:
        raise ValueError("ADI state prefix exceeds the file boundary")
    ciphertext_offset = 8 + prefix_size + 16
    tag_offset = len(data) - 20
    ciphertext_size = tag_offset - ciphertext_offset
    if ciphertext_size <= 0 or ciphertext_size % 16 != 0:
        raise ValueError("ADI ciphertext is not a complete sequence of blocks")
    return {
        "version": version,
        "prefix_len": prefix_size,
        "ciphertext_len": ciphertext_size,
        "total_len": len(data),
    }


def _authenticate_adi_via_port(
    adi_path: Path,
    *,
    hardware_hash: bytes,
    device_id: str,
    guid: str | None,
    native_dir: Path | None = None,
):
    """Delegate ADI tag verification (data[4:-20]) and decryption through backends.port."""
    if native_dir is not None:
        profile, _identity = import_state_directory(native_dir, adi_path.name)
        return profile.state
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        effective_dev = device_id if _UUID36_RE.match(device_id or "") else "00000000-0000-0000-0000-000000000000"
        effective_guid = guid.upper() if guid and _HEX12_RE.match(guid) else _derive_store_guid(effective_dev)
        (staging / IDENTITY_NAME).write_text(
            json.dumps(
                {
                    "version": 1,
                    "guid": effective_guid,
                    "device_id": effective_dev,
                    "hardware_hash": hardware_hash.hex(),
                }
            ),
            encoding="utf-8",
        )
        shutil.copy2(adi_path, staging / adi_path.name)
        profile, _identity = import_state_directory(staging, adi_path.name)
        return profile.state


def is_device_directory(path: Path) -> bool:
    """Return whether *path* is an existing directory containing device identity or ADI state files."""
    if not path.is_dir():
        return False
    if (path / DEVICE_FILE).is_file() or (path / IDENTITY_NAME).is_file() or (path / STORE_IDENTITY_FILE).is_file():
        return True
    return bool(_find_adi_files(path))


def detect_directory_layout(directory: Path) -> str:
    """Detect whether *directory* uses `hiro`, `reference`, `hybrid`, or `unknown` layout."""
    has_device = (directory / DEVICE_FILE).is_file()
    has_adi = bool(_find_adi_files(directory))
    has_ref_identity = False
    ident_path = directory / IDENTITY_NAME
    if ident_path.is_file():
        ident_data, err = _read_json_dict(ident_path)
        if err is None and ident_data is not None:
            has_ref_identity = _is_reference_identity_dict(ident_data)
    if has_device and (has_adi or has_ref_identity):
        return "hybrid"
    if has_device:
        return "hiro"
    if has_adi or has_ref_identity:
        return "reference"
    if ident_path.is_file() or (directory / STORE_IDENTITY_FILE).is_file():
        return "hiro"
    return "unknown"


def show_device(device_dir: Path | str) -> dict:
    """Return a sanitized summary of a device state directory without exposing secret plaintext."""
    target = Path(device_dir).expanduser()
    if not target.exists():
        raise ConfigError(f"device directory does not exist: {device_dir}")
    if not target.is_dir():
        raise ConfigError(f"device path is not a directory: {device_dir}")

    layout = detect_directory_layout(target)
    files_info: list[dict] = []
    adi_files: list[str] = []
    session_files: list[str] = []

    for entry in sorted(target.iterdir(), key=lambda p: p.name):
        if not entry.is_file():
            continue
        role = _file_role(entry.name)
        if is_adi_state_filename(entry.name):
            adi_files.append(entry.name)
        if entry.name in SESSION_FILES:
            session_files.append(entry.name)
        files_info.append({
            "name": entry.name,
            "size": entry.stat().st_size,
            "sha256_prefix": _sha256_prefix(entry),
            "role": role,
        })

    android_id = ""
    guid = ""
    store_guid = ""
    device_id = ""
    storefront = ""
    platform = ""
    profile_kind = "unknown"
    has_state_body = False
    has_hardware_hash = False
    has_username = False
    parse_warnings: list[str] = []

    device_path = target / DEVICE_FILE
    if device_path.is_file():
        dev_data, err = _read_json_dict(device_path)
        if err is not None:
            parse_warnings.append(err)
        elif dev_data is not None:
            android_id = str(dev_data.get("android_id") or "")
            guid = str(dev_data.get("guid") or "")
            store_guid = str(dev_data.get("store_guid") or "")
            device_id = str(dev_data.get("device_id") or "")
            storefront = str(dev_data.get("storefront") or "")
            platform = str(dev_data.get("platform_name") or "")
            try:
                profile = DeviceProfile.from_dict(dev_data)
                has_state_body = True
                profile_kind = describe_profile_kind(profile)
                if not store_guid:
                    try:
                        store_guid = profile.store_id
                    except ValueError:
                        pass
                if not device_id:
                    try:
                        device_id = profile.store_device_id
                    except ValueError:
                        pass
            except (KeyError, TypeError, ValueError) as exc:
                parse_warnings.append(f"device.json profile invalid: {exc}")

    ident_path = target / IDENTITY_NAME
    if ident_path.is_file():
        ident_data, err = _read_json_dict(ident_path)
        if err is not None:
            parse_warnings.append(err)
        elif ident_data is not None:
            if ident_data.get("hardware_hash"):
                has_hardware_hash = True
            if ident_data.get("username"):
                has_username = True
            if not android_id and isinstance(ident_data.get("android_id"), str):
                android_id = ident_data["android_id"]
            if not device_id and isinstance(ident_data.get("device_id"), str):
                device_id = ident_data["device_id"]
            if not platform and isinstance(ident_data.get("platform"), str):
                platform = ident_data["platform"]
            raw_guid = ident_data.get("guid")
            if isinstance(raw_guid, str) and raw_guid:
                if not guid:
                    guid = raw_guid
                if not store_guid and len(raw_guid) == STORE_GUID_LEN:
                    store_guid = raw_guid.upper()

    store_ident_path = target / STORE_IDENTITY_FILE
    if store_ident_path.is_file():
        si_data, err = _read_json_dict(store_ident_path)
        if err is not None:
            parse_warnings.append(err)
        elif si_data is not None:
            if si_data.get("hardware_hash"):
                has_hardware_hash = True
            if not store_guid and isinstance(si_data.get("guid"), str):
                store_guid = si_data["guid"].upper()
            if not device_id and isinstance(si_data.get("device_id"), str):
                device_id = si_data["device_id"]

    if not store_guid and len(guid) == STORE_GUID_LEN and _HEX12_RE.match(guid):
        store_guid = guid.upper()

    return {
        "state_dir": str(device_dir),
        "layout": layout,
        "platform": platform,
        "profile_kind": profile_kind,
        "storefront": storefront,
        "android_id": android_id,
        "guids": {
            "guid_shape": classify_guid_shape(guid),
            "guid_length": len(guid),
            "guid_preview": _mask_identifier(guid),
            "store_guid_shape": classify_guid_shape(store_guid),
            "store_guid_preview": _mask_identifier(store_guid),
            "device_id_shape": classify_guid_shape(device_id),
            "device_id_preview": _mask_identifier(device_id),
        },
        "has_state_body": has_state_body,
        "has_hardware_hash": has_hardware_hash,
        "has_username": has_username,
        "adi_files": adi_files,
        "session_files": session_files,
        "files": files_info,
        "warnings": parse_warnings,
    }


def list_devices(state_root: Path | str) -> list[dict]:
    """Scan state_root for device state directories (skipping .removed-* backups)."""
    root = Path(state_root).expanduser()
    if not root.exists():
        return []
    if not root.is_dir():
        raise ConfigError(f"state root is not a directory: {state_root}")

    candidates: list[tuple[str, Path]] = []
    if is_device_directory(root):
        candidates.append((root.name or ".", root))

    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if not entry.is_dir():
            continue
        if REMOVED_MARKER in entry.name:
            continue
        if is_device_directory(entry):
            candidates.append((entry.name, entry))

    results: list[dict] = []
    for name, path in candidates:
        summary = show_device(path)
        guids = summary["guids"]
        results.append({
            "name": name,
            "path": str(path),
            "layout": summary["layout"],
            "platform": summary["platform"],
            "profile_kind": summary["profile_kind"],
            "storefront": summary["storefront"],
            "android_id": summary["android_id"],
            "guid_shape": guids["guid_shape"],
            "store_guid_shape": guids["store_guid_shape"],
            "device_id_shape": guids["device_id_shape"],
            "has_adi_pb": bool(summary["adi_files"]),
            "files_count": len(summary["files"]),
        })
    return results


def verify_device(device_dir: Path | str, *, adi_name: str | None = None) -> dict:
    """Verify device directory integrity: adi.pb tag/length/version + device.json & identity.json consistency."""
    target = Path(device_dir).expanduser()
    checks: list[dict] = []
    errors: list[str] = []
    warnings: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            errors.append(f"{name}: {detail}")

    if not target.exists() or not target.is_dir():
        record("directory", False, f"not an existing directory: {device_dir}")
        return {
            "ok": False,
            "state_dir": str(device_dir),
            "layout": "unknown",
            "checks": checks,
            "errors": errors,
            "warnings": warnings,
        }

    layout = detect_directory_layout(target)
    if not is_device_directory(target):
        record("directory", False, "no device identity files found")
        return {
            "ok": False,
            "state_dir": str(device_dir),
            "layout": layout,
            "checks": checks,
            "errors": errors,
            "warnings": warnings,
        }

    profile: DeviceProfile | None = None
    ref_identity: dict | None = None
    hiro_identity: dict | None = None
    store_identity_data: dict | None = None
    hardware_hash_bytes: bytes | None = None
    hardware_hash_source = ""

    # 1. Verify device.json if present
    device_path = target / DEVICE_FILE
    if device_path.is_file():
        dev_data, err = _read_json_dict(device_path)
        if err is not None or dev_data is None:
            record("device.json", False, err or "unreadable")
        else:
            try:
                profile = DeviceProfile.from_dict(dev_data)
                record(
                    "device.json",
                    True,
                    f"valid {_profile_kind(profile.state.profile)} profile (platform={profile.platform_name})",
                )
            except (KeyError, TypeError, ValueError) as exc:
                record("device.json", False, f"invalid DeviceProfile/StateBody: {exc}")

            if profile is not None:
                if profile.android_id and not _HEX16_LOWER_RE.match(profile.android_id):
                    record("device.android_id", False, "android_id must be 16 lowercase hex characters")
                if profile.store_guid and not _HEX12_RE.match(profile.store_guid):
                    record("device.store_guid", False, "store_guid must be 12 hex characters")
                if profile.device_id and not _UUID36_RE.match(profile.device_id):
                    record("device.device_id", False, "device_id must be a 36-character UUID")
                if (
                    profile.android_id
                    and classify_guid_shape(profile.guid) == "wrapper-111"
                    and profile.guid.split(".")[3] != f4_from_android_id(profile.android_id)
                ):
                    record("device.guid_f4", False, "wrapper GUID segment 4 does not match android_id")

    # 2. Verify identity.json if present
    ident_path = target / IDENTITY_NAME
    if ident_path.is_file():
        ident_data, err = _read_json_dict(ident_path)
        if err is not None or ident_data is None:
            record("identity.json", False, err or "unreadable")
        elif _is_reference_identity_dict(ident_data):
            try:
                ref_identity = _parse_reference_identity_fields(ident_data)
                hardware_hash_bytes = ref_identity["hardware_hash"]
                hardware_hash_source = IDENTITY_NAME
                record(
                    "identity.json",
                    True,
                    f"valid reference identity (version={ref_identity['version']})",
                )
            except ValueError as exc:
                record("identity.json", False, f"invalid reference identity: {exc}")
        elif _is_hiro_identity_dict(ident_data):
            hiro_identity = ident_data
            aid = ident_data.get("android_id")
            iguid = ident_data.get("guid")
            idev = ident_data.get("device_id")
            uname = ident_data.get("username")
            sub_errors: list[str] = []
            if not isinstance(aid, str) or not _HEX16_LOWER_RE.match(aid):
                sub_errors.append("android_id must be 16 lowercase hex characters")
            if not isinstance(iguid, str) or classify_guid_shape(iguid) not in ("wrapper-111", "store-12hex"):
                sub_errors.append("guid has unexpected shape")
            if idev is not None and (not isinstance(idev, str) or not _UUID36_RE.match(idev)):
                sub_errors.append("device_id must be a 36-character UUID")
            if isinstance(aid, str) and _HEX16_LOWER_RE.match(aid):
                if isinstance(uname, str) and uname and android_id_from_username(uname) != aid:
                    sub_errors.append("username does not derive android_id")
                if isinstance(idev, str) and idev and idev.lower() != device_id_from_android_id(aid).lower():
                    sub_errors.append("device_id does not match android_id derivation")
                if isinstance(iguid, str) and classify_guid_shape(iguid) == "wrapper-111":
                    if iguid.split(".")[3] != f4_from_android_id(aid):
                        sub_errors.append("wrapper guid f4 does not match android_id")
            if sub_errors:
                record("identity.json", False, "; ".join(sub_errors))
            else:
                record("identity.json", True, "valid Hiro identity")
        else:
            record("identity.json", False, "unrecognized identity.json schema")

    # 3. Verify store-identity.json if present
    si_path = target / STORE_IDENTITY_FILE
    if si_path.is_file():
        si_data, err = _read_json_dict(si_path)
        if err is not None or si_data is None:
            record("store-identity.json", False, err or "unreadable")
        else:
            store_identity_data = si_data
            si_errors: list[str] = []
            sguid = si_data.get("guid")
            sdev = si_data.get("device_id")
            shw = si_data.get("hardware_hash")
            if not isinstance(sguid, str) or not _HEX12_RE.match(sguid):
                si_errors.append("guid must be 12 hex characters")
            if not isinstance(sdev, str) or not _UUID36_RE.match(sdev):
                si_errors.append("device_id must be a 36-character UUID")
            if not isinstance(shw, str) or not _HEX40_RE.match(shw):
                si_errors.append("hardware_hash must be 20 bytes (40 hex characters)")
            elif hardware_hash_bytes is None:
                hardware_hash_bytes = bytes.fromhex(shw)
                hardware_hash_source = STORE_IDENTITY_FILE
            if si_errors:
                record("store-identity.json", False, "; ".join(si_errors))
            else:
                record("store-identity.json", True, "valid store-identity metadata")

    # 4. Cross-file consistency between device.json and identity files
    if profile is not None and hiro_identity is not None:
        mismatches: list[str] = []
        if hiro_identity.get("android_id") and profile.android_id != hiro_identity.get("android_id"):
            mismatches.append("android_id mismatch")
        if hiro_identity.get("guid") and profile.guid != hiro_identity.get("guid"):
            mismatches.append("guid mismatch")
        if hiro_identity.get("device_id") and profile.device_id and (
            profile.device_id.lower() != str(hiro_identity.get("device_id")).lower()
        ):
            mismatches.append("device_id mismatch")
        record(
            "consistency.hiro_identity",
            not mismatches,
            "matches device.json" if not mismatches else "; ".join(mismatches),
        )

    if profile is not None and ref_identity is not None:
        mismatches = []
        if profile.device_id and profile.device_id.lower() != ref_identity["device_id"].lower():
            mismatches.append("device_id mismatch")
        try:
            if profile.store_id.upper() != ref_identity["guid"].upper():
                mismatches.append("store_guid mismatch")
        except ValueError:
            mismatches.append("device.json cannot resolve store_id")
        record(
            "consistency.reference_identity",
            not mismatches,
            "matches device.json" if not mismatches else "; ".join(mismatches),
        )

    if profile is not None and store_identity_data is not None:
        mismatches = []
        sdev = store_identity_data.get("device_id")
        sguid = store_identity_data.get("guid")
        if isinstance(sdev, str) and profile.device_id and profile.device_id.lower() != sdev.lower():
            mismatches.append("device_id mismatch")
        if isinstance(sguid, str):
            try:
                if profile.store_id.upper() != sguid.upper():
                    mismatches.append("store_guid mismatch")
            except ValueError:
                mismatches.append("device.json cannot resolve store_id")
        record(
            "consistency.store_identity",
            not mismatches,
            "matches device.json" if not mismatches else "; ".join(mismatches),
        )

    # 5. Verify adi.pb / adi-XXXXXXXX.pb envelope, tag, decryption, and state body
    adi_paths: list[Path] = []
    if adi_name is not None:
        explicit = target / adi_name
        if not explicit.is_file():
            record(f"adi:{adi_name}", False, "specified ADI state file not found")
        else:
            adi_paths.append(explicit)
    else:
        adi_paths = _find_adi_files(target)

    for adi_path in adi_paths:
        check_prefix = f"adi:{adi_path.name}"
        if not is_adi_state_filename(adi_path.name):
            record(f"{check_prefix}.name", False, "invalid ADI state-file name")
            continue

        try:
            raw = adi_path.read_bytes()
        except OSError as exc:
            record(f"{check_prefix}.read", False, str(exc))
            continue

        try:
            env = _parse_adi_envelope(raw)
            record(
                f"{check_prefix}.envelope",
                True,
                f"version={env['version']}, prefix={env['prefix_len']}B, ciphertext={env['ciphertext_len']}B, total={env['total_len']}B",
            )
        except ValueError as exc:
            record(f"{check_prefix}.envelope", False, str(exc))
            continue

        hw_candidate = hardware_hash_bytes
        hw_src = hardware_hash_source
        if hw_candidate is None and profile is not None and profile.android_id:
            hw_candidate = hardware_hash_from_android_id(profile.android_id)
            hw_src = "derived(android_id)"
        elif hw_candidate is None and hiro_identity is not None and isinstance(hiro_identity.get("android_id"), str):
            aid = hiro_identity["android_id"]
            if _HEX16_LOWER_RE.match(aid):
                hw_candidate = hardware_hash_from_android_id(aid)
                hw_src = "derived(identity.android_id)"

        if hw_candidate is None:
            record(f"{check_prefix}.tag", False, "missing hardware_hash (identity.json/store-identity.json) to authenticate adi state file")
            continue

        try:
            if ref_identity is not None:
                decoded_state = _authenticate_adi_via_port(
                    adi_path,
                    hardware_hash=hw_candidate,
                    device_id=ref_identity["device_id"],
                    guid=ref_identity["guid"],
                    native_dir=target,
                )
            else:
                dev_id_hint = (store_identity_data or {}).get("device_id") or (profile.device_id if profile else "")
                guid_hint = (store_identity_data or {}).get("guid") or (profile.store_guid if profile else "")
                decoded_state = _authenticate_adi_via_port(
                    adi_path,
                    hardware_hash=hw_candidate,
                    device_id=str(dev_id_hint),
                    guid=str(guid_hint) if guid_hint else None,
                )
            record(f"{check_prefix}.tag", True, f"tag verified (key source={hw_src})")
            record(
                f"{check_prefix}.body",
                True,
                f"decoded {_profile_kind(decoded_state.profile)} state body (secondary={len(decoded_state.secondary)}B)",
            )
        except ValueError as exc:
            msg = str(exc)
            if "authentication" in msg.lower():
                record(f"{check_prefix}.tag", False, f"ADI authentication tag mismatch (key source={hw_src}): {msg}")
            else:
                record(f"{check_prefix}.body", False, f"state body decode/validation failed: {msg}")
            continue

        if profile is not None:
            same_state = profile.state == decoded_state
            record(
                f"{check_prefix}.consistency",
                same_state,
                "state body matches device.json" if same_state else "decoded adi state differs from device.json",
            )

    # Minimum sufficiency check: must have either device.json or (reference identity + adi file)
    if not device_path.is_file() and not (ref_identity is not None and adi_paths):
        record(
            "sufficiency",
            False,
            "incomplete device directory: requires device.json or both reference identity.json and adi*.pb",
        )

    return {
        "ok": len(errors) == 0 and len(checks) > 0,
        "state_dir": str(device_dir),
        "layout": layout,
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
    }


def export_device(
    source_dir: Path | str,
    dest_dir: Path | str,
    *,
    include_sessions: bool = False,
    overwrite: bool = False,
) -> dict:
    """Export device identity root files from source_dir into dest_dir."""
    src = Path(source_dir).expanduser()
    dst = Path(dest_dir).expanduser()

    verification = verify_device(src)
    if not verification["ok"]:
        raise ConfigError("cannot export invalid device directory: " + "; ".join(verification["errors"]))

    src_resolved = src.resolve()
    dst_resolved = dst.resolve()
    if dst_resolved == src_resolved or src_resolved in dst_resolved.parents:
        raise ConfigError("export destination must not be inside or equal to the source directory")

    if dst.exists():
        if not dst.is_dir():
            raise ConfigError(f"export destination exists and is not a directory: {dest_dir}")
        if any(dst.iterdir()) and not overwrite:
            raise ConfigError(f"export destination is not empty (pass overwrite=True / --overwrite): {dest_dir}")

    dst.mkdir(parents=True, exist_ok=True)

    copied: list[dict] = []
    for entry in sorted(src.iterdir(), key=lambda p: p.name):
        if not entry.is_file():
            continue
        if is_identity_root_filename(entry.name) or (include_sessions and entry.name in SESSION_FILES):
            target_file = dst / entry.name
            shutil.copy2(entry, target_file)
            copied.append({
                "name": entry.name,
                "size": target_file.stat().st_size,
                "sha256_prefix": _sha256_prefix(target_file),
                "role": _file_role(entry.name),
            })

    if not copied:
        raise ConfigError("source directory contains no exportable device files")

    post_check = verify_device(dst)
    if not post_check["ok"]:
        raise ConfigError("exported device failed verification: " + "; ".join(post_check["errors"]))

    return {
        "source_dir": str(source_dir),
        "dest_dir": str(dest_dir),
        "include_sessions": include_sessions,
        "files": copied,
        "verified": True,
    }


def import_device_dir(
    source_dir: Path | str,
    target_state_dir: Path | str,
    *,
    adi_name: str = STATE_NAME,
    storefront: str | None = None,
    overwrite: bool = False,
) -> dict:
    """Import either a reference ADI directory or a Hiro device/export directory without modifying the source."""
    src = Path(source_dir).expanduser()
    dst = Path(target_state_dir).expanduser()

    if not src.exists() or not src.is_dir():
        raise ConfigError(f"source device directory does not exist: {source_dir}")

    src_resolved = src.resolve()
    dst_resolved = dst.resolve()
    if dst_resolved == src_resolved or src_resolved in dst_resolved.parents:
        raise ConfigError("target state directory must not be inside or equal to the source directory")

    if dst.exists():
        if not dst.is_dir():
            raise ConfigError(f"target state path is not a directory: {target_state_dir}")
        if not overwrite and (dst / DEVICE_FILE).exists():
            raise ConfigError(f"target state directory already contains device.json (use --overwrite): {target_state_dir}")

    has_device = (src / DEVICE_FILE).is_file()
    has_adi = (src / adi_name).is_file()
    ident_path = src / IDENTITY_NAME
    is_ref_source = False
    if ident_path.is_file() and has_adi:
        ident_data, err = _read_json_dict(ident_path)
        if err is None and ident_data is not None and _is_reference_identity_dict(ident_data):
            is_ref_source = True

    if not has_device and not is_ref_source:
        ver = verify_device(src, adi_name=adi_name if has_adi else None)
        raise ConfigError("cannot import state directory: " + "; ".join(ver["errors"] or ["unsupported layout"]))

    dst.mkdir(parents=True, exist_ok=True)

    if has_device:
        ver = verify_device(src)
        if not ver["ok"]:
            raise ConfigError("source device directory failed verification: " + "; ".join(ver["errors"]))
        dev_data, err = _read_json_dict(src / DEVICE_FILE)
        if err is not None or dev_data is None:
            raise ConfigError(err or "cannot read device.json")
        profile = DeviceProfile.from_dict(dev_data)
        if storefront is not None:
            dev_data = dict(dev_data)
            dev_data["storefront"] = storefront
            profile = DeviceProfile.from_dict(dev_data)
        (dst / DEVICE_FILE).write_text(json.dumps(profile.to_dict(), indent=2), encoding="utf-8")
        for entry in sorted(src.iterdir(), key=lambda p: p.name):
            if not entry.is_file() or entry.name == DEVICE_FILE:
                continue
            if is_identity_root_filename(entry.name):
                shutil.copy2(entry, dst / entry.name)
        source_layout = ver["layout"]
    else:
        try:
            effective_storefront = storefront or DEFAULT_STOREFRONT
            profile, identity = import_state_directory(src, adi_name, storefront=effective_storefront)
        except (OSError, ValueError) as exc:
            raise ConfigError(f"state directory rejected: {exc}") from exc
        (dst / DEVICE_FILE).write_text(json.dumps(profile.to_dict(), indent=2), encoding="utf-8")
        (dst / STORE_IDENTITY_FILE).write_text(
            json.dumps(
                {
                    "guid": identity.guid,
                    "device_id": identity.device_id,
                    "hardware_hash": identity.hardware_hash.hex(),
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        source_layout = "reference"

    post_ver = verify_device(dst)
    if not post_ver["ok"]:
        raise ConfigError("imported state failed verification: " + "; ".join(post_ver["errors"]))

    return {
        "state": str(target_state_dir),
        "source_layout": source_layout,
        "guid_shape": classify_guid_shape(profile.guid),
        "storefront": profile.storefront,
        "profile": hex(profile.state.profile),
        "verified": True,
    }


def remove_device(
    device_dir: Path | str,
    *,
    yes: bool = False,
    now: datetime | None = None,
) -> dict:
    """Remove a device directory after backing it up to <dir>.removed-<ts>. Requires yes=True."""
    if not yes:
        raise ConfigError("removing a device directory requires --yes confirmation")

    target = Path(device_dir).expanduser()
    if not target.exists():
        raise ConfigError(f"device directory does not exist: {device_dir}")
    if not target.is_dir():
        raise ConfigError(f"device path is not a directory: {device_dir}")
    if not is_device_directory(target):
        raise ConfigError(f"refusing to remove directory without device identity files: {device_dir}")

    moment = now or datetime.now(timezone.utc)
    stamp = moment.strftime("%Y%m%d_%H%M%S")
    resolved_target = target.resolve()
    base_backup = resolved_target.parent / f"{resolved_target.name}{REMOVED_MARKER}{stamp}"
    backup = base_backup
    suffix = 1
    while backup.exists():
        backup = resolved_target.parent / f"{resolved_target.name}{REMOVED_MARKER}{stamp}-{suffix}"
        suffix += 1

    src_files = [p for p in target.rglob("*") if p.is_file()]
    shutil.copytree(target, backup)
    backed_files = [p for p in backup.rglob("*") if p.is_file()]
    if len(backed_files) != len(src_files):
        raise ConfigError("backup verification failed: file count mismatch before deletion")

    shutil.rmtree(target)

    display_backup = target.parent / backup.name
    return {
        "removed": str(device_dir),
        "backup": str(display_backup),
        "files_backed_up": len(backed_files),
    }


# ---------------------------------------------------------------------------
# Remote account device slot administration (list / unbind, resolves 3058)
# ---------------------------------------------------------------------------

MANAGE_DEVICES_SLOT_INFO_PATH = "/account/v1/devices/manageDevicesSlotInfo"
REMOVE_DEVICE_SLOT_PATH = "/account/v1/devices/removeDeviceSlot/{guid}"
DEFAULT_BUY_HOST = "buy.itunes.apple.com"
MAX_DEVICE_SLOTS = 10
MIN_GUID_PREFIX_LEN = 6
REMOTE_SLOT_REAUTH_GUIDANCE = (
    "Remote device slot management requires fresh authentication and SAP signing (AuthDialogAdaptor / 5008). "
    "Next: run `hiro login` and retry immediately, or pass `--email` and `--password-file` "
    "(or enter the password interactively; credentials stay in memory only) for live direct sign-in."
)
_POD_BUY_HOST_RE = re.compile(r"^p\d+-buy\.itunes\.apple\.com$", re.I)
_GUID_UNSAFE_RE = re.compile(r"[\s/\\?#%]")


@dataclass(frozen=True)
class RemoteDeviceSlot:
    """A single device slot returned by manageDevicesSlotInfo."""

    guid: str
    device_name: str = ""
    product_name: str = ""
    register_date: str = ""
    unlink_disabled: bool = False
    days_remaining: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def removable(self) -> bool:
        """Return whether this remote device slot is eligible for unlinking."""
        return not self.unlink_disabled

    def to_dict(
        self,
        *,
        index: int | None = None,
        full_guid: bool = False,
        is_current_device: bool = False,
    ) -> dict[str, Any]:
        """Serialize the device slot metadata into a sanitized dictionary for display."""
        payload: dict[str, Any] = {}
        if index is not None:
            payload["index"] = index
        payload.update(
            {
                "product_name": self.product_name,
                "device_name": self.device_name,
                "register_date": self.register_date,
                "unlink_disabled": self.unlink_disabled,
                "removable": self.removable,
                "days_remaining": self.days_remaining,
                "guid_preview": _mask_identifier(self.guid),
                "guid_shape": classify_guid_shape(self.guid),
                "guid_length": len(self.guid),
                "is_current_device": is_current_device,
            }
        )
        if full_guid:
            payload["guid"] = self.guid
        return payload


def resolve_store_pod(session: Any) -> str | None:
    """Extract numeric pod id from StoreSession cookies or normalized session dict."""
    cookies_obj = getattr(session, "cookies", None)
    if cookies_obj is None and isinstance(session, dict):
        cookies_obj = session.get("cookies")
    items = getattr(cookies_obj, "cookies", None)
    if items is None:
        items = cookies_obj if isinstance(cookies_obj, (list, tuple)) else []
    for item in items:
        name = getattr(item, "name", None) if not isinstance(item, dict) else item.get("name")
        value = getattr(item, "value", None) if not isinstance(item, dict) else item.get("value")
        if str(name or "").strip().lower() in ("itspod", "pod"):
            text = str(value or "").strip()
            if text.isdigit():
                return text
    return None


def _apply_pod_to_buy_url(url: str, pod: str | None) -> str:
    """Route generic buy.itunes.apple.com URLs to p<pod>-buy when pod is known."""
    clean_pod = str(pod or "").strip()
    if not clean_pod or not clean_pod.isdigit():
        return url
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host == DEFAULT_BUY_HOST:
        netloc = f"p{clean_pod}-{DEFAULT_BUY_HOST}"
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        return urlunparse(parsed._replace(netloc=netloc))
    return url


def resolve_device_slot_urls(
    *,
    pod: str | None = None,
    bag: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Resolve (manageDevicesSlotInfo URL, removeDeviceSlot template URL)."""
    clean_pod = str(pod or "").strip()
    if clean_pod and not clean_pod.isdigit():
        raise ConfigError(f"invalid pod identifier: {pod!r}")
    bag_map = bag if isinstance(bag, dict) else {}

    default_host = f"p{clean_pod}-{DEFAULT_BUY_HOST}" if clean_pod else DEFAULT_BUY_HOST
    bag_remove = bag_map.get("removeDeviceSlot")
    bag_list = bag_map.get("manageDevicesSlotInfo")
    bag_summary = bag_map.get("accountSummary")

    derived_host = default_host
    for candidate in (bag_remove, bag_summary):
        if isinstance(candidate, str) and candidate.startswith("https://"):
            cand_host = (urlparse(candidate).hostname or "").lower()
            if _POD_BUY_HOST_RE.match(cand_host):
                derived_host = cand_host
                break
            if cand_host == DEFAULT_BUY_HOST and not clean_pod:
                derived_host = cand_host

    if isinstance(bag_list, str) and bag_list.startswith("https://"):
        list_url = _apply_pod_to_buy_url(bag_list, clean_pod)
    else:
        list_url = f"https://{derived_host}{MANAGE_DEVICES_SLOT_INFO_PATH}"

    if isinstance(bag_remove, str) and bag_remove.startswith("https://"):
        remove_template = _apply_pod_to_buy_url(bag_remove, clean_pod)
    else:
        remove_template = f"https://{derived_host}{REMOVE_DEVICE_SLOT_PATH}"

    return list_url, remove_template


def format_remove_slot_url(template: str, guid: str) -> str:
    """Safely substitute {guid} into the removeDeviceSlot endpoint template."""
    clean = str(guid or "").strip()
    if not clean:
        raise ConfigError("device slot guid must not be empty")
    if _GUID_UNSAFE_RE.search(clean):
        raise ConfigError("device slot guid contains invalid URL characters")
    encoded = quote(clean, safe=".")
    if "{guid}" in template:
        return template.replace("{guid}", encoded)
    return template.rstrip("/") + "/" + encoded


def _decode_remote_body(body: bytes | dict[str, Any] | None) -> Any:
    if isinstance(body, dict):
        return body
    raw = body or b""
    trimmed = raw.lstrip()
    if not trimmed:
        return {}
    if trimmed[:1] in (b"{", b"["):
        try:
            return json.loads(trimmed.decode("utf-8"))
        except ValueError:
            return None
    if trimmed[:1] == b"<":
        try:
            return plistlib.loads(raw)
        except Exception:
            return None
    return None


def _is_reauth_required(status: int, doc: Any) -> bool:
    if status == 401:
        return True
    if not isinstance(doc, dict):
        return False
    if str(doc.get("failureType") or "").strip() == "5008":
        return True
    if str(doc.get("errorMessageKey") or "").strip() == "MZCommerce.NoAuthorization":
        return True
    dialog = doc.get("dialog")
    if isinstance(dialog, dict):
        if str(dialog.get("explanationKey") or "").strip() == "AuthDialogAdaptor.AuthRequired_explanation":
            return True
        if str(dialog.get("kind") or "").strip().lower() == "authorization":
            return True
    metrics = doc.get("metrics")
    if isinstance(metrics, dict):
        if str(metrics.get("dialogId") or "").strip() == "MZFinance.AccountSummaryLoginRequired":
            return True
    return False


def _extract_remote_error(doc: Any) -> str:
    if not isinstance(doc, dict):
        return ""
    parts: list[str] = []
    failure = str(doc.get("failureType") or "").strip()
    raw_code = doc.get("errorCode")
    error_code = str(raw_code).strip() if raw_code is not None and not isinstance(raw_code, bool) else ""
    doc_status = doc.get("status")
    msg = (
        str(doc.get("customerMessage") or "").strip()
        or str(doc.get("errorMessage") or "").strip()
        or str(doc.get("message") or "").strip()
    )
    msg_key = str(doc.get("errorMessageKey") or "").strip()
    if failure:
        parts.append(f"failureType={failure}")
    if error_code and error_code != "0":
        parts.append(f"errorCode={error_code}")
    if isinstance(doc_status, int) and not isinstance(doc_status, bool) and doc_status != 0:
        parts.append(f"status={doc_status}")
    if msg_key:
        parts.append(f"key={msg_key}")
    if msg:
        parts.append(msg)
    dialog = doc.get("dialog")
    if isinstance(dialog, dict):
        dmsg = str(dialog.get("message") or "").strip()
        dexp = str(dialog.get("explanation") or "").strip()
        if dmsg and dmsg not in msg:
            parts.append(dmsg)
        if dexp:
            parts.append(dexp)
    hint = service_error_hint(error_code, failure, doc_status)
    summary = "; ".join(parts)
    if hint:
        summary = f"{summary} — {hint}" if summary else hint
    return summary


def parse_device_slots_response(
    status: int,
    body: bytes | dict[str, Any] | None,
    *,
    url: str = "",
) -> list[RemoteDeviceSlot]:
    """Parse a manageDevicesSlotInfo HTTP response into RemoteDeviceSlot items."""
    doc = _decode_remote_body(body)
    if _is_reauth_required(status, doc):
        raise NetError(
            f"Remote device slot query requires fresh authentication: {REMOTE_SLOT_REAUTH_GUIDANCE}",
            status=status,
        )
    if status != 200:
        detail = _extract_remote_error(doc)
        msg = f"Remote device slot query failed (HTTP {status})"
        if detail:
            msg += f": {detail}"
        raise NetError(msg, status=status)
    if not isinstance(doc, dict):
        raise NetError("Remote device slot response is not a valid JSON/plist object", status=status)
    err_detail = _extract_remote_error(doc)
    if err_detail and "devicesSlotInfo" not in doc:
        raise NetError(f"Remote device slot query was rejected: {err_detail}", status=status)
    raw_slots = doc.get("devicesSlotInfo")
    if not isinstance(raw_slots, list):
        raise NetError("Remote response is missing the devicesSlotInfo list field", status=status)

    slots: list[RemoteDeviceSlot] = []
    for entry in raw_slots:
        if not isinstance(entry, dict):
            continue
        guid = str(entry.get("guid") or "").strip()
        if not guid:
            continue
        days_raw = entry.get("daysRemaining")
        days_str = str(days_raw).strip() if days_raw is not None and str(days_raw).strip() else None
        slots.append(
            RemoteDeviceSlot(
                guid=guid,
                device_name=str(entry.get("deviceName") or "").strip(),
                product_name=str(entry.get("productName") or "").strip(),
                register_date=str(entry.get("registerDate") or "").strip(),
                unlink_disabled=bool(entry.get("isUnlinkDisabled", False)),
                days_remaining=days_str,
                raw=dict(entry),
            )
        )
    # Server ordering of devicesSlotInfo is non-deterministic across calls;
    # sort stably (newest register_date first, guid ascending tie-breaker) so 1-based --index is reproducible.
    slots.sort(key=lambda item: item.guid.lower())
    slots.sort(key=lambda item: item.register_date, reverse=True)
    return slots


def parse_remove_slot_response(
    status: int,
    body: bytes | dict[str, Any] | None,
    *,
    guid: str,
) -> dict[str, Any]:
    """Validate and parse a removeDeviceSlot HTTP response."""
    doc = _decode_remote_body(body)
    if _is_reauth_required(status, doc):
        raise NetError(
            f"Remote device slot unbind requires fresh authentication: {REMOTE_SLOT_REAUTH_GUIDANCE}",
            status=status,
        )
    if status not in (200, 204):
        detail = _extract_remote_error(doc)
        msg = f"Remote device slot unbind failed (HTTP {status})"
        if detail:
            msg += f": {detail}"
        raise NetError(msg, status=status)
    if isinstance(doc, dict):
        err_detail = _extract_remote_error(doc)
        if err_detail:
            raise NetError(f"Remote device slot unbind was rejected: {err_detail}", status=status)
        if doc.get("success") is False or doc.get("removed") is False:
            raise NetError("Remote device slot unbind reported a failure status", status=status)
    return {
        "removed": True,
        "http_status": status,
        "guid_preview": _mask_identifier(guid),
        "response": doc if isinstance(doc, dict) else {},
    }


def _match_slot_target(
    slots: list[RemoteDeviceSlot],
    *,
    guid: str | None = None,
    slot_index: int | None = None,
) -> tuple[int, RemoteDeviceSlot]:
    """Select exactly one slot by 1-based index or exact/prefix GUID."""
    clean_guid = str(guid or "").strip()
    if clean_guid and slot_index is not None:
        raise ConfigError("specify either guid or slot_index, not both")
    if not clean_guid and slot_index is None:
        raise ConfigError("must specify a target --guid or --index to unbind")
    if not slots:
        raise ConfigError("account currently has no bound remote device slots")

    if slot_index is not None:
        if slot_index < 1 or slot_index > len(slots):
            raise ConfigError(f"slot index {slot_index} out of range (1..{len(slots)})")
        return slot_index, slots[slot_index - 1]

    target_lower = clean_guid.lower()
    for idx, slot in enumerate(slots, 1):
        if slot.guid.lower() == target_lower:
            return idx, slot

    if len(clean_guid) < MIN_GUID_PREFIX_LEN:
        raise ConfigError(
            f"no exact GUID match and prefix too short (need at least {MIN_GUID_PREFIX_LEN} characters)"
        )
    matches = [(idx, slot) for idx, slot in enumerate(slots, 1) if slot.guid.lower().startswith(target_lower)]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ConfigError(
            f"GUID prefix matched {len(matches)} slots; provide a longer prefix or full GUID"
        )
    raise ConfigError(f"no remote device slot matches GUID {_mask_identifier(clean_guid)}")


def _collect_local_device_guids(*dirs: Path | str | None) -> set[str]:
    """Collect lowercase local guid/store_guid identifiers to highlight the current device."""
    found: set[str] = set()
    for raw_dir in dirs:
        if not raw_dir:
            continue
        dev_path = Path(raw_dir).expanduser() / DEVICE_FILE
        if not dev_path.is_file():
            continue
        data, err = _read_json_dict(dev_path)
        if err is not None or not isinstance(data, dict):
            continue
        for key in ("guid", "store_guid"):
            val = str(data.get(key) or "").strip()
            if val:
                found.add(val.lower())
    return found


def _response_location(response: Any) -> str:
    headers = getattr(response, "raw_headers", None) or getattr(response, "headers", None) or {}
    items = headers.items() if hasattr(headers, "items") else headers
    for key, value in items:
        if str(key).lower() == "location":
            return str(value or "").strip()
    return ""


def _request_with_redirects(
    client: Any,
    session: Any,
    url: str,
    *,
    method: str = "GET",
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    max_redirects: int = 2,
) -> tuple[Any, str]:
    current_url = url
    for _ in range(max_redirects + 1):
        resp = client.request(session, current_url, body, method, headers)
        status = int(getattr(resp, "status", 0) or 0)
        if status not in (301, 302, 303, 307, 308):
            return resp, current_url
        loc = _response_location(resp)
        if not loc:
            return resp, current_url
        if loc.startswith("/"):
            parsed = urlparse(current_url)
            loc = f"{parsed.scheme}://{parsed.netloc}{loc}"
        parsed_loc = urlparse(loc)
        host = (parsed_loc.hostname or "").lower()
        if parsed_loc.scheme != "https" or not host.endswith(".apple.com"):
            return resp, current_url
        current_url = loc
    return resp, current_url


def _resolve_store_profile_for_slots(
    *,
    state: Path | str = "state",
    store_state: Path | str | None = None,
    session_path: Path | None = None,
    required: bool = False,
) -> DeviceProfile | None:
    from .backends.port import load_profile, validate_store_profile

    if store_state is not None:
        dev_file = Path(store_state).expanduser() / DEVICE_FILE
        if not dev_file.is_file():
            raise ConfigError(f"Store state directory is missing device.json: {dev_file}. Next: provision a store profile with `hiro device new` or pass --store-state <dir>.")
        profile = load_profile(dev_file)
        try:
            validate_store_profile(profile)
        except Exception as exc:
            raise ConfigError(str(exc)) from exc
        return profile

    candidates: list[Path] = []
    if session_path is not None:
        candidates.append(session_path.parent / DEVICE_FILE)
    candidates.append(Path(state).expanduser() / DEVICE_FILE)
    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve() if candidate.exists() else candidate
        if resolved in seen or not candidate.is_file():
            continue
        seen.add(resolved)
        try:
            profile = load_profile(candidate)
            validate_store_profile(profile)
            return profile
        except Exception:
            continue
    if required:
        raise ConfigError(
            "Live authentication requires a valid store device profile (device.json). Next: pass --store-state <dir> or --state <dir>."
        )
    return None


def _open_remote_slot_context(
    *,
    session_path: Path | str | None = None,
    state: Path | str = "state",
    store_state: Path | str | None = None,
    email: str | None = None,
    password: str | None = None,
    two_factor: Any = None,
    pod: str | None = None,
    bag_url: str | None = None,
    use_sap: bool = True,
    client: Any = None,
    session: Any = None,
    bag: dict[str, Any] | None = None,
    http: Any = None,
    clock: Any = None,
    proxy: str | None = None,
    cafile: str | None = None,
    insecure: bool = False,
    timeout: float = 25.0,
    retries: int = 1,
) -> tuple[Any, Any, dict[str, Any], str | None]:
    """Build (StoreClient, StoreSession, bag_dict, pod) from injected objects, fresh login, or session.json."""
    if client is not None and session is not None:
        resolved_bag = bag if isinstance(bag, dict) else (getattr(client, "bag", None) or {})
        resolved_pod = pod or resolve_store_pod(session)
        return client, session, resolved_bag, resolved_pod

    from .auth_types import SessionProfile
    from .backends.port import STORE_BAG_URL, StoreClient, StoreSession, open_sap_session
    from .net import Clock, HttpClient
    from .session import DEFAULT_AGENT, read_run_session_dict, resolve_session_target

    clock_obj = clock if clock is not None else Clock()
    now_fn = clock_obj if callable(clock_obj) else clock_obj.now
    if http is None:
        http_client = HttpClient(
            clock_obj if not callable(clock_obj) else Clock(),
            timeout=timeout,
            proxy=proxy,
            cafile=cafile,
            insecure=insecure,
            retries=retries,
        )
        raw_http = lambda url, body=b"", headers=None, method="POST", **kwargs: http_client.request(
            method, url, headers=headers, body=body or None, **kwargs
        )
    elif callable(http):
        raw_http = http
    else:
        raw_http = lambda url, body=b"", headers=None, method="POST", **kwargs: http.request(
            method, url, headers=headers, body=body or None, **kwargs
        )

    resolved_bag_url = bag_url or STORE_BAG_URL
    fresh_auth = bool(email and password)
    resolved_session_path: Path | None = None
    if not fresh_auth:
        resolved_session_path = resolve_session_target(session_path, state=state)

    profile = _resolve_store_profile_for_slots(
        state=state,
        store_state=store_state,
        session_path=resolved_session_path,
        required=fresh_auth,
    )

    if fresh_auth:
        store_client = StoreClient(
            raw_http,
            profile=profile,
            sap=None,
            clock=now_fn,
            bag_url=resolved_bag_url,
        )
        loaded_bag: dict[str, Any] = bag if isinstance(bag, dict) else store_client.load_bag()
        sap_headers = {
            key: value
            for key, value in store_client.base_headers().items()
            if key not in ("X-Apple-AMD", "X-Apple-AMD-M", "X-Apple-Store-Front")
        }
        store_client.sap = open_sap_session(raw_http, loaded_bag, sap_headers, platform="android")
        try:
            store_session = store_client.login(str(email), str(password), two_factor=two_factor)
        except Exception as exc:
            raise NetError(f"Live direct sign-in failed: {exc}") from exc
        resolved_pod = pod or resolve_store_pod(store_session)
        return store_client, store_session, loaded_bag, resolved_pod

    assert resolved_session_path is not None
    sess_dict = read_run_session_dict(resolved_session_path)
    store_session = StoreSession.from_dict(sess_dict)
    if not store_session.dsid or not store_session.password_token:
        raise ConfigError(
            "Session file is missing dsid or passwordToken. "
            "Next: run `hiro login` to sign in again, or pass --email and --password-file for live authentication."
        )
    ua = store_session.user_agent or DEFAULT_AGENT
    if profile is not None:
        store_client = StoreClient(
            raw_http,
            profile=profile,
            sap=None,
            clock=now_fn,
            user_agent=ua,
            bag_url=resolved_bag_url,
        )
    else:
        sp = SessionProfile(
            guid=store_session.guid or "0",
            machine_id=str(store_session.machine_id or ""),
            storefront=store_session.storefront,
            user_agent=ua,
        )
        store_client = StoreClient(
            raw_http,
            guid=sp.store_id or "0",
            machine_id_header=sp.machine_id_header(),
            otp_header=sp.otp_header,
            sap=None,
            clock=now_fn,
            user_agent=ua,
            bag_url=resolved_bag_url,
        )

    loaded_bag = dict(bag) if isinstance(bag, dict) else {}
    if use_sap:
        try:
            if not loaded_bag:
                loaded_bag = store_client.load_bag()
            sap_headers = {
                key: value
                for key, value in store_client.base_headers().items()
                if key not in ("X-Apple-AMD", "X-Apple-AMD-M", "X-Apple-Store-Front")
            }
            store_client.sap = open_sap_session(raw_http, loaded_bag, sap_headers, platform="android")
        except Exception:
            # Keep proceeding without SAP if handshake fails on an existing session; server response will report auth status.
            store_client.sap = None
    resolved_pod = pod or resolve_store_pod(store_session)
    return store_client, store_session, loaded_bag, resolved_pod


def list_remote_device_slots(
    *,
    session_path: Path | str | None = None,
    state: Path | str = "state",
    store_state: Path | str | None = None,
    email: str | None = None,
    password: str | None = None,
    two_factor: Any = None,
    pod: str | None = None,
    bag_url: str | None = None,
    full_guid: bool = False,
    use_sap: bool = True,
    client: Any = None,
    session: Any = None,
    bag: dict[str, Any] | None = None,
    http: Any = None,
    clock: Any = None,
    proxy: str | None = None,
    cafile: str | None = None,
    insecure: bool = False,
    timeout: float = 25.0,
    retries: int = 1,
) -> dict[str, Any]:
    """Query remote account bound device slots via manageDevicesSlotInfo."""
    store_client, store_session, loaded_bag, resolved_pod = _open_remote_slot_context(
        session_path=session_path,
        state=state,
        store_state=store_state,
        email=email,
        password=password,
        two_factor=two_factor,
        pod=pod,
        bag_url=bag_url,
        use_sap=use_sap,
        client=client,
        session=session,
        bag=bag,
        http=http,
        clock=clock,
        proxy=proxy,
        cafile=cafile,
        insecure=insecure,
        timeout=timeout,
        retries=retries,
    )
    list_url, _ = resolve_device_slot_urls(pod=resolved_pod, bag=loaded_bag)
    resp, final_url = _request_with_redirects(
        store_client,
        store_session,
        list_url,
        method="GET",
        body=b"",
        headers={"Accept": "application/json"},
    )
    status = int(getattr(resp, "status", 0) or 0)
    slots = parse_device_slots_response(status, getattr(resp, "body", b""), url=final_url)
    local_guids = _collect_local_device_guids(
        store_state,
        state,
        Path(session_path).expanduser().parent if session_path else None,
    )
    removable_count = sum(1 for item in slots if item.removable)
    locked_count = len(slots) - removable_count
    return {
        "endpoint": final_url,
        "pod": resolved_pod,
        "total": len(slots),
        "limit": MAX_DEVICE_SLOTS,
        "removable_count": removable_count,
        "locked_count": locked_count,
        "at_limit": len(slots) >= MAX_DEVICE_SLOTS,
        "slots": [
            item.to_dict(
                index=idx,
                full_guid=full_guid,
                is_current_device=(item.guid.lower() in local_guids),
            )
            for idx, item in enumerate(slots, 1)
        ],
    }


def remove_remote_device_slot(
    *,
    guid: str | None = None,
    slot_index: int | None = None,
    remote: bool = False,
    yes: bool = False,
    dry_run: bool = False,
    skip_preflight: bool = False,
    method: str = "POST",
    session_path: Path | str | None = None,
    state: Path | str = "state",
    store_state: Path | str | None = None,
    email: str | None = None,
    password: str | None = None,
    two_factor: Any = None,
    pod: str | None = None,
    bag_url: str | None = None,
    use_sap: bool = True,
    client: Any = None,
    session: Any = None,
    bag: dict[str, Any] | None = None,
    http: Any = None,
    clock: Any = None,
    proxy: str | None = None,
    cafile: str | None = None,
    insecure: bool = False,
    timeout: float = 25.0,
    retries: int = 1,
) -> dict[str, Any]:
    """Unbind a remote device slot via removeDeviceSlot/{guid}.

    Requires remote=True and (dry_run=True or yes=True). By default queries
    manageDevicesSlotInfo first to verify target existence, resolve prefix/index,
    and fail fast on cooldown-locked slots (isUnlinkDisabled=True).
    """
    if not remote:
        raise ConfigError("Remote device slot unbind requires --remote. Next: pass --remote to target account device slots.")
    if not dry_run and not yes:
        raise ConfigError("Remote device slot unbind is irreversible and requires --yes. Next: pass --yes to confirm, or use --dry-run to preview.")

    clean_guid = str(guid or "").strip()
    if clean_guid and slot_index is not None:
        raise ConfigError("Cannot specify both --guid and --index. Next: pass only one selector.")
    if not clean_guid and slot_index is None:
        raise ConfigError("A target slot selector is required. Next: pass either --guid or --index.")
    if skip_preflight and not clean_guid:
        raise ConfigError("--index requires querying the slot list first and cannot be combined with --skip-preflight. Next: pass --guid or omit --skip-preflight.")

    store_client, store_session, loaded_bag, resolved_pod = _open_remote_slot_context(
        session_path=session_path,
        state=state,
        store_state=store_state,
        email=email,
        password=password,
        two_factor=two_factor,
        pod=pod,
        bag_url=bag_url,
        use_sap=use_sap,
        client=client,
        session=session,
        bag=bag,
        http=http,
        clock=clock,
        proxy=proxy,
        cafile=cafile,
        insecure=insecure,
        timeout=timeout,
        retries=retries,
    )
    list_url, remove_template = resolve_device_slot_urls(pod=resolved_pod, bag=loaded_bag)

    matched_index: int | None = slot_index
    matched_slot: RemoteDeviceSlot | None = None
    total_before: int | None = None

    if not skip_preflight:
        list_resp, list_final = _request_with_redirects(
            store_client,
            store_session,
            list_url,
            method="GET",
            body=b"",
            headers={"Accept": "application/json"},
        )
        slots = parse_device_slots_response(
            int(getattr(list_resp, "status", 0) or 0),
            getattr(list_resp, "body", b""),
            url=list_final,
        )
        total_before = len(slots)
        matched_index, matched_slot = _match_slot_target(slots, guid=clean_guid or None, slot_index=slot_index)
        clean_guid = matched_slot.guid

    remove_url = format_remove_slot_url(remove_template, clean_guid)
    local_guids = _collect_local_device_guids(
        store_state,
        state,
        Path(session_path).expanduser().parent if session_path else None,
    )
    target_summary = (
        matched_slot.to_dict(
            index=matched_index,
            full_guid=False,
            is_current_device=(matched_slot.guid.lower() in local_guids),
        )
        if matched_slot is not None
        else {
            "guid_preview": _mask_identifier(clean_guid),
            "guid_shape": classify_guid_shape(clean_guid),
            "guid_length": len(clean_guid),
            "is_current_device": clean_guid.lower() in local_guids,
        }
    )

    if dry_run:
        return {
            "dry_run": True,
            "removed": False,
            "pod": resolved_pod,
            "total_slots": total_before,
            "would_call": {"method": method.upper(), "endpoint": remove_template},
            "target": target_summary,
            "blocked_by_cooldown": bool(matched_slot and matched_slot.unlink_disabled),
        }

    if matched_slot is not None and matched_slot.unlink_disabled:
        rem = f" ({matched_slot.days_remaining})" if matched_slot.days_remaining else ""
        raise ConfigError(
            f"Target device {matched_slot.device_name or _mask_identifier(clean_guid)} is in an unbind cooldown lock{rem} and cannot be removed yet. "
            "Next: wait for the cooldown period to expire or unbind a different slot."
        )

    primary_method = str(method or "POST").upper()
    attempt_methods = [primary_method]
    if primary_method == "POST":
        attempt_methods.append("DELETE")
    elif primary_method == "DELETE":
        attempt_methods.append("POST")

    last_resp = None
    used_method = primary_method
    for idx_m, http_method in enumerate(attempt_methods):
        used_method = http_method
        req_body = b"{}" if http_method == "POST" else b""
        req_headers = {"Accept": "application/json"}
        if req_body:
            req_headers["Content-Type"] = "application/json"
        resp, _ = _request_with_redirects(
            store_client,
            store_session,
            remove_url,
            method=http_method,
            body=req_body,
            headers=req_headers,
        )
        last_resp = resp
        if int(getattr(resp, "status", 0) or 0) == 405 and idx_m + 1 < len(attempt_methods):
            continue
        break

    assert last_resp is not None
    parsed = parse_remove_slot_response(
        int(getattr(last_resp, "status", 0) or 0),
        getattr(last_resp, "body", b""),
        guid=clean_guid,
    )
    return {
        "removed": True,
        "method": used_method,
        "http_status": parsed["http_status"],
        "pod": resolved_pod,
        "endpoint": remove_template,
        "target": target_summary,
        "total_slots_before": total_before,
        "response": parsed["response"],
    }
