"""Migrate complete wrapper data directories into verified Hiro state directories."""
from __future__ import annotations

import base64
import binascii
from contextlib import closing
import json
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
import time
from typing import Any

from kotone import build_guid

from ..backends.port import DeviceProfile, StoreSession
from ..device_admin import verify_device
from ..errors import ConfigError
from ..identity import android_user_agent, device_id_from_android_id, store_guid_from_android_id
from ..session import build_run_session, evaluate_subscription_status, to_store_session_dict
from .container import run_flow

_REQUIRED = ("ANDROID_ID", "STOREFRONT_ID", "DEV_TOKEN", "adi.pb", "IC-Info.sids",
             "mpl_db/accounts.sqlitedb", "mpl_db/cookies.sqlitedb", "mpl_db/kvs.sqlitedb")


def _text(path: Path) -> str:
    value = path.read_text(encoding="utf-8").strip()
    if not value:
        raise ConfigError(f"wrapper file is empty: {path.name}")
    return value


def _rows(path: Path, query: str) -> list[dict[str, Any]]:
    uri = path.resolve().as_uri()
    if os.name == "nt" and uri.startswith("file://") and not uri.startswith("file:///"):
        uri = "file:////" + uri.removeprefix("file://")
    with closing(sqlite3.connect(uri + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(query)]


def _claims(token: str) -> dict[str, Any]:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError
        raw = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        if not isinstance(raw, dict) or not str(raw.get("dsid") or "").isdigit():
            raise ValueError
        for key in ("iat", "exp"):
            value = raw.get(key)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                raise ValueError
        return raw
    except (ValueError, TypeError, binascii.Error):
        raise ConfigError("DEV_TOKEN must be a JWT with dsid, iat and exp claims") from None


def _cookie_expiry(value: Any) -> float | None:
    if value is None:
        return None
    seconds = float(value)
    if not math.isfinite(seconds):
        raise ConfigError("invalid wrapper cookie expiry")
    if seconds <= 0:
        return None
    return seconds if seconds > 1e10 else seconds + 978307200.0


def read_wrapper(directory: Path | str, *, now: float | None = None) -> dict[str, Any]:
    """Read and validate a complete wrapper directory without modifying the source."""
    root = Path(directory).expanduser()
    missing = [name for name in _REQUIRED if not (root / name).is_file()]
    if missing:
        raise ConfigError("incomplete wrapper data directory; missing: " + ", ".join(missing))
    media_paths = sorted(p for p in root.glob("*_TOKEN") if p.name != "DEV_TOKEN" and p.is_file())
    if len(media_paths) != 1:
        raise ConfigError("wrapper data directory must contain exactly one media *_TOKEN file besides DEV_TOKEN")
    try:
        aid = _text(root / "ANDROID_ID")
        if not re.fullmatch(r"[0-9a-f]{16}", aid):
            raise ConfigError("ANDROID_ID must contain 16 lowercase hex characters")
        storefront = _text(root / "STOREFRONT_ID")
        if not re.fullmatch(r"[0-9]{6}(?:-[0-9]+(?:,[0-9]+)*)?", storefront):
            raise ConfigError("invalid STOREFRONT_ID")
        api_token = _text(root / "DEV_TOKEN")
        claims = _claims(api_token)
        accounts = _rows(root / "mpl_db/accounts.sqlitedb", "SELECT dsid, storeFront, accountFlags, id, active FROM account")
        active = [row for row in accounts if row["active"] == 1]
        candidates = active or accounts
        if len(candidates) != 1:
            raise ConfigError("wrapper accounts must identify exactly one active account")
        account = candidates[0]
        dsid = str(account["dsid"])
        if dsid != str(claims["dsid"]):
            raise ConfigError("DEV_TOKEN dsid does not match wrapper account dsid")
        tokens = _rows(root / "mpl_db/kvs.sqlitedb", "SELECT key, value FROM value WHERE key LIKE 'Account.XToken:%'")
        matching = [row for row in tokens if str(row["key"]) == "Account.XToken:" + dsid]
        if not matching and len(tokens) == 1:
            matching = tokens
        if len(matching) != 1 or not isinstance(matching[0]["value"], str) or len(matching[0]["value"]) != 52:
            raise ConfigError("wrapper account requires one 52-character Account.XToken password token")
        flags = json.loads(account["accountFlags"]) if account["accountFlags"] else {}
        if not isinstance(flags, dict):
            raise ConfigError("wrapper accountFlags must be a JSON object")
        cookies = _rows(root / "mpl_db/cookies.sqlitedb", "SELECT name, value, domain, path, expire_time FROM cookies")
        normalized = [{"name": str(row["name"]), "value": str(row["value"]),
                       "domain": row["domain"], "path": row["path"],
                       "expires": _cookie_expiry(row["expire_time"])} for row in cookies]
        warnings = []
        if float(claims["exp"]) <= (time.time() if now is None else now):
            warnings.append("DEV_TOKEN has expired; migrated credentials may require refresh")
        return {"aid": aid, "storefront": storefront, "dsid": dsid,
                "api_token": api_token, "claims": claims, "media_token": _text(media_paths[0]),
                "password_token": matching[0]["value"], "account_flags": flags,
                "cookies": normalized, "container": (root / "adi.pb").read_bytes(),
                "sids": (root / "IC-Info.sids").read_bytes(), "warnings": warnings}
    except (OSError, UnicodeError, sqlite3.Error, ValueError, TypeError, OverflowError):
        raise ConfigError("could not read wrapper data: invalid file, SQLite schema, or account metadata") from None


def _documents(data: dict[str, Any]) -> dict[str, dict]:
    fields = run_flow(data["container"], data["aid"])
    if fields["f1"] != 0xFFFFFFFFFFFFFFFF:
        raise ConfigError("wrapper container must contain a store profile")
    aid = data["aid"]
    guid = build_guid(aid)
    agent = android_user_agent(aid)
    device_id = device_id_from_android_id(aid)
    profile = DeviceProfile.from_dict({
        "android_id": aid, "guid": guid, "storefront": data["storefront"],
        "store_guid": store_guid_from_android_id(aid), "device_id": device_id,
        "user_agent": agent, "platform_name": "store",
        "local_user_hash": "", "routing_info": "",
        "state": {"profile": fields["f1"], "profile_data": fields["f2"].hex(),
                  "secondary": fields["f3"].hex(), "encrypted_seed": fields["f4"].hex(),
                  "extra_data": fields["f5"].hex(), "option": None},
    })
    state = profile.state
    # The source has no subscription response. Keep the inference explicit in persisted metadata.
    subscription = {"music": {"status": "Enabled"}}
    session = build_run_session({
        "dsid": data["dsid"], "passwordToken": data["password_token"],
        "cookies": data["cookies"], "subscriptionStatus": subscription,
        "accountFlags": data["account_flags"], "apiToken": data["api_token"],
        "apiTokenExpiresAt": data["claims"]["exp"], "mediaUserToken": data["media_token"],
        "mediaUserTokenAcquiredAt": data["claims"]["iat"],
    }, guid=guid, machine_id=base64.b64encode(state.profile_data).decode("ascii"),
       user_agent=agent, storefront=data["storefront"])
    session["migration"] = {"source": "wrapper", "subscriptionStatusInferred": True}
    return {"device.json": profile.to_dict(),
            "identity.json": {"username": "", "android_id": aid, "guid": guid, "device_id": device_id},
            "session.json": session, "store.json": to_store_session_dict(session)}


def migrate_wrapper(directory: Path | str, target: Path | str, *, overwrite: bool = False) -> dict[str, Any]:
    """Atomically publish a verified complete Hiro state, returning a credential-free summary."""
    source = Path(directory).expanduser().resolve()
    dest = Path(target).expanduser().absolute()
    resolved_dest = dest.resolve()
    if source == resolved_dest or source in resolved_dest.parents or resolved_dest in source.parents:
        raise ConfigError("wrapper source and target state directories must not overlap")
    if dest.is_symlink():
        raise ConfigError("target state directory must not be a symbolic link")
    if dest.exists() and (not overwrite or not dest.is_dir()):
        raise ConfigError("target state directory already exists; choose a new --state or use --overwrite")
    data = read_wrapper(source)
    try:
        documents = _documents(data)
    except (ValueError, KeyError, TypeError, IndexError, RuntimeError):
        raise ConfigError("wrapper container authentication or state decoding failed") from None
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".hiro-migrate-", dir=dest.parent))
    backup: Path | None = None
    try:
        for name, document in documents.items():
            path = staging / name
            # Create token-bearing JSON privately before writing, including store.json.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(document, handle, indent=2)
                handle.write("\n")
            if os.name == "posix" and name in ("session.json", "store.json"):
                path.chmod(0o600)
        (staging / "IC-Info.sids").write_bytes(data["sids"])
        if not verify_device(staging)["ok"]:
            raise ConfigError("migrated device failed Hiro verification")
        session = json.loads((staging / "session.json").read_text(encoding="utf-8"))
        if evaluate_subscription_status(session, source="session")["state"] != "active":
            raise ConfigError("migrated session failed subscription precheck")
        StoreSession.from_dict(json.loads((staging / "store.json").read_text(encoding="utf-8")))
        if dest.exists():
            if not overwrite:
                raise ConfigError("target state directory appeared during migration; use --overwrite")
            backup = Path(tempfile.mkdtemp(prefix=".hiro-migrate-old-", dir=dest.parent))
            backup.rmdir()
            dest.rename(backup)
        try:
            staging.rename(dest)
        except OSError:
            if backup is not None:
                backup.rename(dest)
                backup = None
            raise
        if backup is not None:
            shutil.rmtree(backup)
    except OSError:
        raise ConfigError("could not publish migrated state directory") from None
    finally:
        if staging.exists():
            shutil.rmtree(staging)
    return {"state": str(dest), "verified": True, "files": [*documents, "IC-Info.sids"],
            "profile": "store", "guid_f2": "00000000000000",
            "subscription_status_inferred": True, "precheck": {"state": "active", "source": "session"},
            "cookie_count": len(data["cookies"]), "warnings": data["warnings"]}
