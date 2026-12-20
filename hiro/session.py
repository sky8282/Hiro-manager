"""Run-compatible store session serialization and loading (auth-free)."""

from __future__ import annotations

import json
import os
import plistlib
import re
import tempfile
import time
from pathlib import Path
from typing import Any

from .errors import ConfigError, NetError, service_error_hint
DEFAULT_SESSION_FILENAME = 'session.json'
DEFAULT_COOKIE_DOMAIN = '.apple.com'
DEFAULT_STOREFRONT = '143441'
DEFAULT_AGENT = 'Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)'


def session_path_for(out: Path | str) -> Path:
    """Resolve the default flat run-session path alongside an output target."""
    target = Path(out)
    if target.name == DEFAULT_SESSION_FILENAME:
        return target
    return target.parent / DEFAULT_SESSION_FILENAME


def normalize_cookies(raw_cookies: Any) -> list[dict]:
    """Normalize CookieJar, list[dict], {list: [...]}, or {name: value} into cookie dicts."""
    if raw_cookies is None:
        return []
    if hasattr(raw_cookies, "to_list") and callable(raw_cookies.to_list):
        items: Any = raw_cookies.to_list()
    elif isinstance(raw_cookies, dict):
        if isinstance(raw_cookies.get("list"), list):
            items = raw_cookies["list"]
        else:
            items = [
                {
                    "name": str(key),
                    "value": "" if value is None else str(value),
                    "domain": DEFAULT_COOKIE_DOMAIN,
                    "path": "/",
                    "expires": None,
                }
                for key, value in raw_cookies.items()
                if key
            ]
    elif isinstance(raw_cookies, (list, tuple)):
        items = raw_cookies
    else:
        return []

    normalized: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name:
            continue
        value = item.get("value")
        normalized.append({
            "name": name,
            "value": "" if value is None else str(value),
            "domain": item.get("domain") or DEFAULT_COOKIE_DOMAIN,
            "path": item.get("path") or "/",
            "expires": item.get("expires"),
        })
    return normalized


def build_run_session(
    session: Any,
    *,
    guid: str = "",
    machine_id: str = "",
    user_agent: str = "",
    storefront: str = "",
) -> dict:
    """Build a flat session payload consumable directly by `hiro run --session`."""
    raw_sub_status: Any = None
    raw_account_flags: Any = None
    if isinstance(session, dict):
        raw_account = session.get("account")
        account: dict[str, Any] = raw_account if isinstance(raw_account, dict) else {}
        dsid = str(
            session.get("dsid")
            if session.get("dsid") is not None
            else account.get("dsPersonId", "")
        )
        password_token = str(
            session.get("passwordToken")
            or session.get("password_token")
            or account.get("passwordToken", "")
        )
        resolved_storefront = storefront or str(session.get("storefront") or DEFAULT_STOREFRONT)
        resolved_ua = user_agent or str(session.get("userAgent") or session.get("user_agent") or DEFAULT_AGENT)
        resolved_guid = guid or str(session.get("guid") or "")
        resolved_mid = machine_id or str(session.get("machine_id") or session.get("machineId") or "")
        cookies = normalize_cookies(session.get("cookies"))
        raw_sub_status = session.get("subscriptionStatus")
        if raw_sub_status is None:
            raw_sub_status = account.get("subscriptionStatus")
        raw_account_flags = session.get("accountFlags")
        if raw_account_flags is None:
            raw_account_flags = account.get("accountFlags")
    else:
        dsid = str(getattr(session, "dsid", "") or "")
        password_token = str(getattr(session, "password_token", "") or "")
        resolved_storefront = storefront or str(getattr(session, "storefront", "") or DEFAULT_STOREFRONT)
        resolved_ua = user_agent or str(getattr(session, "user_agent", "") or DEFAULT_AGENT)
        resolved_guid = guid or str(getattr(session, "guid", "") or "")
        resolved_mid = machine_id or str(getattr(session, "machine_id", "") or "")
        cookies = normalize_cookies(getattr(session, "cookies", None))
        acct_obj = getattr(session, "account", None)
        if isinstance(acct_obj, dict):
            raw_sub_status = acct_obj.get("subscriptionStatus")
            raw_account_flags = acct_obj.get("accountFlags")

    if not dsid:
        raise ConfigError("store session is missing dsid")
    if not password_token:
        raise ConfigError("store session is missing passwordToken")

    payload: dict[str, Any] = {
        "dsid": dsid,
        "passwordToken": password_token,
        "storefront": resolved_storefront,
        "cookies": cookies,
        "userAgent": resolved_ua,
    }
    if resolved_guid:
        payload["guid"] = resolved_guid
    if resolved_mid:
        payload["machine_id"] = resolved_mid
    sanitized_sub = _sanitize_subscription_status(raw_sub_status)
    if sanitized_sub:
        payload["subscriptionStatus"] = sanitized_sub
    sanitized_flags = _sanitize_account_flags(raw_account_flags)
    if sanitized_flags:
        payload["accountFlags"] = sanitized_flags
    amp_tokens = extract_session_amp_tokens(session)
    if amp_tokens.get("media_user_token"):
        payload["mediaUserToken"] = amp_tokens["media_user_token"]
    if amp_tokens.get("api_token"):
        payload["apiToken"] = amp_tokens["api_token"]
    if amp_tokens.get("api_token_expires_at") is not None:
        payload["apiTokenExpiresAt"] = amp_tokens["api_token_expires_at"]
    if amp_tokens.get("acquired_at") is not None:
        payload["mediaUserTokenAcquiredAt"] = amp_tokens["acquired_at"]
    return payload


def to_store_session_dict(
    data: dict,
    *,
    default_agent: str = DEFAULT_AGENT,
    default_storefront: str = DEFAULT_STOREFRONT,
) -> dict:
    """Convert flat or nested session JSON into StoreSession.from_dict() shape."""
    if not isinstance(data, dict):
        raise ConfigError("store session file must contain a JSON object")
    if "account" in data:
        normalized = dict(data)
        normalized["cookies"] = normalize_cookies(data.get("cookies"))
        return normalized
    if any(key in data for key in ("dsid", "passwordToken", "password_token")):
        account: dict[str, Any] = {}
        if data.get("dsid") is not None:
            account["dsPersonId"] = str(data["dsid"])
        token = data.get("passwordToken") if data.get("passwordToken") is not None else data.get("password_token")
        if token is not None:
            account["passwordToken"] = str(token)
        if isinstance(data.get("subscriptionStatus"), dict):
            account["subscriptionStatus"] = data["subscriptionStatus"]
        if isinstance(data.get("accountFlags"), dict):
            account["accountFlags"] = data["accountFlags"]
        return {
            "guid": str(data.get("guid") or ""),
            "user_agent": str(data.get("user_agent") or data.get("userAgent") or default_agent),
            "machine_id": str(data.get("machine_id") or data.get("machineId") or ""),
            "storefront": str(data.get("storefront") or default_storefront),
            "cookies": normalize_cookies(data.get("cookies")),
            "account": account,
        }
    return data


def extract_session_amp_tokens(data: Any) -> dict[str, Any]:
    """Extract optional cached AMP token fields from a session dict or object."""
    if isinstance(data, dict):
        raw_mut = data.get("mediaUserToken") or data.get("media_user_token")
        raw_api = data.get("apiToken") or data.get("api_token")
        raw_exp = data.get("apiTokenExpiresAt")
        if raw_exp is None:
            raw_exp = data.get("api_token_expires_at")
        raw_acq = data.get("mediaUserTokenAcquiredAt")
        if raw_acq is None:
            raw_acq = data.get("media_user_token_acquired_at")
    else:
        raw_mut = getattr(data, "media_user_token", None)
        raw_api = getattr(data, "api_token", None)
        raw_exp = getattr(data, "api_token_expires_at", None)
        raw_acq = getattr(data, "media_user_token_acquired_at", None)
    mut = str(raw_mut).strip() if isinstance(raw_mut, str) and raw_mut.strip() else ""
    api_tok = str(raw_api).strip() if isinstance(raw_api, str) and raw_api.strip() else ""
    exp = (
        float(raw_exp)
        if isinstance(raw_exp, (int, float)) and not isinstance(raw_exp, bool) and raw_exp > 0
        else None
    )
    acq = (
        float(raw_acq)
        if isinstance(raw_acq, (int, float)) and not isinstance(raw_acq, bool) and raw_acq > 0
        else None
    )
    return {
        "media_user_token": mut,
        "api_token": api_tok,
        "api_token_expires_at": exp,
        "acquired_at": acq,
    }


def read_session_amp_tokens(path: Path | str) -> dict[str, Any]:
    """Read cached AMP token fields from a session JSON file, returning empty defaults on miss."""
    target = Path(path).expanduser()
    if not target.is_file():
        return extract_session_amp_tokens({})
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return extract_session_amp_tokens({})
    return extract_session_amp_tokens(raw if isinstance(raw, dict) else {})


def update_session_amp_tokens(
    path: Path | str,
    *,
    media_user_token: str,
    api_token: str | None = None,
    api_token_expires_at: float | None = None,
    acquired_at: float | None = None,
) -> Path | None:
    """Atomically cache AMP lyrics tokens into an existing session JSON file."""
    target = Path(path).expanduser()
    if not target.is_file():
        return None
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(raw, dict):
        return None
    updated = dict(raw)
    if isinstance(media_user_token, str) and media_user_token.strip():
        updated["mediaUserToken"] = media_user_token.strip()
    if isinstance(api_token, str) and api_token.strip():
        updated["apiToken"] = api_token.strip()
    if isinstance(api_token_expires_at, (int, float)) and not isinstance(api_token_expires_at, bool):
        updated["apiTokenExpiresAt"] = float(api_token_expires_at)
    if isinstance(acquired_at, (int, float)) and not isinstance(acquired_at, bool):
        updated["mediaUserTokenAcquiredAt"] = float(acquired_at)
    text = json.dumps(updated, indent=2, ensure_ascii=False)
    fd, tmp_name = tempfile.mkstemp(prefix=".session-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target

def write_run_session(
    path: Path | str,
    session: Any,
    *,
    guid: str = "",
    machine_id: str = "",
    user_agent: str = "",
    storefront: str = "",
) -> Path:
    """Atomically write a flat run-compatible session JSON file."""
    target = Path(path).expanduser()
    payload = build_run_session(
        session,
        guid=guid,
        machine_id=machine_id,
        user_agent=user_agent,
        storefront=storefront,
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    fd, tmp_name = tempfile.mkstemp(prefix=".session-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


def read_run_session_dict(
    path: Path | str,
    *,
    default_agent: str = DEFAULT_AGENT,
    default_storefront: str = DEFAULT_STOREFRONT,
) -> dict:
    """Read a flat or nested session JSON file and normalize it for StoreSession.from_dict."""
    target = Path(path).expanduser()
    if not target.exists():
        raise ConfigError("missing store state: " + str(target))
    data = json.loads(target.read_text(encoding="utf-8"))
    return to_store_session_dict(
        data,
        default_agent=default_agent,
        default_storefront=default_storefront,
    )


_HEX12_RE = re.compile(r"^[0-9a-fA-F]{12}$")
_UUID36_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_GUID_LEN = 111
_STORE_GUID_LEN = 12
_DEVICE_ID_LEN = 36
RELOGIN_GUIDANCE = (
    "Session expired or invalid. Next: run `hiro login --email <email> --state <state> "
    "--store-state <store_state>` to create a fresh session.json."
)
INCOMPLETE_SESSION_GUIDANCE = (
    "Session file is missing required fields (dsid or passwordToken). Next: run `hiro login --email <email> "
    "--state <state> --store-state <store_state>` to generate a valid session."
)


def classify_guid_shape(value: str | None) -> str:
    """Classify GUID/device identifier shape without exposing its value."""
    if not value:
        return "absent"
    if len(value) == _GUID_LEN and value.count(".") == 5:
        return "wrapper-111"
    if len(value) == _STORE_GUID_LEN and _HEX12_RE.match(value):
        return "store-12hex"
    if len(value) == _DEVICE_ID_LEN and _UUID36_RE.match(value):
        return "device-id-36"
    return f"unknown(len={len(value)})"


def describe_guid(value: str | None) -> dict:
    """Return non-secret GUID shape metadata."""
    raw = str(value or "").strip()
    return {
        "present": bool(raw),
        "length": len(raw),
        "shape": classify_guid_shape(raw),
    }


def resolve_session_target(
    path: str | Path | None = None,
    *,
    session: str | Path | None = None,
    state: str | Path = "state",
) -> Path:
    """Resolve target session.json path from positional arg, --session, or --state."""
    if path is not None and session is not None:
        raise ConfigError("provide either positional path or --session, not both")
    if session is not None:
        return Path(session).expanduser()
    if path is not None:
        candidate = Path(path).expanduser()
        if candidate.is_dir():
            return candidate / DEFAULT_SESSION_FILENAME
        return candidate
    return Path(state).expanduser() / DEFAULT_SESSION_FILENAME


def summarize_session_file(
    path: Path | str,
    *,
    now: float | None = None,
) -> dict:
    """Summarize a local session JSON file with zero credential values."""
    target = Path(path).expanduser()
    if not target.exists():
        raise ConfigError(
            f"Store session file does not exist: {target}. Next: run `hiro login` to generate session.json."
        )
    if target.is_dir():
        raise ConfigError(f"store session path is a directory, expected a file: {target}")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ConfigError(f"invalid store session file {target}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("store session file must contain a JSON object")

    if "account" in raw:
        session_format = "store"
        raw_account = raw.get("account")
        account: dict[str, Any] = raw_account if isinstance(raw_account, dict) else {}
        dsid = account.get("dsPersonId", "")
        password_token = account.get("passwordToken", "")
    elif any(k in raw for k in ("dsid", "passwordToken", "password_token")):
        session_format = "flat"
        dsid = raw.get("dsid", "")
        password_token = (
            raw.get("passwordToken")
            if raw.get("passwordToken") is not None
            else raw.get("password_token", "")
        )
    else:
        session_format = "unknown"
        dsid = ""
        password_token = ""

    guid = str(raw.get("guid") or "")
    machine_id = str(raw.get("machine_id") or raw.get("machineId") or "")
    storefront = str(raw.get("storefront") or DEFAULT_STOREFRONT)
    user_agent = str(raw.get("userAgent") or raw.get("user_agent") or DEFAULT_AGENT)
    raw_cookies = raw.get("cookies") if "cookies" in raw else raw.get("cookie")
    cookies = normalize_cookies(raw_cookies)

    current_time = time.time() if now is None else float(now)
    domains: set[str] = set()
    expired_count = 0
    for item in cookies:
        domain = str(item.get("domain") or "").strip()
        if domain:
            domains.add(domain)
        expires = item.get("expires")
        if isinstance(expires, (int, float)) and not isinstance(expires, bool):
            if float(expires) <= current_time:
                expired_count += 1

    has_dsid = bool(str(dsid or "").strip())
    has_password_token = bool(str(password_token or "").strip())
    has_machine_id = bool(machine_id.strip())
    cookie_count = len(cookies)
    ready = bool(has_dsid and (has_password_token or cookie_count > 0))

    return {
        "path": str(target),
        "exists": True,
        "format": session_format,
        "ready": ready,
        "storefront": storefront,
        "user_agent": user_agent,
        "guid": describe_guid(guid),
        "has_dsid": has_dsid,
        "has_password_token": has_password_token,
        "has_machine_id": has_machine_id,
        "cookies": {
            "count": cookie_count,
            "domains": sorted(domains),
            "expired_count": expired_count,
        },
        "subscription": evaluate_subscription_status(raw, now=current_time, source="session"),
        "amp_tokens": {
            "has_media_user_token": bool(extract_session_amp_tokens(raw)["media_user_token"]),
            "has_api_token": bool(extract_session_amp_tokens(raw)["api_token"]),
            "api_token_expires_at": extract_session_amp_tokens(raw)["api_token_expires_at"],
            "acquired_at": extract_session_amp_tokens(raw)["acquired_at"],
        },
    }


def _resolve_optional_store_profile(
    session_path: Path,
    *,
    store_state: str | Path | None = None,
    state: str | Path = "state",
):
    from .backends.port import load_profile, validate_store_profile

    if store_state is not None:
        dev_file = Path(store_state).expanduser() / "device.json"
        if not dev_file.is_file():
            raise ConfigError(
                "Store state directory is missing device.json: "
                + str(dev_file)
                + ". Next: provision a store profile with `hiro device new` or pass --store-state <dir>."
            )
        profile = load_profile(dev_file)
        try:
            validate_store_profile(profile)
        except Exception as exc:
            raise ConfigError(str(exc)) from exc
        return profile

    candidates = [session_path.parent / "device.json", Path(state).expanduser() / "device.json"]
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
    return None


def _decode_probe_body(body: bytes) -> Any:
    trimmed = body.lstrip()
    if trimmed[:1] in (b"{", b"["):
        return json.loads(trimmed.decode("utf-8"))
    if trimmed[:1] == b"<":
        return plistlib.loads(body)
    raise ValueError("unrecognized store probe response")


def _evaluate_probe_response(response: Any) -> tuple[bool, str, str | None]:
    http_status = int(getattr(response, "status", 0) or 0)
    if http_status in (401, 403):
        return False, "expired", f"HTTP {http_status}"
    if http_status != 200:
        return False, "invalid", f"HTTP {http_status}"
    body = getattr(response, "body", b"") or b""
    if not body.strip():
        return True, "valid", None
    try:
        doc = _decode_probe_body(body)
    except Exception:
        return False, "invalid", "unrecognized store probe response"
    if not isinstance(doc, dict):
        return False, "invalid", "unexpected non-dictionary store probe response"
    failure = str(doc.get("failureType") or "").strip()
    raw_code = doc.get("errorCode")
    error_code = str(raw_code).strip() if raw_code is not None else ""
    doc_status = doc.get("status")
    if failure or (error_code and error_code != "0"):
        reason = f"store rejected session (failure={failure or '-'}, errorCode={error_code or '-'})"
        hint = service_error_hint(error_code, failure, doc_status)
        if hint:
            reason += f" — {hint}"
        return False, "expired", reason
    if doc_status is not None and not isinstance(doc_status, bool) and doc_status != 0:
        reason = f"store rejected session (status={doc_status})"
        hint = service_error_hint(doc_status)
        if hint:
            reason += f" — {hint}"
        return False, "expired", reason
    return True, "valid", None


def check_session_online(
    path: Path | str,
    *,
    store_state: str | Path | None = None,
    state: str | Path = "state",
    http: Any = None,
    clock: Any = None,
    proxy: str | None = None,
    cafile: str | None = None,
    insecure: bool = False,
    timeout: float = 15.0,
    retries: int = 2,
    endpoint: str = "account-flags",
    bag_url: str | None = None,
    max_requests: int = 2,
) -> dict:
    """Perform a lightweight (<=2 requests) online check of session validity."""
    from .auth_types import SessionProfile
    from .backends.port import STORE_BAG_URL, StoreClient, StoreSession
    from .errors import HiroError
    from .log import get_logger, sanitize_url
    from .net import Clock, HttpClient

    target = Path(path).expanduser()
    summary = summarize_session_file(target)
    if not summary["has_dsid"] or not summary["has_password_token"]:
        return {
            "path": str(target),
            "valid": False,
            "status": "incomplete",
            "endpoint": endpoint,
            "requests": 0,
            "http_status": None,
            "storefront": summary["storefront"],
            "guid_shape": summary["guid"]["shape"],
            "used_device_profile": False,
            "reason": "missing dsid or passwordToken in session",
            "guidance": INCOMPLETE_SESSION_GUIDANCE,
        }

    raw_dict = read_run_session_dict(target)
    if "guid" not in raw_dict:
        raw_dict["guid"] = ""
    store_session = StoreSession.from_dict(raw_dict)
    profile = _resolve_optional_store_profile(target, store_state=store_state, state=state)

    if clock is None:
        clock_obj = Clock()
        now_fn = clock_obj.now
    elif callable(clock):
        clock_obj = clock
        now_fn = clock
    else:
        clock_obj = clock
        now_fn = clock.now

    if http is None:
        http_client = HttpClient(
            clock_obj,
            timeout=timeout,
            proxy=proxy,
            cafile=cafile,
            insecure=insecure,
            retries=retries,
        )
        raw_http = lambda url, body=b"", headers=None, method="POST": http_client.request(
            method, url, headers=headers, body=body or None
        )
    elif callable(http):
        raw_http = http
    else:
        raw_http = lambda url, body=b"", headers=None, method="POST": http.request(
            method, url, headers=headers, body=body or None
        )

    http_log = get_logger("http")
    request_count = 0

    def counted_http(url: str, body: bytes = b"", headers: dict | None = None, method: str = "POST"):
        nonlocal request_count
        if request_count >= max_requests:
            raise NetError(f"session check exceeded request budget ({max_requests})")
        request_count += 1
        t0 = time.monotonic()
        resp = raw_http(url, body, headers, method)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        http_log.debug(
            "HTTP {} {} -> {} ({} B, {:.0f}ms)",
            str(method).upper(),
            sanitize_url(str(url)),
            getattr(resp, "status", None),
            len(getattr(resp, "body", b"") or b""),
            elapsed_ms,
        )
        return resp

    resolved_bag = bag_url or STORE_BAG_URL
    ua = store_session.user_agent or DEFAULT_AGENT
    if profile is not None:
        client = StoreClient(
            counted_http,
            profile=profile,
            sap=None,
            clock=now_fn,
            user_agent=ua,
            bag_url=resolved_bag,
        )
    else:
        sp = SessionProfile(
            guid=store_session.guid or "0",
            machine_id=str(store_session.machine_id or ""),
            storefront=store_session.storefront,
            user_agent=ua,
        )
        client = StoreClient(
            counted_http,
            guid=sp.store_id or "0",
            machine_id_header=sp.machine_id_header(),
            otp_header=sp.otp_header,
            sap=None,
            clock=now_fn,
            user_agent=ua,
            bag_url=resolved_bag,
        )

    try:
        response = client.request(
            store_session,
            endpoint,
            b"",
            "GET",
            {"Accept": "application/json, text/xml, */*"},
        )
    except HiroError:
        raise
    except Exception as exc:
        return {
            "path": str(target),
            "valid": False,
            "status": "error",
            "endpoint": endpoint,
            "requests": request_count,
            "http_status": None,
            "storefront": store_session.storefront,
            "guid_shape": summary["guid"]["shape"],
            "used_device_profile": profile is not None,
            "reason": str(exc),
            "guidance": RELOGIN_GUIDANCE,
        }

    http_status = int(getattr(response, "status", 0) or 0)
    valid, status_label, reason = _evaluate_probe_response(response)
    return {
        "path": str(target),
        "valid": valid,
        "status": status_label,
        "endpoint": endpoint,
        "requests": request_count,
        "http_status": http_status,
        "storefront": store_session.storefront,
        "guid_shape": summary["guid"]["shape"],
        "used_device_profile": profile is not None,
        "reason": reason,
        "guidance": None if valid else RELOGIN_GUIDANCE,
    }


SESSION_EXPIRED_CODES = frozenset({
    "2002",
    "2019",
    "2034",
    "2042",
    "2059",
    "5000",
    "5002",
    "9006",
    "9610",
    "-5000",
    "401",
})
NON_EXPIRED_SERVICE_CODES = frozenset({"3058", "-29004", "-22947", "5113", "3077", "3046"})
# Playback/authorization service codes describe content/storefront eligibility, never
# an expired login session; a precheck must surface them as a clear error.
PLAYBACK_AUTH_CODES = frozenset({"5113", "3077", "3046", "3006"})
_HTTP_STATUS_RE = re.compile(r"\bHTTP\s+(\d{3})\b", re.IGNORECASE)


def _clean_code(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return ""
    return str(value).strip()

def _doc_service_codes(doc: dict | None) -> set[str]:
    """Return the non-zero service/status codes carried by a store document."""
    if not isinstance(doc, dict):
        return set()
    codes: set[str] = set()
    for key in ("failureType", "errorCode", "status"):
        code = _clean_code(doc.get(key))
        if code and code != "0":
            codes.add(code)
    return codes


def _playback_authorization_reason(code: str, source: str | None) -> str:
    """Return a clear playback/authorization refusal reason for a known service code."""
    from .errors import service_error_hint

    labels = {
        "5113": "FairPlay subscription keybag/sbsync refresh refused",
        "3077": "playback asset unavailable for this account or storefront",
        "3046": "item playback not permitted in this storefront/region",
        "3006": "account authorization refused for playback",
    }
    label = labels.get(code, "playback authorization refused")
    base = f"playback/authorization error (failure={code}, source={source or 'none'}): {label}"
    hint = service_error_hint(code)
    return f"{base} - {hint}" if hint else base

def classify_session_failure(
    *,
    doc: dict | None = None,
    http_status: int | None = None,
    error: BaseException | None = None,
) -> dict | None:
    """Classify whether an HTTP status, store document, or error indicates an expired session."""
    if http_status in (401, 403):
        return {
            "expired": True,
            "reason": f"HTTP {http_status}",
            "http_status": int(http_status),
            "failure_type": "",
            "error_code": "",
        }

    if isinstance(doc, dict):
        failure = _clean_code(doc.get("failureType"))
        error_code = _clean_code(doc.get("errorCode"))
        doc_status = _clean_code(doc.get("status"))
        codes = {c for c in (failure, error_code, doc_status) if c}
        if codes & NON_EXPIRED_SERVICE_CODES:
            return None
        if codes & SESSION_EXPIRED_CODES:
            f_disp = failure or "-"
            e_disp = error_code or "-"
            return {
                "expired": True,
                "reason": f"store rejected session (failure={f_disp}, errorCode={e_disp})",
                "http_status": http_status,
                "failure_type": failure,
                "error_code": error_code,
            }
        # Only an explicit SESSION_EXPIRED_CODES hit (or 401/403 handled above) marks
        # the session expired. A non-session service failure such as a 5113 playback
        # refusal is NOT an expired login; the caller reports it as a clear service
        # error instead of triggering the misleading "Session expired ... relogin".

    if error is not None:
        message = str(error)
        lowered = message.lower()
        if "fps certificate" in lowered:
            return None
        detail = getattr(error, "detail", None)
        detail_dict = detail if isinstance(detail, dict) else {}
        err_codes = {
            c
            for c in (
                _clean_code(detail_dict.get("failure_type")),
                _clean_code(detail_dict.get("failureType")),
                _clean_code(detail_dict.get("error_code")),
                _clean_code(detail_dict.get("errorCode")),
                _clean_code(detail_dict.get("code")),
                _clean_code(detail_dict.get("status")),
            )
            if c
        }
        if err_codes & NON_EXPIRED_SERVICE_CODES:
            return None
        detected_status: int | None = None
        for key in ("http_status", "status"):
            raw = detail_dict.get(key)
            if isinstance(raw, int) and not isinstance(raw, bool) and raw in (401, 403):
                detected_status = raw
                break
        if detected_status is None:
            match = _HTTP_STATUS_RE.search(message)
            if match:
                parsed = int(match.group(1))
                if parsed in (401, 403):
                    detected_status = parsed
        if detected_status in (401, 403):
            return {
                "expired": True,
                "reason": f"HTTP {detected_status}",
                "http_status": detected_status,
                "failure_type": "",
                "error_code": "",
            }
        if err_codes & SESSION_EXPIRED_CODES:
            code_val = sorted(err_codes & SESSION_EXPIRED_CODES)[0]
            return {
                "expired": True,
                "reason": f"store rejected session (code={code_val})",
                "http_status": None,
                "failure_type": _clean_code(detail_dict.get("failure_type") or detail_dict.get("failureType")),
                "error_code": code_val,
            }
    return None


def build_relogin_command(
    *,
    state: str | Path = "state",
    store_state: str | Path | None = None,
    session_path: str | Path | None = None,
) -> str:
    """Build a copy-pasteable, credential-free `hiro login` command for relogin guidance."""
    parts = [
        "hiro login --email <email>",
        f"--state {state}",
    ]
    effective_store = store_state if store_state is not None else state
    parts.append(f"--store-state {effective_store}")
    if session_path is not None:
        parts.append(f"--session-out {session_path}")
    return " ".join(parts)


def inspect_relogin_readiness(
    *,
    state: str | Path = "state",
    store_state: str | Path | None = None,
    session_path: str | Path | None = None,
    email: str | None = None,
    password_file: str | Path | None = None,
    has_password_provider: bool = False,
) -> dict:
    """Inspect whether local state and caller inputs can perform automatic relogin (zero secrets)."""
    resolved_session = resolve_session_target(session=session_path, state=state)
    has_store_profile = False
    store_profile_error: str | None = None
    try:
        profile = _resolve_optional_store_profile(
            resolved_session,
            store_state=store_state,
            state=state,
        )
        has_store_profile = profile is not None
        if not has_store_profile:
            store_profile_error = "No valid store device profile (device.json) found"
    except ConfigError as exc:
        store_profile_error = str(exc)

    has_email = bool(isinstance(email, str) and email.strip())
    password_file_ok = False
    password_file_error: str | None = None
    if password_file is not None:
        pf = Path(password_file).expanduser()
        if pf.is_file():
            password_file_ok = True
        else:
            password_file_error = f"Password file does not exist or is unreadable: {pf}"
    has_password_source = password_file_ok or bool(has_password_provider)

    missing: list[str] = []
    if not has_store_profile:
        missing.append("store_profile")
    if not has_email:
        missing.append("email")
    if not has_password_source:
        missing.append("password")

    command = build_relogin_command(
        state=state,
        store_state=store_state,
        session_path=session_path,
    )
    return {
        "has_store_profile": has_store_profile,
        "store_profile_error": store_profile_error,
        "has_email": has_email,
        "has_password_source": has_password_source,
        "password_file_error": password_file_error,
        "can_auto_relogin": has_store_profile and has_email and has_password_source,
        "missing": missing,
        "command": command,
    }


def format_session_expired_guidance(
    failure_info: dict,
    readiness: dict,
    *,
    relogin_requested: bool = False,
) -> str:
    """Format clear diagnosis and one-line relogin guidance when a session expires mid-run."""
    reason = str(failure_info.get("reason") or "session expired")
    command = str(readiness.get("command") or RELOGIN_GUIDANCE)
    if not readiness.get("has_store_profile"):
        detail = readiness.get("store_profile_error") or "missing valid store device profile"
        return (
            f"Session expired ({reason}) and no reusable store device profile was found ({detail}). "
            "Next: prepare a store profile with `hiro device new` or `hiro device import`, then run "
            f"`{command}` to sign in again."
        )
    if relogin_requested:
        missing_parts: list[str] = []
        if not readiness.get("has_email"):
            missing_parts.append("--email <email>")
        if not readiness.get("has_password_source"):
            if readiness.get("password_file_error"):
                missing_parts.append(str(readiness["password_file_error"]))
            else:
                missing_parts.append("--password-file <path> (or interactive password prompt)")
        missing_desc = ", ".join(missing_parts) or "credentials"
        return (
            f"Session expired ({reason}); --relogin is enabled but required credentials are missing ({missing_desc}). "
            f"Next: supply the missing option(s) and retry, or run `{command}` manually (passwords are never cached)."
        )
    return (
        f"Session expired ({reason}); a usable store device profile is available. "
        f"Next: run `{command}` to sign in again, or pass "
        "`--relogin --email <email> --password-file <path>` (or enter the password interactively) to `hiro run`."
    )


SUBSCRIPTION_STATUS_ENDPOINT = "getSubscriptionStatusSrv"
ACCOUNT_FLAGS_ENDPOINT = "account-flags"
_SUB_ACTIVE_STATES = frozenset({"enabled", "active", "subscribed", "trial", "in_trial", "grace_period"})
_SUB_EXPIRED_STATES = frozenset({"expired", "lapsed", "billing_retry_expired"})
_SUB_INACTIVE_STATES = frozenset({
    "disabled",
    "inactive",
    "none",
    "not_subscribed",
    "notsubscribed",
    "unsubscribed",
    "canceled",
    "cancelled",
    "revoked",
    "suspended",
})
_SAFE_ACCOUNT_FLAG_KEYS = (
    "isDisabledAccount",
    "isRestrictedAccount",
    "isInBadCredit",
    "isInRestrictedRegion",
    "isManagedAccount",
    "underThirteen",
    "hasAgreedToTerms",
    "isInFamily",
    "hasSubscriptionFamilySharingEnabled",
)
_RESTRICTED_ACCOUNT_FLAG_LABELS = (
    ("isDisabledAccount", "account disabled"),
    ("isRestrictedAccount", "account restricted"),
    ("isInBadCredit", "account billing/payment issue"),
    ("isInRestrictedRegion", "account in restricted region"),
)
_SAFE_MUSIC_SUB_KEYS = (
    "status",
    "reason",
    "expirationDate",
    "isAutoRenewEnabled",
    "isInFreeTrial",
    "isInFreePeriod",
    "isFamilySubscription",
    "isPurchaser",
    "isActive",
    "isSubscribed",
    "active",
    "subscribed",
)


def _sanitize_account_flags(raw: Any) -> dict[str, bool]:
    """Extract only non-sensitive boolean account-availability flags."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, bool] = {}
    for key in _SAFE_ACCOUNT_FLAG_KEYS:
        val = raw.get(key)
        if isinstance(val, bool):
            out[key] = val
    return out


def _sanitize_subscription_status(raw: Any) -> dict[str, Any]:
    """Retain only credential-free subscription status fields suitable for session.json."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    top_status = raw.get("status")
    if isinstance(top_status, (str, int)) and not isinstance(top_status, bool):
        out["status"] = top_status
    for key in (
        "isSubscribed",
        "isActive",
        "active",
        "subscribed",
        "isFamilySubscription",
        "isPurchaser",
    ):
        if isinstance(raw.get(key), bool):
            out[key] = raw[key]
    if raw.get("expirationDate") is not None:
        exp = _parse_epoch_seconds(raw.get("expirationDate"))
        if exp is not None:
            out["expirationDate"] = int(round(exp * 1000))
    music_block = raw.get("music")
    if isinstance(music_block, dict):
        clean_music: dict[str, Any] = {}
        for key in _SAFE_MUSIC_SUB_KEYS:
            val = music_block.get(key)
            if val is None:
                continue
            if isinstance(val, (bool, int, float)):
                clean_music[key] = val
            elif isinstance(val, str) and len(val) <= 64 and "@" not in val:
                clean_music[key] = val
        if clean_music:
            out["music"] = clean_music
    family = raw.get("family")
    if isinstance(family, dict) and isinstance(family.get("hasFamily"), bool):
        out["family"] = {"hasFamily": family["hasFamily"]}
    terms = raw.get("terms")
    if isinstance(terms, list):
        clean_terms: list[dict[str, Any]] = []
        for item in terms[:4]:
            if not isinstance(item, dict):
                continue
            entry: dict[str, Any] = {}
            if isinstance(item.get("type"), str) and len(item["type"]) <= 32:
                entry["type"] = item["type"]
            for num_key in ("agreedToTerms", "latestTerms"):
                if isinstance(item.get(num_key), int) and not isinstance(item.get(num_key), bool):
                    entry[num_key] = item[num_key]
            if entry:
                clean_terms.append(entry)
        if clean_terms:
            out["terms"] = clean_terms
    return out


def _parse_epoch_seconds(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            num = float(text)
        except ValueError:
            return None
    else:
        return None
    if num <= 0:
        return None
    # Store endpoints commonly report 13-digit epoch milliseconds.
    if num > 1e11:
        return num / 1000.0
    return num


def _optional_bool_field(mapping: Any, key: str) -> bool | None:
    if not isinstance(mapping, dict):
        return None
    val = mapping.get(key)
    return val if isinstance(val, bool) else None


def evaluate_subscription_status(
    doc: dict | None,
    *,
    now: float | None = None,
    source: str | None = None,
) -> dict[str, Any]:
    """Evaluate subscription and account-availability status from session/endpoint payloads."""
    current_time = time.time() if now is None else float(now)
    result: dict[str, Any] = {
        "state": "unknown",
        "active": None,
        "raw_status": None,
        "expires_at": None,
        "reason": None,
        "source": source,
        "is_family": False,
    }
    if not isinstance(doc, dict):
        return result

    raw_account = doc.get("account")
    account_block: dict[str, Any] = raw_account if isinstance(raw_account, dict) else {}
    flags = doc.get("accountFlags") if isinstance(doc.get("accountFlags"), dict) else None
    if flags is None and isinstance(account_block.get("accountFlags"), dict):
        flags = account_block.get("accountFlags")
    if isinstance(flags, dict):
        flagged = [
            f"{key}({label})"
            for key, label in _RESTRICTED_ACCOUNT_FLAG_LABELS
            if flags.get(key) is True
        ]
        if flagged:
            result["state"] = "restricted"
            result["active"] = False
            result["raw_status"] = "restricted"
            result["reason"] = "accountFlags restricted: " + ", ".join(flagged)
            return result

    sub_root = doc.get("subscriptionStatus") if isinstance(doc.get("subscriptionStatus"), dict) else None
    if sub_root is None and isinstance(account_block.get("subscriptionStatus"), dict):
        sub_root = account_block.get("subscriptionStatus")
    if sub_root is None:
        sub_root = doc

    music_block = sub_root.get("music") if isinstance(sub_root.get("music"), dict) else None
    candidate = music_block if music_block is not None else sub_root

    # Detect Family Sharing / shared-member entitlements. For Family Sharing
    # members (isFamilySubscription=True or isPurchaser=False) and live
    # subscription status replies, Apple frequently returns status="Enabled"
    # alongside a historical/past expirationDate from an earlier individual or
    # bundle cycle. Do not override Apple's authoritative Enabled status to
    # expired in those cases.
    is_family = (
        _optional_bool_field(candidate, "isFamilySubscription") is True
        or _optional_bool_field(sub_root, "isFamilySubscription") is True
    )
    is_purchaser = _optional_bool_field(candidate, "isPurchaser")
    if is_purchaser is None and candidate is not sub_root:
        is_purchaser = _optional_bool_field(sub_root, "isPurchaser")
    if is_family:
        result["is_family"] = True
    trust_active_over_past_expiry = (
        source in (SUBSCRIPTION_STATUS_ENDPOINT, ACCOUNT_FLAGS_ENDPOINT)
        or is_family
        or is_purchaser is False
    )

    expires_at = _parse_epoch_seconds(candidate.get("expirationDate"))
    if expires_at is None and candidate is not sub_root:
        expires_at = _parse_epoch_seconds(sub_root.get("expirationDate"))
    result["expires_at"] = expires_at

    raw_status_val = candidate.get("status")
    raw_status = raw_status_val.strip() if isinstance(raw_status_val, str) and raw_status_val.strip() else None
    result["raw_status"] = raw_status
    raw_reason = candidate.get("reason")
    reason_text = raw_reason.strip() if isinstance(raw_reason, str) and raw_reason.strip() else None

    if raw_status is not None:
        lowered = raw_status.lower()
        if lowered in _SUB_ACTIVE_STATES:
            if expires_at is not None and expires_at <= current_time:
                if trust_active_over_past_expiry:
                    result["expires_at"] = None
                else:
                    result["state"] = "expired"
                    result["active"] = False
                    result["reason"] = reason_text or f"subscription expired (status={raw_status})"
                    return result
            result["state"] = "active"
            result["active"] = True
            result["reason"] = reason_text
            return result
        if lowered in _SUB_EXPIRED_STATES:
            result["state"] = "expired"
            result["active"] = False
            result["reason"] = reason_text or f"subscription status={raw_status}"
            return result
        if lowered in _SUB_INACTIVE_STATES:
            result["state"] = "inactive"
            result["active"] = False
            result["reason"] = reason_text or f"subscription status={raw_status}"
            return result

    for bool_key in ("isSubscribed", "isActive", "active", "subscribed"):
        flag = candidate.get(bool_key)
        if isinstance(flag, bool):
            if not flag:
                result["state"] = "inactive"
                result["active"] = False
                result["raw_status"] = result["raw_status"] or f"{bool_key}=false"
                result["reason"] = reason_text or f"{bool_key}=false"
                return result
            if expires_at is not None and expires_at <= current_time:
                if trust_active_over_past_expiry:
                    result["expires_at"] = None
                else:
                    result["state"] = "expired"
                    result["active"] = False
                    result["raw_status"] = result["raw_status"] or f"{bool_key}=true(expired)"
                    result["reason"] = reason_text or "subscription expirationDate has passed"
                    return result
            result["state"] = "active"
            result["active"] = True
            result["raw_status"] = result["raw_status"] or f"{bool_key}=true"
            result["reason"] = reason_text
            return result

    if expires_at is not None and expires_at <= current_time:
        result["state"] = "expired"
        result["active"] = False
        result["reason"] = reason_text or "subscription expirationDate has passed"
        return result

    return result


def format_subscription_error(info: dict[str, Any]) -> str:
    """Format a clear subscription precheck error distinct from 3058/5113 dispatch failures."""
    state = str(info.get("state") or "inactive")
    raw_status = info.get("raw_status")
    reason = info.get("reason")
    expires_at = info.get("expires_at")
    source = info.get("source") or "session"
    detail_parts: list[str] = [f"source={source}"]
    if raw_status:
        detail_parts.append(f"status={raw_status}")
    if isinstance(expires_at, (int, float)) and expires_at > 0:
        detail_parts.append(f"expired_at={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(expires_at))}")
    if reason and str(reason) != f"subscription status={raw_status}":
        detail_parts.append(str(reason))
    detail = ", ".join(detail_parts)
    if state == "expired":
        headline = "Subscription precheck failed: subscription has expired"
    elif state == "restricted":
        headline = "Subscription precheck failed: account is restricted"
    elif state == "authorization_refused":
        headline = "Subscription precheck failed: playback authorization refused"
    elif state == "service_error":
        headline = "Subscription precheck failed: playback service error"
    else:
        headline = "Subscription precheck failed: no active subscription"
    return (
        f"{headline} ({detail}); aborted before subPlaybackDispatch "
        "(account/subscription eligibility failure, distinct from 3058 device slot limit or 5113 playback refusal). "
        "Next: verify your subscription status and run `hiro login` to refresh the session, or pass `--skip-precheck` to bypass."
    )


def precheck_subscription(
    client: Any,
    session: Any,
    *,
    now: float | None = None,
    allow_online: bool = True,
    max_requests: int = 2,
) -> dict[str, Any]:
    """Run a lightweight subscription precheck before subPlaybackDispatch.

    Step 1 inspects cached subscriptionStatus/accountFlags on the session (0 requests).
    Step 2, when local status is unknown and allow_online=True, probes the real
    account-flags bag endpoint (bounded by max_requests). Session expiry is judged
    only from SESSION_EXPIRED_CODES/401/403; playback refusals (5113/3077/3046) are
    reported as clear authorization errors rather than an expired login.
    """
    current_time = time.time() if now is None else float(now)
    stale_local: dict[str, Any] | None = None
    account = getattr(session, "account", None)
    if isinstance(account, dict):
        local_eval = evaluate_subscription_status(account, now=current_time, source="session")
        if local_eval["active"] is True:
            return {**local_eval, "ok": True, "requests": 0, "skipped": False}
        if local_eval["active"] is False:
            if local_eval["state"] != "expired":
                return {**local_eval, "ok": False, "requests": 0, "skipped": False}
            # Cached session expirationDate may be stale after renewal; verify online.
            stale_local = local_eval

    if not allow_online or client is None or max_requests <= 0:
        if stale_local is not None:
            return {**stale_local, "ok": False, "requests": 0, "skipped": False}
        return {
            "ok": True,
            "state": "unknown",
            "active": None,
            "raw_status": None,
            "expires_at": None,
            "reason": None,
            "source": "session",
            "requests": 0,
            "skipped": False,
        }

    requests_used = 0
    for endpoint in (ACCOUNT_FLAGS_ENDPOINT,):
        if requests_used >= max_requests:
            break
        try:
            response = client.request(
                session,
                endpoint,
                b"",
                "GET",
                {"Accept": "application/json, text/xml, */*"},
            )
            requests_used += 1
        except Exception:
            continue

        http_status = int(getattr(response, "status", 0) or 0)
        if http_status in (401, 403):
            failure_info = classify_session_failure(http_status=http_status)
            return {
                "ok": False,
                "state": "session_expired",
                "active": None,
                "raw_status": f"HTTP {http_status}",
                "expires_at": None,
                "reason": (failure_info or {}).get("reason") or f"HTTP {http_status}",
                "source": endpoint,
                "requests": requests_used,
                "skipped": False,
                "session_expired": True,
                "failure_info": failure_info,
            }
        if http_status != 200:
            continue

        body = getattr(response, "body", b"") or b""
        if not body.strip():
            continue
        try:
            doc = _decode_probe_body(body)
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue

        failure_info = classify_session_failure(doc=doc, http_status=http_status)
        if failure_info is not None:
            return {
                "ok": False,
                "state": "session_expired",
                "active": None,
                "raw_status": failure_info.get("failure_type") or failure_info.get("error_code"),
                "expires_at": None,
                "reason": failure_info.get("reason"),
                "source": endpoint,
                "requests": requests_used,
                "skipped": False,
                "session_expired": True,
                "failure_info": failure_info,
            }

        signals = _doc_service_codes(doc)
        playback = signals & PLAYBACK_AUTH_CODES
        if playback:
            code = sorted(playback)[0]
            return {
                "ok": False,
                "state": "authorization_refused",
                "active": False,
                "raw_status": code,
                "expires_at": None,
                "reason": _playback_authorization_reason(code, endpoint),
                "source": endpoint,
                "requests": requests_used,
                "skipped": False,
            }
        if signals:
            code = sorted(signals)[0]
            return {
                "ok": False,
                "state": "service_error",
                "active": False,
                "raw_status": code,
                "expires_at": None,
                "reason": _playback_authorization_reason(code, endpoint),
                "source": endpoint,
                "requests": requests_used,
                "skipped": False,
            }

        evaluated = evaluate_subscription_status(doc, now=current_time, source=endpoint)
        if evaluated["active"] is True:
            if isinstance(account, dict):
                sanitized = _sanitize_subscription_status(doc)
                if sanitized:
                    account["subscriptionStatus"] = sanitized
            return {**evaluated, "ok": True, "requests": requests_used, "skipped": False}
        if evaluated["active"] is False:
            return {**evaluated, "ok": False, "requests": requests_used, "skipped": False}
        if endpoint == ACCOUNT_FLAGS_ENDPOINT and isinstance(doc.get("accountFlags"), dict):
            if isinstance(account, dict):
                sanitized_flags = _sanitize_account_flags(doc.get("accountFlags"))
                if sanitized_flags:
                    account["accountFlags"] = sanitized_flags
            if stale_local is not None:
                return {**stale_local, "ok": False, "requests": requests_used, "skipped": False}
            return {
                **evaluated,
                "ok": True,
                "state": "account_ok",
                "requests": requests_used,
                "skipped": False,
            }

    if stale_local is not None:
        return {**stale_local, "ok": False, "requests": requests_used, "skipped": False}

    return {
        "ok": True,
        "state": "unavailable",
        "active": None,
        "raw_status": None,
        "expires_at": None,
        "reason": "subscription precheck endpoint unavailable",
        "source": "none",
        "requests": requests_used,
        "skipped": False,
    }
