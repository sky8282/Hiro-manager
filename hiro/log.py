"""Structured stderr logging (loguru) and secret redaction for Hiro CLI and runtime."""
from __future__ import annotations

from collections.abc import Sequence
import json
import logging
import re
import sys
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from loguru import logger as _loguru_logger

LOGGER_ROOT = "hiro"
REDACTED = "<redacted>"

# Query parameter names (lowercased) whose values must never appear in logs.
_SENSITIVE_QUERY_KEYS = frozenset({
    "a",
    "access_token",
    "acl",
    "adsid",
    "auth",
    "auth_token",
    "authorization",
    "bearer",
    "ckc",
    "code",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "developer-token",
    "developer_token",
    "dsid",
    "hdnea",
    "hdnts",
    "hmac",
    "jwt",
    "kbsync",
    "key",
    "media-user-token",
    "media_user_token",
    "otp",
    "pass",
    "passwd",
    "password",
    "password_token",
    "passwordtoken",
    "pet",
    "sbsync",
    "secret",
    "session",
    "session_id",
    "sid",
    "sig",
    "signature",
    "spc",
    "spck",
    "ticket",
    "token",
    "x-dsid",
})

_SENSITIVE_QUERY_SUBSTRINGS = (
    "token",
    "secret",
    "passwd",
    "password",
    "cookie",
    "dsid",
    "auth",
    "signature",
    "session",
    "credential",
    "ticket",
    "sbsync",
    "kbsync",
    "hmac",
)

_URL_RE = re.compile(r"https?://[^\s\x27\x22<>\)\]]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_COOKIE_HEADER_RE = re.compile(r"(?i)\b((?:set-)?cookie)(\s*[:=]\s*)([^\r\n]+)")
_AKAMAI_TOKEN_RE = re.compile(r"(?i)(?:hdnts|hdnea)=[^\s&;\x27\x22]+|~hmac=[0-9a-f]{16,}")
_KV_SECRET_RE = re.compile(
    r"(?i)(?P<q1>[\x27\x22]?)"
    r"(?P<key>"
    r"password[_-]?token|password|passwd|pwd|"
    r"media[_-]user[_-]token|developer[_-]token|access[_-]token|auth[_-]token|session[_-]?token|token|"
    r"authorization|x-dsid|adsid|dsid|pet|"
    r"x-actionsignature|x-apple-amd(?:-m)?|x-apple-i-md(?:-m)?|"
    r"sbsync|kbsync|spck|secret"
    r")"
    r"(?P=q1)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<val>\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\s,;&}\]\)]+)"
)
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")
_FORMAT_BRACE_RE = re.compile(r"\{[a-zA-Z0-9_]*[:!}]")

_MANAGED_SINK_ID: int | None = None


def _is_sensitive_query_key(name: str) -> bool:
    lowered = name.strip().lower()
    if lowered in _SENSITIVE_QUERY_KEYS:
        return True
    return any(part in lowered for part in _SENSITIVE_QUERY_SUBSTRINGS)


def _looks_like_opaque_secret(value: str) -> bool:
    if not value:
        return False
    if _JWT_RE.search(value) or "hmac=" in value.lower() or "exp=" in value.lower():
        return True
    if len(value) >= 32 and re.fullmatch(r"[A-Za-z0-9._~+/=%:-]+", value):
        has_alpha = any(ch.isalpha() for ch in value)
        has_digit = any(ch.isdigit() for ch in value)
        if has_alpha and has_digit:
            return True
    return False


def sanitize_url(url: str) -> str:
    """Strip userinfo and redact sensitive query/path tokens from an HTTP(S) URL."""
    if not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return REDACTED
    if not parts.scheme or not parts.netloc:
        return url

    netloc = parts.netloc
    if "@" in netloc:
        _userinfo, hostport = netloc.rsplit("@", 1)
        netloc = f"{REDACTED}@{hostport}"

    path = _JWT_RE.sub(REDACTED, parts.path)
    path = _AKAMAI_TOKEN_RE.sub(REDACTED, path)

    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        sanitized_pairs = []
        for key, value in pairs:
            if _is_sensitive_query_key(key) or _looks_like_opaque_secret(value):
                sanitized_pairs.append((key, REDACTED))
            else:
                sanitized_pairs.append((key, value))
        query = urlencode(sanitized_pairs, doseq=True, safe="<>")

    fragment = REDACTED if parts.fragment else ""
    return urlunsplit((parts.scheme, netloc, path, query, fragment))


def mask_dsid(dsid: str | int | None) -> str:
    """Mask a DSID so the full numeric/hex identifier never appears in logs."""
    if dsid is None:
        return ""
    text = str(dsid).strip()
    if not text:
        return ""
    if text.startswith("***") or text == REDACTED:
        return text
    if len(text) <= 4:
        return REDACTED
    return f"***{text[-4:]}"


def _redact_url_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    trailing = ""
    while raw and raw[-1] in ".,;":
        trailing = raw[-1] + trailing
        raw = raw[:-1]
    return sanitize_url(raw) + trailing


def _redact_kv_match(match: re.Match[str]) -> str:
    q1 = match.group("q1")
    key = match.group("key")
    sep = match.group("sep")
    val = match.group("val")
    unquoted = val[1:-1] if (len(val) >= 2 and val[0] == val[-1] and val[0] in ("\x27", "\x22")) else val
    if unquoted == REDACTED:
        return match.group(0)
    if key.lower() in ("dsid", "x-dsid", "adsid") and unquoted.startswith("***"):
        return match.group(0)
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("\x27", "\x22"):
        replaced = val[0] + REDACTED + val[-1]
    else:
        replaced = REDACTED
    return f"{q1}{key}{q1}{sep}{replaced}"


def redact_text(text: str) -> str:
    """Redact credentials, cookies, tokens, sensitive URL params, and full DSIDs."""
    if not text:
        return text
    out = _URL_RE.sub(_redact_url_match, text)
    out = _COOKIE_HEADER_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", out)
    out = _AUTH_SCHEME_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", out)
    out = _JWT_RE.sub(REDACTED, out)
    out = _AKAMAI_TOKEN_RE.sub(REDACTED, out)
    out = _KV_SECRET_RE.sub(_redact_kv_match, out)
    return out


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a compact human-readable string."""
    value = float(max(0, int(num_bytes)))
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024.0 or unit == "GiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{int(num_bytes)} B"


def format_error(reason: str, next_step: str | None = None) -> str:
    """Format a consistent user-facing error message with cause and next step."""
    clean_reason = reason.strip().rstrip(".")
    if not next_step:
        return clean_reason
    clean_next = next_step.strip()
    return f"{clean_reason}. Next: {clean_next}"


def redact_record(record: Any) -> None:
    """Loguru patcher that scrubs secrets from log record messages in place."""
    record["message"] = redact_text(str(record["message"]))


class RedactingFilter(logging.Filter):
    """Stdlib logging filter kept for compatibility; delegates to ``redact_text``."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Scrub secrets from a stdlib log record message in place."""
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = redact_text(rendered)
        record.args = ()
        return True


def _safe_write(stream: Any, text: str) -> int:
    try:
        return int(stream.write(text))
    except UnicodeEncodeError:
        encoding = getattr(stream, "encoding", None) or "utf-8"
        safe = text.encode(encoding, errors="backslashreplace").decode(encoding, errors="replace")
        return int(stream.write(safe))


class _DynamicStderrSink:
    """Loguru sink that follows ``sys.stderr`` dynamically and reports its TTY status."""

    def write(self, message: str) -> int:
        target = sys.stderr
        out = message if self.isatty() else _ANSI_ESCAPE_RE.sub("", message)
        return _safe_write(target, out)

    def flush(self) -> None:
        flush = getattr(sys.stderr, "flush", None)
        if callable(flush):
            flush()

    def isatty(self) -> bool:
        isatty = getattr(sys.stderr, "isatty", None)
        return bool(isatty()) if callable(isatty) else False


class _PinnedStreamSink:
    """Loguru sink pinned to an explicit stream with legacy-encoding fallback."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream

    def write(self, message: str) -> int:
        return _safe_write(self._stream, message)

    def flush(self) -> None:
        flush = getattr(self._stream, "flush", None)
        if callable(flush):
            flush()

    def isatty(self) -> bool:
        isatty = getattr(self._stream, "isatty", None)
        return bool(isatty()) if callable(isatty) else False


def _format_record(record: Any) -> str:
    """Return a concise single-line loguru format template.

    Uses ``{message}`` rather than interpolating ``record["message"]`` directly so
    literal angle brackets (e.g. ``<redacted>``) are never parsed as color tags.
    """
    level_no = int(record["level"].no)
    message = str(record["message"])
    if level_no >= 40:
        if message.startswith("[ERROR]"):
            return "{message}\n"
        return "<red><bold>[ERROR]</bold></red> {message}\n"
    if level_no >= 30:
        if message.startswith("[hiro]"):
            return "{message}\n"
        return "<yellow>[hiro] [WARN]</yellow> {message}\n"
    if level_no >= 20:
        if message.startswith("[hiro]"):
            return "{message}\n"
        return "<cyan>[hiro]</cyan> {message}\n"
    return "<dim>[hiro] [DEBUG]</dim> {message}\n"


def _render_message(message: object, args: tuple[object, ...], kwargs: dict[str, object]) -> str:
    if not args and not kwargs:
        return str(message)
    text = str(message)
    if kwargs or "{}" in text or _FORMAT_BRACE_RE.search(text):
        try:
            return text.format(*args, **kwargs)
        except Exception:
            pass
    if args and "%" in text:
        try:
            return text % args
        except Exception:
            pass
    return text


class HiroLogger:
    """Loguru-backed logger supporting both ``{}`` and legacy ``%`` formatting."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._logger = _loguru_logger.bind(hiro_logger=name)

    def _emit(
        self,
        level: str,
        message: object,
        *args: object,
        exc_info: Any = None,
        **kwargs: object,
    ) -> None:
        rendered = _render_message(message, args, kwargs)
        opt_logger = self._logger.opt(depth=2, exception=exc_info) if exc_info else self._logger.opt(depth=2)
        opt_logger.log(level, "{}", rendered)

    def debug(self, message: object, *args: object, **kwargs: object) -> None:
        """Emit a DEBUG log entry."""
        self._emit("DEBUG", message, *args, **kwargs)

    def info(self, message: object, *args: object, **kwargs: object) -> None:
        """Emit an INFO log entry."""
        self._emit("INFO", message, *args, **kwargs)

    def warning(self, message: object, *args: object, **kwargs: object) -> None:
        """Emit a WARNING log entry."""
        self._emit("WARNING", message, *args, **kwargs)

    warn = warning

    def error(self, message: object, *args: object, **kwargs: object) -> None:
        """Emit an ERROR log entry."""
        self._emit("ERROR", message, *args, **kwargs)

    def critical(self, message: object, *args: object, **kwargs: object) -> None:
        """Emit a CRITICAL log entry."""
        self._emit("CRITICAL", message, *args, **kwargs)

    def exception(self, message: object, *args: object, **kwargs: object) -> None:
        """Emit an ERROR log entry with active exception info."""
        kwargs.setdefault("exc_info", True)
        self._emit("ERROR", message, *args, **kwargs)


class _InterceptHandler(logging.Handler):
    """Bridge stdlib ``logging`` records under ``hiro.*`` into loguru."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            level: str | int = _loguru_logger.level(record.levelname).name
        except ValueError:
            level = record.levelno
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        exc_info = record.exc_info if record.exc_info and record.exc_info[0] is not None else None
        _loguru_logger.bind(hiro_logger=record.name).opt(exception=exc_info).log(level, "{}", rendered)


def get_logger(name: str) -> HiroLogger:
    """Return a loguru-backed logger under the ``hiro.*`` namespace."""
    if name == LOGGER_ROOT or name.startswith(LOGGER_ROOT + "."):
        full_name = name
    else:
        full_name = f"{LOGGER_ROOT}.{name}"
    return HiroLogger(full_name)


def setup_logging(verbose: bool = False, quiet: bool = False, *, stream: Any = None) -> HiroLogger:
    """Configure Hiro stderr logging via loguru and bridge stdlib ``hiro.*`` loggers.

    - default: INFO (concise single-line stage progress)
    - verbose=True: DEBUG (includes per-request HTTP method/url/status/duration)
    - quiet=True: ERROR (errors only; takes precedence over verbose)
    - colorize=None: loguru automatically enables ANSI colors on TTY streams only
    """
    global _MANAGED_SINK_ID
    if quiet:
        level_name, stdlib_level = "ERROR", logging.ERROR
    elif verbose:
        level_name, stdlib_level = "DEBUG", logging.DEBUG
    else:
        level_name, stdlib_level = "INFO", logging.INFO

    if _MANAGED_SINK_ID is not None:
        try:
            _loguru_logger.remove(_MANAGED_SINK_ID)
        except ValueError:
            pass
        _MANAGED_SINK_ID = None

    _loguru_logger.configure(patcher=redact_record)
    sink: Any = _DynamicStderrSink() if stream is None else _PinnedStreamSink(stream)
    _MANAGED_SINK_ID = _loguru_logger.add(
        sink,
        level=level_name,
        format=_format_record,
        colorize=None,
        backtrace=False,
        diagnose=False,
    )

    root = logging.getLogger(LOGGER_ROOT)
    root.setLevel(stdlib_level)
    root.propagate = False
    for existing in list(root.handlers):
        if getattr(existing, "_hiro_managed", False):
            root.removeHandler(existing)
    bridge = _InterceptHandler()
    bridge._hiro_managed = True  # type: ignore[attr-defined]
    bridge.setLevel(stdlib_level)
    bridge.addFilter(RedactingFilter())
    root.addHandler(bridge)
    return get_logger(LOGGER_ROOT)


# Remove loguru default unredacted DEBUG sink on import; setup_logging() attaches the managed sink.
_loguru_logger.remove()
_loguru_logger.configure(patcher=redact_record)


def print_stdout(text: str) -> None:
    """Print text to stdout, falling back cleanly on strict legacy encodings."""
    try:
        print(text)
    except UnicodeEncodeError:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        safe = text.encode(encoding, errors="backslashreplace").decode(encoding, errors="replace")
        print(safe)


def print_json(payload: object) -> None:
    """Print a JSON payload to stdout with legacy-encoding fallback."""
    print_stdout(json.dumps(payload, indent=2, ensure_ascii=False))


def emit_action_output(args: object, payload: object, summary: str | Sequence[str]) -> None:
    """Emit JSON when ``--json`` is set, else emit human-readable summary unless ``--quiet``."""
    if bool(getattr(args, "json", False)):
        print_json(payload)
        return
    if bool(getattr(args, "quiet", False)):
        return
    text = summary if isinstance(summary, str) else "\n".join(line for line in summary if line)
    if text:
        print_stdout(text)
