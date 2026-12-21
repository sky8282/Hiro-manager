"""HTTP client, retry/backoff transport, and server clock synchronization."""

from __future__ import annotations

import importlib.util
import json
import _ssl
import ssl
import threading
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime

import httpx

from .errors import NetError, ssl_error_hint
from .log import get_logger, sanitize_url

DEFAULT_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
DEFAULT_RETRIES = 2
DEFAULT_BACKOFF_BASE = 0.5
_RETRYABLE_METHODS = frozenset({'GET', 'HEAD'})
_RETRYABLE_EXCEPTIONS = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.ReadTimeout,
)
_log = get_logger('net')

_ORIGINAL_SSL_CONTEXT = ssl.SSLContext
_TRUSTSTORE_INJECTED = False


def _raw_ssl_context_cls():
    """Return the unpatched stdlib OpenSSL SSLContext class."""
    try:
        import truststore._api as truststore_api
        orig = getattr(truststore_api, '_original_SSLContext', None)
        if isinstance(orig, type):
            return orig
    except Exception:  # noqa: BLE001 - truststore is optional
        pass
    return _ORIGINAL_SSL_CONTEXT


def _try_inject_truststore() -> bool:
    """Activate truststore when installed; silently return False if unavailable."""
    global _TRUSTSTORE_INJECTED
    try:
        import truststore
    except ImportError:
        return False
    if not _TRUSTSTORE_INJECTED:
        try:
            truststore.inject_into_ssl()
            _TRUSTSTORE_INJECTED = True
        except Exception:  # noqa: BLE001 - fall back to stdlib SSL cleanly
            return False
    return True


def _set_raw_verify_mode(context: ssl.SSLContext, mode: int) -> None:
    _ssl._SSLContext.verify_mode.__set__(context, mode)  # type: ignore[attr-defined]  # CPython C getset_descriptor; typeshed stubs class attr as int


def _new_raw_ssl_context(protocol: int) -> ssl.SSLContext:
    """Create an unpatched stdlib OpenSSL SSLContext safe after truststore injection."""
    context = _raw_ssl_context_cls()(protocol)
    raw_options = _ssl._SSLContext.options.__get__(context)  # type: ignore[attr-defined]  # CPython C getset_descriptor; typeshed stubs class attr as int
    _ssl._SSLContext.options.__set__(  # type: ignore[attr-defined]  # CPython C getset_descriptor; typeshed stubs class attr as int
        context,
        raw_options | getattr(ssl, 'OP_NO_COMPRESSION', 0),
    )
    return context


def _build_ssl_context(cafile: str | None, insecure: bool) -> tuple[ssl.SSLContext, bool]:
    """Construct the SSLContext and report whether truststore is active for it."""
    if insecure:
        context = _new_raw_ssl_context(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        _set_raw_verify_mode(context, ssl.CERT_NONE)
        return context, False

    if cafile:
        context = _new_raw_ssl_context(ssl.PROTOCOL_TLS_CLIENT)
        _set_raw_verify_mode(context, ssl.CERT_REQUIRED)
        context.check_hostname = True
        context.load_verify_locations(cafile=cafile)
        return context, False

    if _try_inject_truststore():
        try:
            import truststore
            return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT), True
        except Exception:  # noqa: BLE001 - fall back to stdlib SSL cleanly
            pass

    context = _new_raw_ssl_context(ssl.PROTOCOL_TLS_CLIENT)
    _set_raw_verify_mode(context, ssl.CERT_REQUIRED)
    context.check_hostname = True
    context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    return context, False


def _http2_available() -> bool:
    return importlib.util.find_spec('h2') is not None


def _normalize_proxy(proxy: str | None) -> str | None:
    if not proxy:
        return None
    cleaned = str(proxy).strip()
    if not cleaned:
        return None
    if '://' not in cleaned:
        return 'http://' + cleaned
    return cleaned


def _is_ssl_cert_error(error: BaseException) -> bool:
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, (ssl.SSLCertVerificationError, ssl.SSLError)):
            return True
        text = str(current).lower()
        if (
            'certificate_verify_failed' in text
            or 'certificate verify failed' in text
            or 'unable to get local issuer certificate' in text
            or 'self-signed certificate' in text
            or 'self signed certificate' in text
            or 'ssl:' in text
        ):
            return True
        current = current.__cause__ or current.__context__
    return False


def _is_retryable_error(error: BaseException) -> bool:
    if not isinstance(error, _RETRYABLE_EXCEPTIONS):
        return False
    if _is_ssl_cert_error(error):
        return False
    return True


def _merge_headers(user_agent: str, headers: dict | None) -> dict[str, str]:
    defaults = (
        ('User-Agent', user_agent),
        ('Accept', '*/*'),
        ('Accept-Encoding', 'gzip, deflate'),
    )
    provided_lower = {str(key).lower() for key in headers} if headers else set()
    merged: dict[str, str] = {}
    for key, value in defaults:
        if key.lower() not in provided_lower:
            merged[key] = value
    if headers:
        for key, value in headers.items():
            merged[str(key)] = str(value)
    return merged


def _is_cached_response(raw_headers: tuple) -> bool:
    for key, value in raw_headers:
        k = str(key).lower()
        if k == 'age':
            try:
                if float(str(value).strip()) > 0:
                    return True
            except (TypeError, ValueError):
                pass
        elif k in ('x-cache', 'x-cache-status', 'x-cache-lookup'):
            if 'hit' in str(value).lower():
                return True
    return False


@dataclass(frozen=True)
class Response:
    """Immutable HTTP response container returned by :class:`HttpClient`."""
    status: int
    headers: dict
    body: bytes
    url: str
    raw_headers: tuple = ()

    def json(self):
        """Decode the response body as UTF-8 JSON, raising :class:`NetError` on failure."""
        try:
            return json.loads(self.body.decode('utf-8', 'replace'))
        except json.JSONDecodeError as error:
            raise NetError('response is not JSON', url=self.url) from error

    def text(self) -> str:
        """Decode the response body as UTF-8 text with replacement for invalid bytes."""
        return self.body.decode('utf-8', 'replace')


class Clock:
    """Thread-safe wall clock synchronized against HTTP ``Date`` response headers."""
    def __init__(self, offset: float = 0.0) -> None:
        self._lock = threading.Lock()
        self.offset = float(offset)

    def now(self) -> float:
        """Return the current estimated server Unix timestamp in seconds."""
        with self._lock:
            return time.time() + self.offset

    def update_from_headers(self, headers: dict) -> float:
        """Update and return the clock offset from an HTTP ``Date`` header if valid."""
        raw = None
        for key, value in headers.items():
            if key.lower() == 'date':
                raw = value
                break
        if not raw:
            with self._lock:
                return self.offset
        try:
            server = parsedate_to_datetime(raw).timestamp()
        except (TypeError, ValueError):
            with self._lock:
                return self.offset
        offset = server - time.time()
        with self._lock:
            self.offset = offset
            return self.offset


class HttpClient:
    """Synchronous HTTP/HTTPS client with TLS truststore support, retries, and clock tracking."""
    def __init__(self, clock: Clock | None = None, timeout: float = 30.0,
                 user_agent: str = DEFAULT_UA, proxy: str | None = None,
                 cafile: str | None = None, insecure: bool = False,
                 retries: int = DEFAULT_RETRIES,
                 backoff_base: float = DEFAULT_BACKOFF_BASE) -> None:
        if retries < 0:
            raise ValueError('retries must be >= 0')
        if backoff_base < 0:
            raise ValueError('backoff_base must be >= 0')
        self.clock = clock or Clock()
        self.timeout = timeout
        self.user_agent = user_agent
        self.retries = int(retries)
        self.backoff_base = float(backoff_base)
        self.context, self.truststore_active = _build_ssl_context(cafile, insecure)
        self.proxy = proxy
        self.http2 = _http2_available()
        normalized_proxy = _normalize_proxy(proxy)
        self._client = httpx.Client(
            verify=self.context,
            timeout=self.timeout,
            http2=self.http2,
            trust_env=True,
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
            proxy=normalized_proxy,
        )

    def close(self) -> None:
        """Close the underlying ``httpx.Client`` connection pool."""
        self._client.close()

    def __enter__(self) -> HttpClient:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def request(self, method: str, url: str, *, headers: dict | None = None,
                body: bytes | None = None, retries: int | None = None) -> Response:
        """Execute an HTTP request with retry handling for idempotent methods and clock sync."""
        method_upper = method.upper()
        merged = _merge_headers(self.user_agent, headers)
        content = None if (method_upper in ('GET', 'HEAD') and not body) else body
        follow_redirects = method_upper in ('GET', 'HEAD')
        configured_retries = self.retries if retries is None else int(retries)
        if configured_retries < 0:
            raise ValueError('retries must be >= 0')
        max_retries = configured_retries if method_upper in _RETRYABLE_METHODS else 0

        attempt = 0
        while True:
            try:
                reply = self._client.request(
                    method_upper,
                    url,
                    headers=merged,
                    content=content,
                    timeout=self.timeout,
                    follow_redirects=follow_redirects,
                )
                break
            except (httpx.HTTPError, ssl.SSLError, OSError) as error:
                if attempt < max_retries and _is_retryable_error(error):
                    delay = self.backoff_base * (2 ** attempt)
                    attempt += 1
                    _log.debug(
                        'retry %d/%d after %.2fs for %s %s (%s)',
                        attempt,
                        max_retries,
                        delay,
                        method_upper,
                        sanitize_url(url),
                        error.__class__.__name__,
                    )
                    if delay > 0:
                        time.sleep(delay)
                    continue
                if isinstance(error, httpx.TimeoutException):
                    detail = str(error) or error.__class__.__name__
                    reason = ('timeout: ' + detail)[:160]
                    raise NetError('transport failure', url=url, reason=reason) from error
                detail = (str(error) or error.__class__.__name__)[:160]
                if _is_ssl_cert_error(error):
                    hint = ssl_error_hint(truststore_available=self.truststore_active)
                    reason = f'{detail}; {hint}'
                else:
                    reason = detail
                raise NetError('transport failure', url=url, reason=reason) from error

        raw_headers = tuple(reply.headers.multi_items())
        reply_headers = dict(raw_headers)
        if not _is_cached_response(raw_headers):
            self.clock.update_from_headers(reply_headers)
        return Response(
            status=reply.status_code,
            headers=reply_headers,
            body=reply.content,
            url=url,
            raw_headers=raw_headers,
        )

    def get(self, url: str, **kwargs) -> Response:
        """Send an HTTP GET request via :meth:`request`."""
        return self.request('GET', url, **kwargs)

    def post(self, url: str, body: bytes, **kwargs) -> Response:
        """Send an HTTP POST request with a raw byte payload via :meth:`request`."""
        return self.request('POST', url, body=body, **kwargs)