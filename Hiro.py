import argparse
import inspect
import json
import os
import signal
import sys
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

FIXED_KEY_URI = "skd://itunes.apple.com/P000000000/s1/e1"
PREFETCH_KEY_HEX = "32b8ade1769e26b1ffb8986352793fc6"
PREFETCH_IV_HEX = "01fd9a7b55fb7021ec2a7421e38a21f7"
MAX_KEY_CACHE = 4096
MAX_INLINE_CKC = 512
INLINE_CKC_TTL = 180.0
TOKEN_CACHE_TTL = 60.0
LOCK_STUCK_SECONDS = 75.0


def _prompt(text: str, strip_both: bool = True) -> str:
    sys.stdout.write(text)
    sys.stdout.flush()
    line = sys.stdin.readline()
    if not line:
        raise EOFError("stdin closed")
    return line.strip() if strip_both else line.rstrip("\r\n")


def _configure_logging(verbose: bool) -> None:
    if not verbose:
        return
    try:
        from loguru import logger

        logger.remove()
        logger.add(sys.stderr, level="DEBUG")
    except Exception:
        pass
    import logging

    logging.basicConfig(level=logging.DEBUG)


def _create_runtime(runtime_cls, base_dir: Path, region: str | None, proxy: str | None):
    kwargs = {
        "proxy": proxy,
        "store_state": base_dir,
    }
    try:
        sig = inspect.signature(runtime_cls.create)
        params = sig.parameters
        has_varkw = any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
        if region and ("region" in params or has_varkw):
            kwargs["region"] = region
    except Exception:
        pass

    try:
        return runtime_cls.create(base_dir, **kwargs)
    except TypeError:
        kwargs.pop("region", None)
        return runtime_cls.create(base_dir, **kwargs)


def run_login(runtime_cls, base_dir: Path, region: str | None, proxy: str | None) -> int:
    rt = _create_runtime(runtime_cls, base_dir, region=region, proxy=proxy)
    try:
        email = _prompt("Apple ID / Email: ", strip_both=True)
        if not email:
            sys.stderr.write("email is empty\n")
            return 2
        password = _prompt("Password: ", strip_both=False)
        if not password:
            sys.stderr.write("password is empty\n")
            return 2

        if rt.device() is None:
            sys.stdout.write("provisioning device...\n")
            sys.stdout.flush()
            rt.provision_device(email)

        def _two_factor() -> str:
            return _prompt("2FA Code (6 digits): ", strip_both=True)

        res = rt.login(email, password, two_factor=_two_factor, store_state=base_dir)
        storefront = res.get("storefront", "") if isinstance(res, dict) else ""
        sys.stdout.write(f"login ok: storefront={storefront}\n")
        sys.stdout.flush()
        return 0
    except Exception as exc:
        dump_dir = os.environ.get("HIRO_STORE_DUMP", "").strip()
        if dump_dir:
            sys.stderr.write(f"store reply dump dir: {dump_dir}\n")
        sys.stderr.write(f"login failed: {exc}\n")
        sys.stderr.flush()
        return 1


class KeyServiceState:
    def __init__(self, runtime, base_dir: Path):
        self.runtime = runtime
        self.base_dir = base_dir
        self.lock = threading.RLock()
        self.cache_lock = threading.Lock()
        self._ctx: dict | None = None
        self._lock_depth = 0
        self._lock_since = 0.0
        self._token_cache: tuple[dict, float] | None = None
        self.key_cache: OrderedDict[str, dict] = OrderedDict()
        self.inline_ckc: OrderedDict[str, tuple[bytes, float]] = OrderedDict()

    @contextmanager
    def _upstream_guard(self):
        with self.lock:
            self._lock_depth += 1
            if self._lock_depth == 1:
                self._lock_since = time.monotonic()
            try:
                yield
            finally:
                self._lock_depth -= 1
                if self._lock_depth == 0:
                    self._lock_since = 0.0

    @property
    def ctx(self) -> dict:
        if self._ctx is None:
            with self._upstream_guard():
                if self._ctx is None:
                    self._ctx = self.runtime._prepare_run_context(
                        store_state=self.base_dir,
                        source="subplayback",
                        skip_precheck=True,
                    )
        return self._ctx

    def is_ready(self) -> bool:
        if self._ctx is None:
            return False
        since = self._lock_since
        if since > 0.0 and (time.monotonic() - since) > LOCK_STUCK_SECONDS:
            return False
        return True

    def _get_cached_key(self, uri: str) -> dict | None:
        with self.cache_lock:
            cached = self.key_cache.get(uri)
            if cached is not None:
                self.key_cache.move_to_end(uri)
            return cached

    def _set_cached_key(self, uri: str, data: dict) -> None:
        with self.cache_lock:
            self.key_cache[uri] = data
            self.key_cache.move_to_end(uri)
            while len(self.key_cache) > MAX_KEY_CACHE:
                self.key_cache.popitem(last=False)

    def _put_inline_ckc(self, adam_id: str, ckc_bytes: bytes) -> None:
        expires_at = time.monotonic() + INLINE_CKC_TTL
        with self.cache_lock:
            self.inline_ckc[adam_id] = (ckc_bytes, expires_at)
            self.inline_ckc.move_to_end(adam_id)
            while len(self.inline_ckc) > MAX_INLINE_CKC:
                self.inline_ckc.popitem(last=False)

    def _get_inline_ckc(self, adam_id: str) -> bytes | None:
        now = time.monotonic()
        with self.cache_lock:
            entry = self.inline_ckc.get(adam_id)
            if entry is None:
                return None
            ckc_bytes, expires_at = entry
            if now > expires_at:
                self.inline_ckc.pop(adam_id, None)
                return None
            return ckc_bytes

    def _del_inline_ckc(self, adam_id: str) -> None:
        with self.cache_lock:
            self.inline_ckc.pop(adam_id, None)

    def _get_cached_tokens(self) -> dict | None:
        now = time.monotonic()
        with self.cache_lock:
            if self._token_cache is None:
                return None
            data, expires_at = self._token_cache
            if now > expires_at:
                self._token_cache = None
                return None
            return data

    def _set_cached_tokens(self, data: dict) -> None:
        if not data.get("music_token"):
            return
        with self.cache_lock:
            self._token_cache = (data, time.monotonic() + TOKEN_CACHE_TTL)

    def get_tokens(self) -> dict:
        cached = self._get_cached_tokens()
        if cached is not None:
            return cached
        with self._upstream_guard():
            cached = self._get_cached_tokens()
            if cached is not None:
                return cached
            api_token, mut, _ = self.runtime._ensure_amp_lyrics_tokens(self.ctx)
            if not mut:
                api_token, mut, _ = self.runtime._ensure_amp_lyrics_tokens(
                    self.ctx, force_refresh=True
                )
            profile = self.ctx.get("store_profile")
            device_id = (
                getattr(profile, "device_id", "")
                or getattr(profile, "guid", "")
                or ""
            )
            data = {
                "music_token": mut or "",
                "developer_token": api_token or "",
                "device_id": str(device_id),
            }
            self._set_cached_tokens(data)
            return data

    def get_m3u8(self, adam_id: str) -> str:
        from hiro.subplayback import (
            content_key,
            dispatch_document,
            format_dispatch_failure,
            is_amd_clock_retryable,
            playlist_url,
        )

        with self._upstream_guard():
            client = self.ctx["client"]
            session = self.ctx["session"]
            profile = self.ctx["store_profile"]
            doc = dispatch_document(client, session, profile, adam_id)
            if is_amd_clock_retryable(doc):
                doc = dispatch_document(client, session, profile, adam_id)
            try:
                url = playlist_url(doc)
            except Exception as exc:
                msg, _ = format_dispatch_failure(doc, default_message=str(exc))
                raise RuntimeError(msg) from exc
            ckc_bytes = content_key(doc)
            if ckc_bytes:
                self._put_inline_ckc(str(adam_id), ckc_bytes)
            return url

    def get_key(self, adam_id: str, uri: str) -> dict:
        from hiro.live import request_ckc

        if uri == FIXED_KEY_URI:
            return {
                "mode": "cbcs",
                "key": PREFETCH_KEY_HEX,
                "iv": PREFETCH_IV_HEX,
                "skd_uri": uri,
                "is_prefetch": True,
            }

        cached = self._get_cached_key(uri)
        if cached is not None:
            return cached

        with self._upstream_guard():
            cached = self._get_cached_key(uri)
            if cached is not None:
                return cached
            cert, _ = self.runtime._ensure_run_certificate(self.ctx)
            client = self.ctx["client"]
            session = self.ctx["session"]
            profile = self.ctx["store_profile"]
            guid = getattr(profile, "guid", None) or session.guid or profile.store_id
            inline = self._get_inline_ckc(str(adam_id))
            mat = request_ckc(
                client,
                session,
                uri,
                str(adam_id),
                cert,
                guid,
                ckc=inline,
            )
            if inline is not None:
                self._del_inline_ckc(str(adam_id))
            data = {
                "mode": "cbcs",
                "key": mat.key.hex(),
                "iv": mat.iv.hex(),
                "skd_uri": mat.key_uri,
                "is_prefetch": False,
            }
            self._set_cached_key(uri, data)
            return data


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


def make_handler(svc: KeyServiceState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 120
        disable_nagle_algorithm = True

        def log_message(self, format, *args):
            pass

        def _send_json(self, status: int, payload: dict):
            raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                pass

        def do_GET(self):
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            try:
                if parsed.path == "/health":
                    if svc.is_ready():
                        self._send_json(200, {"code": 0, "data": {"ok": True}})
                    else:
                        self._send_json(503, {"code": 503, "msg": "not ready"})
                    return
                if parsed.path == "/token":
                    self._send_json(200, {"code": 0, "data": svc.get_tokens()})
                    return
                if parsed.path == "/m3u8":
                    adam_id = (qs.get("adamId") or [""])[0].strip()
                    if not adam_id:
                        self._send_json(400, {"code": 400, "msg": "missing adamId"})
                        return
                    m3u8_url = svc.get_m3u8(adam_id)
                    self._send_json(200, {"code": 0, "data": {"m3u8": m3u8_url}})
                    return
                if parsed.path == "/key":
                    adam_id = (qs.get("adamId") or [""])[0].strip()
                    uri = (qs.get("uri") or [""])[0].strip()
                    if not uri:
                        self._send_json(400, {"code": 400, "msg": "missing uri"})
                        return
                    data = svc.get_key(adam_id or "0", uri)
                    self._send_json(200, {"code": 0, "data": data})
                    return
                self._send_json(404, {"code": 404, "msg": "not found"})
            except Exception as exc:
                self._send_json(500, {"code": 500, "msg": str(exc)})

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime-dir", default=".")
    parser.add_argument("--base-dir", required=True)
    parser.add_argument("--region", default="cn")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=12340)
    parser.add_argument("--proxy", default=None)
    parser.add_argument("--login", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    _configure_logging(args.verbose)

    runtime_dir = Path(args.runtime_dir).resolve()
    script_dir = Path(__file__).resolve().parent
    for p in (str(runtime_dir), str(script_dir)):
        if p not in sys.path:
            sys.path.insert(0, p)

    from hiro.runtime import Runtime

    base_dir = Path(args.base_dir).expanduser().resolve()
    base_dir.mkdir(parents=True, exist_ok=True)
    proxy = args.proxy.strip() if isinstance(args.proxy, str) and args.proxy.strip() else None
    region = args.region.strip().lower() if isinstance(args.region, str) and args.region.strip() else "cn"

    if args.login:
        return run_login(Runtime, base_dir, region=region, proxy=proxy)

    rt = _create_runtime(Runtime, base_dir, region=region, proxy=proxy)
    svc = KeyServiceState(rt, base_dir)
    try:
        _ = svc.ctx
    except Exception as exc:
        sys.stderr.write(f"startup failed (session not ready): {exc}\n")
        sys.stderr.flush()
        return 1

    server = ReusableThreadingHTTPServer((args.host, args.port), make_handler(svc))

    def _handle_sigterm(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sigterm)

    sys.stdout.write(f"py-key-server listening on http://{args.host}:{args.port} (region={region})\n")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())