# Hiro-manager

English / [简体中文](./README-CN.md)

**Hiro-manager** is a multi-region account process orchestrator and HTTP load-balancing gateway built with **Go (zero-CGO single binary)** and **Python (`Hiro.py` thin shell)**. It provides multi-tenant RBAC isolation, self-service contributor onboarding via Web PTY 2FA, EAFP fault-tolerant routing, **local-first priority when local and remote regions overlap**, persistent SQLite WAL tiered caching, Lite bidirectional key-format compatibility, and a glassmorphism web console.

## Ecosystem

- Hiro upstream: https://github.com/SyngUp/Hiro
- Companion downloader : https://github.com/sky8282/apple-music-downloader
- Companion music server bridge: https://github.com/sky8282/apple-music-subsonic-navidrome

## Folder Structure

```text
.
├── .github/
│   └── workflows/
│       └── build.yml    # GitHub Actions one-click multi-platform build (macOS/Linux/Windows) & optional Release
├── main.go              # Entrypoint, static & gateway routes, regional listeners, SIGHUP reload & graceful shutdown
├── default_config.go    # Embedded default config.yaml template & auto-generation next to binary when missing
├── embed_runtime.go     # Embeds Hiro templates and automatically generates missing files in the same directory on startup
├── types.go             # Constants, config/data models, key-format resolution, URL/IP helpers & storefront map
├── store.go             # SQLite WAL persistence and one-time legacy manager.json migration
├── auth.go              # bcrypt hashing, HMAC cookie, same-origin CSRF, RBAC, Bearer/X-Compat-Key & CORS
├── cache.go             # L1 in-memory LRU (1024) + L2 SQLite (50000) + singleflight coalescing & vacuum
├── data.go              # x86_64 white-box synthesis constants and precomputed inverse lookup tables
├── pipeline.go          # Prefetch key short-circuit, normalization & cbcs / aes128cbc / x86 GF(2) synthesis
├── catalog.go           # On-demand Apple Music Catalog probe (24h cache + web JWT fallback) for 404 recovery
├── eafp.go              # EAFP pool scheduler (local priority on region overlap, health tiers, SWRR, limits, affinity)
├── process.go           # Hiro.py cross-platform supervisor, password masking, storefront correction, /health & patrol
├── process_unix.go      # Linux / macOS PTY startup & process-group termination (SIGTERM / SIGKILL)
├── process_windows.go   # Windows standard pipe I/O forwarding & taskkill process-tree cleanup
├── telemetry.go         # 1h / 24h / 7d metric aggregation and Linux CPU / memory / network monitors
├── proxy.go             # Unified gateway, /region/{cc}/*, regional port servers & global/per-IP rate limits
├── ws.go                # Authenticated WebSocket hub, owner/role isolation & terminal forwarding
├── admin_api.go         # Auth, public onboarding, pool governance, runtime config & online probe REST API
├── index.html           # Web console (dark mode default, dual independent cards, overflow modal, xterm.js PTY)
├── style.css            # Split glassmorphism stylesheet (dark/light themes & responsive grid)
├── Hiro.py              # Python thin-shell HTTP worker (/health /status /check /token /m3u8 /key /lyrics)
├── hiro/                # Upstream Hiro core package (replace this directory to update upstream)
├── requirements.txt     # Python dependencies for Hiro.py & hiro/
├── config.yaml          # Server, wrapper & regional ports (auto-generated next to binary if missing on startup)
├── go.mod / go.sum      # Go module dependencies
├── README.md            # English documentation
├── README-CN.md         # Chinese documentation
├── instances/           # Runtime session directories (isolated per user under instances/{owner}_{region}_{port}/)
├── hiro_manager.db      # Runtime SQLite WAL database (users, processes, relays, config, L2 cache & metrics)
└── manager.json         # Legacy state file (auto-migrated once if the database has no process records)
```

## Dependencies & Building

### 1. Requirements

- **Go**: 1.21+
- **Python**: 3.10+
- **OS**: Linux (recommended for production; host CPU / memory / network stats read `/proc/*`), macOS, or Windows (AMD64 / ARM64; set `wrapper.python_bin` in `config.yaml` to `"python"` on Windows if `python3` is unavailable).

### 2. Install Python Dependencies

Install via `requirements.txt` (pass `--break-system-packages` if using system Python on Debian / Ubuntu):

```bash
python3 -m pip install --break-system-packages --upgrade -r requirements.txt
```

Or use a virtual environment (recommended for production):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade -r requirements.txt
```

`requirements.txt`:

```text
cryptography>=41.0
httpx[http2]>=0.27
loguru>=0.7
git+https://github.com/SyngUp/Kotone.git
```

> If using a venv, set `wrapper.python_bin` in `config.yaml` to the venv Python binary path (e.g., `"/path/to/.venv/bin/python3"`).

### 3. Import Apple Root CA (Linux)

```bash
echo | openssl s_client -showcerts -connect gsa.apple.com:443 2>/dev/null \
  | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{ if(/BEGIN CERTIFICATE/){a++}; out="/tmp/apple_chain_"a".pem"; print >out }'
cp /tmp/apple_chain_3.pem /usr/local/share/ca-certificates/apple-root-ca.crt
update-ca-certificates
```

### 4. Go Dependencies

With the existing `go.mod` and `go.sum`:

```bash
go mod download
```

To initialize from scratch:

```bash
go mod init Hiro-manager
go get github.com/creack/pty \
  github.com/gorilla/websocket \
  gopkg.in/yaml.v3 \
  modernc.org/sqlite \
  golang.org/x/crypto/bcrypt
go mod tidy
```

### 5. Run & Zero-CGO Static Build

```bash
# Run directly
go run . -config config.yaml

# macOS ARM64
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o Hiro-manager-darwin-arm64 .

# macOS AMD64
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o Hiro-manager-darwin-amd64 .

# Linux AMD64
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o Hiro-manager-linux-amd64 .

# Linux ARM64
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o Hiro-manager-linux-arm64 .

# Windows AMD64
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o Hiro-manager-windows-amd64.exe .

# Windows ARM64
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o Hiro-manager-windows-arm64.exe .

# Start (auto-generates a default config.yaml next to the binary if missing)
./Hiro-manager

# Or specify a configuration file
./Hiro-manager -config config.yaml
```

#### GitHub Actions One-Click Build

The repository includes `.github/workflows/build.yml`. Open **Actions → Build Hiro-manager → Run workflow** to build all 6 zero-CGO platform binaries in parallel and download them from **Artifacts**. Supplying the optional `release_tag` input (e.g., `v1.0.0`) also generates `SHA256SUMS.txt` and publishes a GitHub Release automatically.

> If `config.yaml` is missing when launching the compiled binary, a default `config.yaml` with 44 regional ports (`7001–7044`) is automatically created alongside the executable (default `admin_password` is `admin` — change it before exposing publicly).
> Keep `index.html`, `style.css`, `Hiro.py`, and `hiro/` accessible from the working directory; `main.go` serves `index.html` and `style.css` directly from disk (`Content-Type: text/css; charset=utf-8` for `style.css`).
> On Linux / macOS, send `kill -HUP <PID>` after editing `config.yaml` to hot-reload configuration, sync rate limits, and bump `cacheEpoch` without stopping running workers; on Windows, restart the binary to apply changes.

### 6. Docker Deployment (GHCR)

Check `push_docker` when running the GitHub Actions workflow to build and push multi-architecture images (`linux/amd64`, `linux/arm64`) to GHCR.

**1. Pull the Image**

```bash
docker pull ghcr.io/sky8282/hiro-manager:latest
```

**2. Copy the Binary, `Hiro.py`, and `hiro/` Directory to `/opt/hiro-manager`**

```bash
mkdir -p /opt/hiro-manager && cd /opt/hiro-manager

docker rm -f hiro-tmp 2>/dev/null || true
docker create --name hiro-tmp ghcr.io/sky8282/hiro-manager:latest
docker cp hiro-tmp:/app/Hiro-manager ./Hiro-manager
docker cp hiro-tmp:/app/Hiro.py ./Hiro.py
rm -rf ./hiro
docker cp hiro-tmp:/app/hiro ./hiro
docker rm hiro-tmp

chmod +x /opt/hiro-manager/Hiro-manager
```

**3. Generate `docker-compose.yml` (Full Directory Mount for Persistent Config & Data)**

```bash
cat > /opt/hiro-manager/docker-compose.yml <<'EOF'
services:
  hiro-manager:
    image: ghcr.io/sky8282/hiro-manager:latest
    container_name: hiro-manager
    restart: unless-stopped
    network_mode: host
    volumes:
      - /opt/hiro-manager:/app
EOF
```

**4. Common Management Commands**

```bash
# Start in foreground (logs print to terminal; press Ctrl + C to stop)
cd /opt/hiro-manager && docker compose up

# Start in background (auto-generates config and runtime data in /opt/hiro-manager on first launch)
cd /opt/hiro-manager && docker compose up -d

# Follow live logs
cd /opt/hiro-manager && docker compose logs -f

# Restart (apply changes after editing config.yaml)
cd /opt/hiro-manager && docker compose restart

# Stop container
cd /opt/hiro-manager && docker compose stop

# Stop and remove container (preserves config and data in /opt/hiro-manager)
cd /opt/hiro-manager && docker compose down
```

> To upgrade after pushing a newer image, run `docker pull ghcr.io/sky8282/hiro-manager:latest`, repeat Step 2 to update the runtime files, and run `docker compose restart` without overwriting existing configs or databases.

## Architecture & Request Flow

```text
Client / Downloader / Browser
  │
  ▼
Go Gateway (server.web_listen or regional ports)
  ├─ 1. CORS / Origin check & X-Compat-Key / Admin Auth (loopback & regional ports bypass quotas)
  ├─ 2. Prefetch Key (P000000000/s1/e1) 0ms static short-circuit (no queue, no quota, no upstream)
  ├─ 3. Tiered Cache: L1 LRU (1024) → L2 SQLite WAL (50000) → Singleflight coalescing
  ├─ 4. Rate & Concurrency Limits: per-IP concurrency/min/day + global concurrency/min (4x for valid X-Compat-Key)
  ├─ 5. EAFP Pool Scheduler (local priority on overlap → health tiers → weight/load/EWMA → affinity)
  │       ├─ Local Hiro.py Workers (127.0.0.1:<port>) ──► hiro/ & Apple upstream
  │       └─ Remote Wrapper / Lite bridge nodes, supporting N佬 public-interest nodes (HTTP/HTTPS + optional Bearer Token)
  ├─ 6. Outcome classification, Catalog 404 probe (24h cache, up to 6 concurrent regions) & failover (max 3 attempts / 18s budget)
  ├─ 7. Key normalization & on-demand output rendering (cbcs / aes128cbc / x86 GF(2) white-box)
  └─ 8. Cache write & SQLite telemetry (1h / 24h / 7d) → HTTP response
```

### Key Internals

1. **Tiered Caching & Epoch Invalidation (`cache.go` / `store.go`)**
   - `/status`: 30s (L1 only).
   - `/token`: 15s (L1 only); routed to local workers only unless `instance` is explicitly specified.
   - `/m3u8`: 900s default (`m3u8CacheSec`, L1 + L2).
   - `/lyrics`: 7 days for `200`, 1 hour negative cache for `404` (L1 + L2).
   - `/key`: 30 days (L1 + L2), deduplicated across regions by `uri`.
   - `/webplayback` and `POST /license`: no L2 cache; routed to remote relays unless `instance` is specified.
   - Changes to output toggles, default source, relays, process login/removal, or `SIGHUP` automatically bump `cacheEpoch`; manual cache purge clears both L1 and L2 entries. Cleanup runs every 5 minutes and SQLite `incremental_vacuum(256)` runs every 24 hours.

2. **Decoupled Key Pipeline (`pipeline.go` / `data.go`)**
   - Normalizes upstream `cbcs` or `aes128cbc` keys into canonical `aes128cbc` for storage, then renders on demand per `?format=` or gateway defaults:
     - `aes128cbc`: ~115 B compact Base64 format (default).
     - `cbcs`: native hex format (default on `/region/{cc}/*` and regional listener ports).
     - `x86`: pure-Go GF(2) white-box template synthesized at runtime for legacy clients.

3. **Cross-Platform Worker Supervision & Self-Healing (`Hiro.py` / `process.go` / `process_unix.go` / `process_windows.go`)**
   - `Hiro.py` maintains an in-memory key cache (`4096`), inline CKC cache from `/m3u8` (`512` entries / `180s`), token cache (`60s`), and a `75s` lock-stuck watchdog (`/health` returns `503` if stuck).
   - Linux / macOS uses `process_unix.go` (PTY + `SIGTERM` / `SIGKILL` process groups); Windows uses `process_windows.go` (stdin / stdout / stderr pipes + `taskkill /T /F` process-tree cleanup) for full zero-CGO cross-platform support.
   - Go polls `/health` every `1s` for up to `60s` on startup, then every `5s` (`2` consecutive failures drain traffic; `4` trigger kill & restart).
   - `5` crashes within `15s` pause auto-restart; a `6h` `/check` patrol marks expired sessions as `EXPIRED`; matching any string in `wrapper.restart_patterns` triggers immediate restart.

## Load Balancing & Failover

### 1. Local Priority on Overlapping Regions

- **Requests with a `region`** (e.g., `?region=cn`, `/region/cn/...`, or regional port `7001`): when both healthy local workers and remote relays (including wildcard `AUTO` relays) cover that region, **healthy, non-busy, non-denied local workers are always selected first** (load-balancing across multiple local workers in that region). Traffic overflows or fails over to remote relays only if local workers are busy, throttled, cooling down, degraded, return `404`, or fail.
- **Requests without a `region`**: remote relays whose explicit regions overlap with any healthy local worker's region are automatically held back as fallbacks; relays covering non-overlapping regions remain eligible in the primary pool.
- **Non-overlapping targeted regions**: if local only has `cn` and a remote relay covers `["cn", "us"]`, requests with `region=us` keep that relay in the primary pool without demoting it behind local `cn`.
- **Explicit `?instance=<id>`**: pins directly to the specified source.

### 2. Routing Strategies (Hot-Switchable in Console)

- **`round-robin` (EAFP Load Balancing, default)**: picks from the best health tier (`healthy` → `cooldown` → `degraded`), prefers lowest weighted in-flight load (`inFlight / weight`), breaks ties with Smooth Weighted Round-Robin (weights `1–100`) and EWMA latency (`0.7 × prev + 0.3 × cur`). Enables cross-region EAFP for `/m3u8`, `/key`, `/license`, `/webplayback`, and `/lyrics` with explicit `language`.
- **`failover` (Primary / Backup)**: tries exact-region matches, then wildcard relays, then peer regions; within the healthy tier prefers `isDefault` followed by highest weight.

### 3. Per-Source Limits, Playback Slot Protection & Quotas

- Each local or remote source can independently set `weight` (`1–100`), `maxPerMinute`, `maxConcurrency`, and `maxPlaybackConcurrency`.
- Playback routes (`/m3u8`, `/key`) default to `1` max playback concurrency on local workers (single-slot protection); remote relays default to `maxConcurrency` or `1`. If all eligible sources are only playback-busy, the gateway waits up to `2s` for a slot to free.
- Default gateway limits (bypassed on loopback and regional ports): `120 req/min`, `5000 req/day`, concurrency `8` per IP (IPv6 grouped by `/48`); global `1200 req/min`, concurrency `32`. Valid `X-Compat-Key` grants a `4x` per-client quota multiplier.

### 4. Semantic Error Classification, Backoff & Catalog Probe

| Upstream Outcome | Classification | Behavior |
| --- | --- | --- |
| `200` (and JSON `code == 0`) | `success` | Clears failure streak & deny cache, records 30m affinity, clears 60s blind suspend |
| `400` | `client-error` | Returned immediately with no retry or penalty |
| `404` | `not-found` | No health penalty; 15m per-source deny cache; 60s peer blind suspend; triggers parallel Catalog probe (max 6 regions, 4s timeout, 24h cache) for `/m3u8` and `/lyrics` |
| `429` | `rate-limited` | Cooldown via `Retry-After` (`5s–120s`, default `15s`); 3 consecutive failures escalate to degraded |
| `401` / `403` / local `503` | `hard-degraded` | Exponential backoff `60s`–`300s` |
| Other `5xx` / network / timeout | `transient-error` | Exponential backoff `10s`–`120s`; 3 consecutive failures escalate to degraded; `504` holds the global slot for `15s` |

Each request allows at most `3` attempts within an `18s` retry budget (`10s` per-attempt timeout for playback routes, `12s` otherwise).

## Authentication & Permissions (RBAC)

### Mechanisms

- **Session Cookie (`hiro_manager_session`)**: HMAC-SHA256 signed, `HttpOnly`, `SameSite=Strict`, `24h` TTL, `Secure` when served over HTTPS or `X-Forwarded-Proto: https`. Automatically derives a stable signing key from `admin_password` if `cookie_secret` is omitted.
- **CSRF Protection**: mutating requests and `/ws` upgrades enforce same-origin (`Origin` matches `Host`, `Sec-Fetch-Site` is `same-origin` or `none`).
- **Admin Bearer Token**: `Authorization: Bearer <admin_password>` grants full admin REST API access.
- **Public API `X-Compat-Key`**: accepts `admin_password` (always active) or a user's `hm_...` key (active only while that user owns at least one enabled, healthy, `RUNNING` local account).
- Leaving both `server.admin_password` and `ADMIN_PASSWORD` empty disables the admin panel (`503` on protected routes).

### Sign-In Flows

1. **Admin**: open `http://<web_listen>/` (or `/admin`), leave account blank or enter `admin`, and enter `server.admin_password`.
2. **Contributor Self-Onboarding** (requires `public_login: true`): switch to the **Contribute Apple ID** tab and complete Apple ID + password + 6-digit 2FA inside the temporary Web PTY terminal (`5` attempts / `10m` per IP, `3m` timeout, `15s` cleanup on disconnect). Passwords are masked in logs (`********`) and persisted only as **one-way `bcrypt` hashes**. On success, the region is auto-corrected from Storefront, an isolated card and `hm_...` `X-Compat-Key` are created, and a 2-minute one-time `claimCode` signs the user straight in.
3. **Returning User**: sign in with the registered Apple ID email and password.

### Admin vs Regular User Matrix

| Capability | Admin (`admin`) | Regular User (`user`) |
| --- | :---: | :---: |
| View & manage local worker cards | All accounts | Own accounts only |
| Custom port / `baseDir` / proxy / skip-login start | Allowed | Denied (auto port, isolated dir, forced 2FA login) |
| Account quota | Global `max_processes` only | `max_accounts_per_user` |
| Start / stop / restart / login / check / remove / PTY logs | All accounts | Own accounts only (control chars stripped from PTY stdin) |
| View / rotate `X-Compat-Key` | Uses `admin_password` | Allowed (old key invalidated immediately) |
| Remote relay CRUD & probing | Allowed | Denied |
| Routing strategy, weights, limits, default source, health reset | Allowed | Denied |
| Output format toggles (`cbcs` / `aes128cbc` / `x86`) & online probe | Allowed | Denied |
| Purge L1 + L2 cache & bump epoch | Allowed | Denied |
| Overview metrics, trend chart & host CPU / memory / network | Allowed | Denied |

> Note: `PUT /_admin/config` intentionally ignores patches to `allowedOrigins`, `enforceOrigin`, and rate limits. Edit those in `config.yaml` and apply via `SIGHUP` or restart.

## Endpoints & Web Console

### Unified Gateway (`server.web_listen`)

| Endpoint | Description |
| --- | --- |
| `GET /status` | Aggregates `regions`, `clientCount`, `ready`, and `capabilities.keyFormats` |
| `GET /m3u8?adamId=<id>[&region=<cc>][&instance=<id>]` | Fetches HLS playlist with local priority, EAFP, and 404 Catalog probe |
| `GET /key?adamId=<id>&uri=skd://...[&format=aes128cbc\|x86\|cbcs][&region=<cc>][&instance=<id>]` | Fetches decryption key; prefetch key returns statically in 0ms |
| `GET /lyrics?adamId=<id>[&syllable=true\|0][&language=...][&script=...][&region=<cc>]` | Fetches TTML syllable/plain lyrics |
| `GET /token[?region=<cc>][&instance=<id>]` | Returns `music_token` & `developer_token` (requires admin or valid key externally) |
| `GET /webplayback?adamId=<id>[&region=<cc>][&instance=<id>]` | Fetches playback metadata (routed to relays unless `instance` is set) |
| `POST /license[?region=<cc>][&instance=<id>]` | Proxies Widevine / PlayReady license request (`adamId`, `challenge`, `uri`, optional `drm-type: wv\|pr`; relays only unless `instance` is set) |
| `GET /api/regions`, `GET /api/compat_status` | Online region list and counts for downloader compatibility |
| `GET /region/{cc}/*` | Forwards scoped to region `{cc}`, defaulting `/key` to `cbcs` |

### Admin & Console REST API (`/_admin/*`)

- **Auth & Public Onboarding**: `GET /_admin/auth/session`, `POST /_admin/auth/login`, `POST /_admin/auth/logout`, `POST /_admin/auth/claim`, `POST /_admin/public/login/start`
- **Authenticated (role-scoped)**: `GET /_admin/overview`, `GET /_admin/me`, `POST /_admin/me/compat-key/rotate`, `POST /_admin/processes/check`
- **Admin Only**: `GET /_admin/metrics`, `PUT/POST /_admin/config`, `POST /_admin/cache/purge`, `POST /_admin/sources/{default,toggle,reset-health,limits,weight}`, `POST /_admin/relays/{save,probe,delete}`, `POST /_admin/probe`

### Web Console & Regional Ports

- The console defaults to dark mode (toggleable to light mode) with two top-level tabs (**Overview** and **Accounts, Pool & Probe**) followed immediately by the live CPU / memory / network pill.
- **Overview** renders a unified glass card containing KPI sub-cards, the request/hit trend chart, `1h / 24h / 7d` selectors, and the cache purge button right before `1h`. **Accounts, Pool & Probe** uses two independent-height side-by-side cards, displaying a fixed 2-card grid inline for local workers with a **View All (N)** modal when more than 2 accounts exist.
- Regional listener ports (e.g., `7001` for `cn`, `7002` for `us`) default `/key` to `cbcs` and bypass public quotas for legacy downstream compatibility.

## Data & Session Directories

- When no config file is found, the compiled binary automatically writes a default `config.yaml` into the binary's directory (`go run .` writes to the current working directory).
- User password hashes, process configs, remote relays, runtime policies, L2 cache, and telemetry buckets are stored in `hiro_manager.db` (SQLite WAL).
- Legacy `manager.json` is migrated automatically once on first startup when the database has no process records.
- Account session files (`store.json`, etc.) are stored under `instances/{region}_{port}/` (or `instances/{owner}_{region}_{port}/` for regular users) and removed automatically when deleting managed instances from the WebUI.

## Example `config.yaml`

```yaml
server:
  web_listen: "0.0.0.0:8080"
  admin_password: "change-me-strong-password"
  cookie_secret: ""
  db_path: "hiro_manager.db"
  public_login: true
  max_processes: 64
  max_accounts_per_user: 5
  port_min: 12340
  port_max: 12999
  allowed_origins: "https://example.com;https://demo.amdl.dev"
  enforce_origin: false
  require_compat_key: false

wrapper:
  python_bin: "python3"
  path: "./Hiro.py"
  state_file: "manager.json"
  restart_patterns:
    - "Session expired"
    - "Connection reset"

cn: {listen-port: "0.0.0.0:7001"}
us: {listen-port: "0.0.0.0:7002"}
jp: {listen-port: "0.0.0.0:7003"}
```

> `allowed_origins` accepts comma `,`, semicolon `;`, or newline-separated origins, or `"*"` to allow all web origins.