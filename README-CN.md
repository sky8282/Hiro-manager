# Hiro-manager

[English](./README.md) / 简体中文

基于 **Go（零 CGO 单二进制网关）** 与 **Python（`Hiro.py` 薄壳服务）** 构建的多区域账号进程调度与 HTTP 负载均衡网关，提供多租户权限隔离、贡献者自助 PTY 2FA 接入、EAFP 智能容错调度、本地与远程区域重叠时本地优先策略、SQLite WAL 持久化多级缓存、Lite 双向密钥格式兼容与毛玻璃管理控制台。

## 相关生态

- Hiro 上游项目：https://github.com/SyngUp/Hiro
- 配套下载器 ：https://github.com/sky8282/apple-music-downloader
- 配套音乐服桥接：https://github.com/sky8282/apple-music-subsonic-navidrome

## 目录结构

```text
.
├── .github/
│   └── workflows/
│       └── build.yml    # GitHub Actions 一键全平台编译（macOS/Linux/Windows）与可选 Release 发布
├── main.go              # 程序入口、静态资源与网关路由、分区域端口启动、SIGHUP 热重载与优雅退出
├── default_config.go    # 内置默认 config.yaml 模板与启动缺失时同目录自动生成
├── embed_runtime.go     # 内置 Hiro 模板与启动缺失时同目录自动生成
├── types.go             # 全局常量、配置/数据模型、密钥格式解析、IP/URL 工具与 Storefront 区域映射
├── store.go             # SQLite WAL 持久化存储与旧版 manager.json 单次自动迁移
├── auth.go              # bcrypt 密码哈希、HMAC Cookie、同源 CSRF、RBAC、Bearer/X-Compat-Key 与 CORS
├── cache.go             # L1 内存 LRU (1024) + L2 SQLite (50000) + Singleflight 合并与定时清理回收
├── data.go              # x86_64 白盒合成常量表与预计算逆表
├── pipeline.go          # 预取 Key 0ms 静态短路、输入归一与 cbcs / aes128cbc / x86 GF(2) 实时合成
├── catalog.go           # 跨区 404 按需 Apple Music Catalog 版权与歌词探测（24h 缓存 + 网页 JWT 回退）
├── eafp.go              # EAFP 多源池调度器（本地重叠区域优先、健康分层、SWRR、单源限流、亲和性与盲试熔断）
├── process.go           # Hiro.py 跨平台进程托管、密码脱敏捕获、Storefront 自动校正、健康探活与会话巡检
├── process_unix.go      # Linux / macOS 平台 PTY 终端启动与进程组信号终止（SIGTERM / SIGKILL）
├── process_windows.go   # Windows 平台标准管道 I/O 转发与 taskkill 进程树终止
├── telemetry.go         # 1h / 24h / 7d 时序指标聚合与 Linux CPU / 内存 / 网卡实时监控
├── proxy.go             # 统一网关入口、/region/{cc}/*、分区域监听与全局/单 IP 并发与速率限制
├── ws.go                # 鉴权 WebSocket Hub、按角色/OwnerID 强隔离推送与终端转发
├── admin_api.go         # 登录、自助挂号、源池治理、策略配置与在线探测 REST API
├── index.html           # Web 控制台页面（默认暗色模式、双卡片独立高度、超过 2 个账号弹窗总览、xterm.js 终端）
├── style.css            # 控制台毛玻璃样式表（支持暗色/浅色主题与响应式布局）
├── Hiro.py              # Python 薄壳服务（调用 hiro/ 目录，暴露 /health /status /check /token /m3u8 /key /lyrics）
├── hiro/                # 上游 Hiro 核心源码目录（上游更新直接覆盖此目录即可）
├── requirements.txt     # Python 后端依赖清单
├── config.yaml          # 服务端、Wrapper 与分区域端口配置文件（缺失时运行二进制自动生成于同目录）
├── go.mod / go.sum      # Go 模块依赖定义
├── README.md            # 英文说明文档
├── README-CN.md         # 中文说明文档
├── instances/           # 运行时生成的账号会话目录（普通用户隔离于 instances/{owner}_{region}_{port}/）
├── hiro_manager.db      # 运行时生成的 SQLite WAL 数据库（用户、进程、桥接、配置、L2 缓存与监控数据）
└── manager.json         # 旧版状态文件（首次启动且数据库无进程记录时自动迁移导入）
```

## 安装依赖与编译

### 1. 环境要求

- **Go**：1.21+（推荐最新稳定版）
- **Python**：3.10+
- **操作系统**：Linux（生产推荐，系统 CPU / 内存 / 网卡监控读取 `/proc/*`）、macOS 或 Windows（AMD64 / ARM64；Windows 上如无 `python3` 命令，需将 `config.yaml` 中 `wrapper.python_bin` 改为 `"python"`）

### 2. 安装 Python 依赖

使用 `requirements.txt` 安装（Debian / Ubuntu 系统 Python 可加 `--break-system-packages`）：

```bash
python3 -m pip install --break-system-packages --upgrade -r requirements.txt
```

或使用虚拟环境（生产推荐）：

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade -r requirements.txt
```

`requirements.txt` 内容：

```text
cryptography>=41.0
httpx[http2]>=0.27
loguru>=0.7
git+https://github.com/SyngUp/Kotone.git
```

> 若使用虚拟环境，请将 `config.yaml` 中的 `wrapper.python_bin` 改为该环境的解释器绝对路径（例如 `"/path/to/.venv/bin/python3"`）。

### 3. 导入 Apple 根证书（Linux 环境）

```bash
echo | openssl s_client -showcerts -connect gsa.apple.com:443 2>/dev/null \
  | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{ if(/BEGIN CERTIFICATE/){a++}; out="/tmp/apple_chain_"a".pem"; print >out }'
cp /tmp/apple_chain_3.pem /usr/local/share/ca-certificates/apple-root-ca.crt
update-ca-certificates
```

### 4. 获取 Go 依赖

仓库已有 `go.mod` 与 `go.sum` 时，直接同步依赖：

```bash
go mod download
```

如需从零初始化模块：

```bash
go mod init Hiro-manager
go get github.com/creack/pty \
  github.com/gorilla/websocket \
  gopkg.in/yaml.v3 \
  modernc.org/sqlite \
  golang.org/x/crypto/bcrypt
go mod tidy
```

### 5. 运行与零 CGO 静态编译

```bash
# 直接运行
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

# 启动服务（同目录缺少 config.yaml 时将自动生成默认配置）
./Hiro-manager

# 或指定配置文件启动
./Hiro-manager -config config.yaml
```

#### GitHub Actions 一键编译

仓库内置 `.github/workflows/build.yml` 工作流：进入 GitHub 仓库的 **Actions → Build Hiro-manager → Run workflow** 点击运行，即可自动并行编译上述全部 6 个平台的零 CGO 二进制并在 **Artifacts** 下载；若填写可选参数 `release_tag`（如 `v1.0.0`），还会自动生成 `SHA256SUMS.txt` 并发布 GitHub Release。

> 启动时若二进制同目录不存在 `config.yaml`，程序会自动生成包含默认配置与 44 个分区域端口（`7001–7044`）的 `config.yaml`（默认管理员密码为 `admin`，公网部署请及时修改）。
> 请确保工作目录下存在 `index.html`、`style.css`、`Hiro.py` 与 `hiro/` 目录；`main.go` 直接从当前目录提供 `index.html` 和 `style.css`（强制返回 `Content-Type: text/css; charset=utf-8`）。
> Linux / macOS 修改 `config.yaml` 后可执行 `kill -HUP <PID>` 热重载配置、同步限流参数并递增 `cacheEpoch`（无需中断子进程）；Windows 修改后重启进程即可生效。

### 6. Docker 容器部署（GHCR）

在 GitHub Actions 运行工作流时勾选 `push_docker` 即可构建并推送多架构镜像（`linux/amd64`、`linux/arm64`）至 GHCR。

**1. 拉取镜像**

```bash
docker pull ghcr.io/sky8282/hiro-manager:latest
```

**2. 复制主程序、`Hiro.py` 和 `hiro` 文件夹到 `/opt/hiro-manager`**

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

**3. 生成 `docker-compose.yml`（整目录挂载，运行数据与配置自动落盘到 `/opt/hiro-manager`）**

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

**4. 常用启停命令**

```bash
# 前台启动（日志输出到终端，按 Ctrl + C 停止）
cd /opt/hiro-manager && docker compose up

# 后台启动（首次启动会在 /opt/hiro-manager 自动生成配置与数据文件）
cd /opt/hiro-manager && docker compose up -d

# 查看实时日志
cd /opt/hiro-manager && docker compose logs -f

# 重启（修改 config.yaml 后生效）
cd /opt/hiro-manager && docker compose restart

# 停止容器
cd /opt/hiro-manager && docker compose stop

# 停止并删除容器（保留 /opt/hiro-manager 下的配置与数据）
cd /opt/hiro-manager && docker compose down
```

> 后续镜像更新时，执行 `docker pull ghcr.io/sky8282/hiro-manager:latest` 后重新运行第 2 步更新程序文件，再执行 `docker compose restart` 即可，不会覆盖已有的配置与数据库。

## 工作原理与请求流程

```text
客户端 / 下载器 / 浏览器
  │
  ▼
Go 网关（server.web_listen 或分区域监听端口）
  ├─ 1. CORS / Origin 校验与 X-Compat-Key / 管理员凭证鉴权（本机回环与分区域端口直通）
  ├─ 2. 预取 Key（P000000000/s1/e1）0ms 静态短路（免排队、不耗配额、不请求上游）
  ├─ 3. 多级缓存检索：L1 内存 LRU (1024) → L2 SQLite WAL (50000) → Singleflight 合并防击穿
  ├─ 4. 并发与速率限制：单 IP 并发/分钟/天 + 全局并发/分钟（有效 X-Compat-Key 享 4x 配额）
  ├─ 5. EAFP 源池调度（本地重叠区域优先 → 健康分层 → 权重/并发/EWMA → 亲和性）
  │       ├─ 本地 Hiro.py Worker（127.0.0.1:<port>）──► hiro/ 与 Apple 上游
  │       └─ 远程 Wrapper / Lite 桥接节点，支持 N佬 公益节点（HTTP/HTTPS + 可选 Bearer Token）
  ├─ 6. 结果语义分类、跨区 404 Catalog 探测（24h 缓存，最多 6 区并发）与自动故障转移（最多 3 次 / 18s 预算）
  ├─ 7. /key 归一化与按需输出（cbcs / aes128cbc / x86 GF(2) 白盒模板）
  └─ 8. 写入缓存与 SQLite 时序指标（1h / 24h / 7d）→ 返回客户端
```

### 核心机制

1. **多级持久化缓存与代次失效（`cache.go` / `store.go`）**
   - `/status`：缓存 `30s`（仅 L1）。
   - `/token`：缓存 `15s`（仅 L1）；未指定 `instance` 时仅调度本地 Worker。
   - `/m3u8`：默认缓存 `900s`（`m3u8CacheSec`，L1 + L2）。
   - `/lyrics`：`200` 缓存 `7` 天；`404` 负缓存 `1` 小时（L1 + L2）。
   - `/key`：缓存 `30` 天（L1 + L2），默认按 `uri` 跨区域去重存储；修改输出格式开关、默认源、远程桥接增删、账号登录/移除或 `SIGHUP` 热重载时自动递增 `cacheEpoch`；手动点击「清空缓存并递增 Epoch」会同时清空 L1/L2 缓存表。
   - `/webplayback` 与 `POST /license`：不写入 L2 缓存；未指定 `instance` 时仅调度远程桥接节点。
   - 后台每 `5` 分钟清理过期条目，每 `24` 小时执行 SQLite `incremental_vacuum(256)` 回收空间。

2. **输入 × 输出解耦密钥管线（`pipeline.go` / `data.go`）**
   - 上游返回的 `cbcs` 或 `aes128cbc` 密钥统一归一为 `aes128cbc` 规范结构入库。
   - 响应阶段按 `?format=` 或网关默认配置实时渲染：
     - `aes128cbc`：~115 B 紧凑 Base64 格式（缺省默认）。
     - `cbcs`：Hex 原生格式（`/region/{cc}/*` 与分区域独立端口默认输出此格式）。
     - `x86`：纯 Go GF(2) 矩阵实时合成白盒模板，兼容旧版白盒客户端。

3. **Python 薄壳与跨平台进程自愈（`Hiro.py` / `process.go` / `process_unix.go` / `process_windows.go`）**
   - `Hiro.py` 内置内存 Key 缓存（`4096`）、`/m3u8` 内联 CKC 临时缓存（`512` 条 / `180s`）、Token 缓存（`60s`）及 `75s` 上游锁卡死检测（卡死时 `/health` 返回 `503`）。
   - Linux / macOS 通过 `process_unix.go` 使用 PTY 与进程组信号（`SIGTERM` / `SIGKILL`）托管子进程；Windows 通过 `process_windows.go` 使用标准管道（stdin / stdout / stderr）与 `taskkill /T /F` 清理进程树，零 CGO 跨平台运行。
   - 进程启动后前 `60s` 每秒探测 `/health`，就绪后转为每 `5s` 探活：连续失败 `2` 次摘流（`unhealthy`），连续失败 `4` 次强制终止并重启。
   - `15s` 内连续崩溃 `5` 次自动暂停重启防止死循环；每 `6h` 低频执行 `/check` 会话巡检，失效自动标记 `EXPIRED`。
   - 子进程输出命中 `config.yaml` 中 `wrapper.restart_patterns` 的任意关键词时立即强杀并重启。

## 负载均衡与故障转移

### 1. 本地与远程区域重叠时本地优先

- **指定 `region` 请求**（如 `/m3u8?region=cn`、`/region/cn/...` 或分区域监听端口）：当健康的本地 Worker 与远程桥接（含未限定区域的 `AUTO` 通配桥接）同时覆盖目标区域时，调度器**严格优先选择本地健康账号**（同区多个本地账号之间仍按权重和并发负载均衡）。只有本地账号处于繁忙（单播放槽/并发/RPM 触顶）、冷却、降级、404 拒绝或调用失败时，才自动溢出或故障转移至远程节点。
- **未指定 `region` 请求**：调度器自动将“显式区域与健康本地账号存在重叠”的远程节点后置为备源，优先由健康本地账号以及覆盖非重叠区域的远程节点承接流量。
- **目标区域本地未覆盖**：例如本地仅有 `cn`、远程覆盖 `["cn", "us"]`，请求 `region=us` 时远程节点作为 `us` 主源不会被后置。
- **指定 `?instance=<id>`**：跳过自动调度，固定路由至目标源。

### 2. 调度策略（支持控制台热切换）

- **EAFP 负载均衡（`round-robin`，默认）**：按健康分层（健康 `tier 0` → 冷却 `tier 1` → 降级 `tier 2`）筛选，同层内按最低加权并发（`inFlight / weight`）、SWRR 平滑加权轮询（权重 `1–100`）与 EWMA 延迟（`0.7 × 旧值 + 0.3 × 新值`）选择最优源。对 `/m3u8`、`/key`、`/license`、`/webplayback` 及显式带 `language` 的 `/lyrics` 支持跨区 EAFP。
- **主备故障转移（`failover`）**：按“精确匹配区域 → 通配桥接 → 其他区域备源”顺序尝试；健康层内优先 `isDefault` 默认源，其次选权重最高者。

### 3. 单源限流、播放槽保护与网关配额

- 每个本地账号或远程桥接均可独立设置 `weight`（`1–100`）、每分钟上限（`maxPerMinute`）、最大总并发（`maxConcurrency`）与最大播放并发（`maxPlaybackConcurrency`）。
- 播放类路由（`/m3u8`、`/key`）在本地 Worker 默认开启单播放槽保护（最大播放并发为 `1`）；远程节点默认取 `maxConcurrency` 或 `1`。当所有候选仅因播放槽繁忙不可用时，网关最多等待 `2s` 抢占释放槽位。
- 网关默认限流（本机回环与分区域独立端口免限流）：单 IP `120 req/min`、`5000 req/day`、并发 `8`（IPv6 按 `/48` 归并）；全局 `1200 req/min`、并发 `32`。携带有效 `X-Compat-Key` 的公网请求配额提升为 `4` 倍。

### 4. 语义级错误分类、退避与跨区版权探测

| 上游结果 | 内部类别 | 调度与健康策略 |
| --- | --- | --- |
| `200`（且 JSON `code == 0`） | `success` | 清零连续失败、解除冷却、记录 `30` 分钟资源亲和、解除跨区盲试挂起 |
| `400` | `client-error` | 直接返回客户端，不扣健康分、不重试 |
| `404` | `not-found` | 不扣健康分；记录 `15` 分钟单资源拒绝缓存；备源记 `60s` 盲试挂起；对 `/m3u8` 与 `/lyrics` 触发并行 Catalog 探测（最多 `6` 区并发、`4s` 超时、`24h` 缓存）直达有版权地区 |
| `429` | `rate-limited` | 按 `Retry-After` 短冷却（限幅 `5s–120s`，默认 `15s`）；连续失败 `3` 次升为降级 |
| `401` / `403` / 本地 `503` | `hard-degraded` | 标记 `degraded`，指数退避 `60s`–`300s` |
| 其他 `5xx` / 网络错误 / 超时 | `transient-error` | 指数退避 `10s`–`120s`；连续失败 `3` 次升为降级；`504` 额外占位全局信号量 `15s` 防雪崩 |

单次请求最多尝试 `3` 个源，总重试预算 `18s`（单次超时：播放类 `10s`，其余 `12s`）。

## 普通用户与管理员登录与权限

### 认证与安全机制

- **后台会话 Cookie（`hiro_manager_session`）**：HMAC-SHA256 签名，启用 `HttpOnly` 与 `SameSite=Strict`，有效期 `24h`；检测到 HTTPS 或 `X-Forwarded-Proto: https` 时自动启用 `Secure`。未配置 `cookie_secret` 时自动基于 `admin_password` 派生，服务重启不掉登录态。
- **CSRF 校验**：所有变更请求与 WebSocket 握手均校验同源（`Origin` 与 `Host` 匹配，且 `Sec-Fetch-Site` 为 `same-origin` 或 `none`）。
- **管理员 Bearer Token**：携带 `Authorization: Bearer <admin_password>` 可直接访问全部管理员 REST API。
- **公网 `X-Compat-Key`**：接受 `admin_password`（始终有效）或普通用户的专属 `hm_...` Key（仅在其名下至少有 `1` 个 `ENABLED` 且 `RUNNING` 健康账号时激活；离线或移除后自动失效）。
- 当 `config.yaml` 的 `server.admin_password` 与环境变量 `ADMIN_PASSWORD` 均为空时，后台管理功能自动禁用（受保护接口返回 `503`）。

### 登录方式

1. **管理员登录**：访问 `http://<web_listen>/`（或 `/admin`），账号留空或填 `admin`，密码填 `server.admin_password`。
2. **普通用户（贡献者）自助接入**：需开启 `public_login: true`。在登录页切换「贡献 Apple ID 接入」，选择初始地区并开启临时 Web PTY 终端（单 IP 每 `10` 分钟限 `5` 次，登录超时 `3` 分钟，断开 WS `15s` 自动清理）。依次输入 Apple ID、密码（日志流自动掩码为 `********`）与 6 位 2FA 验证码；登录成功后自动按 Storefront 校正地区、将密码转为 **`bcrypt` 单向哈希** 写入 SQLite（不落盘明文）、自动签发专属 `hm_...` `X-Compat-Key`，并通过一次性 `claimCode`（2 分钟有效）直接登入个人控制台。
3. **普通用户日常登录**：在「登录控制台」输入已接入的 Apple ID 邮箱与密码即可管理自己的卡片与 Key。

### 权限对比表

| 功能 / 操作 | 超级管理员（`admin`） | 普通用户（`user`） |
| --- | :---: | :---: |
| 查看与管理本地账号卡片 | 全部账号 | 仅自己名下账号 |
| 添加账号时指定端口 / `baseDir` / 代理 / 免登录直启 | 允许 | 禁止（自动分配端口与隔离目录，强制先完成 2FA 登录） |
| 账号数量上限 | 仅受全局 `max_processes` 限制 | 受 `max_accounts_per_user` 限制 |
| 启停 / 重启 / 登录 / 巡检 / 移除 / 查看日志终端 | 全部账号 | 仅自己名下账号（终端输入自动过滤控制字符） |
| 查看与重置专属 `X-Compat-Key` | 使用 `admin_password` | 允许（重置后旧 Key 立即失效） |
| 远程 Wrapper / Lite 桥接增删改查与探测 | 允许 | 禁止 |
| 切换调度策略、设置权重/单源限流、设默认源、重置冷却 | 允许 | 禁止 |
| 密钥输出格式开关（`cbcs` / `aes128cbc` / `x86`）与在线自测 | 允许 | 禁止 |
| 清空 L1 + L2 缓存并递增 Epoch | 允许 | 禁止 |
| 总览监控（命中率、趋势图、CPU / 内存 / 网卡） | 允许 | 禁止 |

> 安全约束：`PUT /_admin/config` 仅允许修改调度策略、默认源与密钥输出格式，刻意忽略 `allowedOrigins`、`enforceOrigin` 与限流参数的在线修改；访问控制与全局限流必须在 `config.yaml` 中修改并通过 `SIGHUP` 或重启生效。

## 接口与控制台说明

### 统一网关入口（监听 `server.web_listen`）

| 接口 | 说明 |
| --- | --- |
| `GET /status` | 汇总全部在线源的 `regions`、`clientCount`、`ready` 与 `capabilities.keyFormats` |
| `GET /m3u8?adamId=<id>[&region=<cc>][&instance=<id>]` | 获取曲目 HLS 播放列表，支持本地优先、EAFP 与 404 Catalog 探测 |
| `GET /key?adamId=<id>&uri=skd://...[&format=aes128cbc\|x86\|cbcs][&region=<cc>][&instance=<id>]` | 获取解密密钥，预取 Key 0ms 静态短路 |
| `GET /lyrics?adamId=<id>[&syllable=true\|0][&language=...][&script=...][&region=<cc>]` | 获取 TTML 逐字/普通歌词 |
| `GET /token[?region=<cc>][&instance=<id>]` | 获取 `music_token` 与 `developer_token`（公网需管理员凭证或有效 `X-Compat-Key`） |
| `GET /webplayback?adamId=<id>[&region=<cc>][&instance=<id>]` | 获取播放元数据（未指定 `instance` 时仅调度远程桥接节点） |
| `POST /license[?region=<cc>][&instance=<id>]` | 提交 Widevine / PlayReady 许可请求（JSON 含 `adamId`、`challenge`、`uri`、可选 `drm-type: wv\|pr`；未指定 `instance` 时仅调度远程桥接节点） |
| `GET /api/regions`、`GET /api/compat_status` | 返回在线区域列表与计数，兼容下载器区域同步 |
| `GET /region/{cc}/*` | 按指定区域转发，默认 `/key` 输出 `cbcs` 格式 |

### 管理控制台 REST API（`/_admin/*`）

- **认证与自助接入**：`GET /_admin/auth/session`、`POST /_admin/auth/login`、`POST /_admin/auth/logout`、`POST /_admin/auth/claim`、`POST /_admin/public/login/start`
- **登录态通用（按角色隔离）**：`GET /_admin/overview`、`GET /_admin/me`、`POST /_admin/me/compat-key/rotate`、`POST /_admin/processes/check`
- **仅管理员**：`GET /_admin/metrics`、`PUT/POST /_admin/config`、`POST /_admin/cache/purge`、`POST /_admin/sources/{default,toggle,reset-health,limits,weight}`、`POST /_admin/relays/{save,probe,delete}`、`POST /_admin/probe`

### Web 控制台与分区域端口

- 控制台默认暗色模式并支持切换浅色模式；顶部仅保留「总览监控」与「账号源池与自测」两项标签，实时 CPU / 内存 / 网卡速率监控紧随标签右侧展示。
- 「总览监控」主卡片内集成 KPI 指标卡、流量命中趋势图、`1h / 24h / 7d` 切换及「清空缓存并递增 Epoch」按钮；「账号源池与自测」采用左右独立高度双卡片布局，本地 Worker 区域默认固定展示 2 张卡片位，账号超过 2 个时可通过筛选框左侧的「全部 (N)」按钮弹窗浏览与管理全部账号。
- 分区域独立监听端口（例如 `7001` 对应 `cn`、`7002` 对应 `us`）默认输出 `cbcs` 格式且直通免限流，兼容旧版按端口分区调用的下游工具。

## 账号数据与目录说明

- 未检测到配置文件时，编译后的二进制会自动在自身所在目录生成默认 `config.yaml`（通过 `go run .` 运行时则生成在当前工作目录）。
- 用户哈希、进程配置、远程桥接、运行时策略、L2 缓存与时序统计统一保存在 `hiro_manager.db`（SQLite WAL 模式）。
- 首次启动且数据库无进程记录时，若存在旧版 `manager.json` 会自动迁移导入一次。
- 登录后的账号会话文件（`store.json` 等）默认保存在 `instances/{region}_{port}/`（普通用户隔离在 `instances/{owner}_{region}_{port}/`）。
- 通过 WebUI 移除位于 `instances/` 目录下的托管实例时，对应的会话目录会被一并清理。

## 配置示例 (`config.yaml`)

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

> `allowed_origins` 支持使用英文逗号 `,`、分号 `;` 或换行分隔多个域名，填 `"*"` 表示允许所有网页来源。