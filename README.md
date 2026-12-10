# Hiro-manager

基于 Go 与 Python 构建的多区域账号进程调度与 HTTP 负载均衡网关，提供实时 WebUI 控制台、交互式 PTY 登录终端、自动故障熔断及多级缓存加速。

## 核心特性

- **多区域池化与智能调度**：按区域（Region）隔离并池化后端实例，支持基于单节点并发限制（`MaxInFlight=1`）、EWMA 响应延迟及 `adamId` 会话亲和性（`/m3u8` 与 `/key` 路由粘性）的负载均衡。
- **高可用与自愈机制**：内置 5 秒周期主动健康检查（`/health`），连续异常自动摘除流量并触发进程级强制重启；支持请求级自动熔断与指数退避冷却、GET 请求跨节点故障转移重试，以及自定义异常关键词日志监控（`restart_patterns`）命中即刻重启。
- **多级内存缓存与请求合并**：内置 LRU + Singleflight 并发防击穿缓存，支持 `/key`（12 小时 TTL）与 `/token`（15 秒 TTL）响应复用。
- **WebUI 实时控制台与 PTY 终端**：通过 WebSocket 实时推送服务器 CPU、内存、网络吞吐及各进程速率，支持直接在网页端完成交互式账号登录与 2FA 验证，支持 `SIGHUP` 配置热重载。
- Hiro 项目地址 ：https://github.com/SyngUp/Hiro
- 配套 AMD 项目地址 ：https://github.com/sky8282/apple-music-downloader
- 配套 音乐服 项目地址 ：https://github.com/sky8282/apple-music-subsonic-navidrome

## 环境准备

### 1. 初始化 Go 模块

```bash
go mod init Hiro-manager
go mod tidy
```

### 2. 安装 Python 后端依赖

```bash
python3 -m pip install --break-system-packages --upgrade \
  "cryptography>=41.0" \
  "httpx[http2]>=0.27" \
  "loguru>=0.7" \
  "git+[https://github.com/SyngUp/Kotone.git](https://github.com/SyngUp/Kotone.git)"
```

### 3. 导入根证书（Linux 环境）

```bash
echo | openssl s_client -showcerts -connect gsa.apple.com:443 2>/dev/null \
  | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{ if(/BEGIN CERTIFICATE/){a++}; out="/tmp/apple_chain_"a".pem"; print >out }'
cp /tmp/apple_chain_3.pem /usr/local/share/ca-certificates/apple-root-ca.crt
update-ca-certificates
```

### 直接运行

```bash
go run main.go
```

### 编译为单二进制文件（可选）

```bash
go build -ldflags="-s -w" -o Hiro-manager main.go
./Hiro-manager
```

> 修改 `config.yaml` 或 `manager.json` 后，可通过 `kill -HUP <PID>` 触发配置热重载，无需中断现有运行进程。

## 账号数据与目录说明

登录后的账号认证状态（如 `store.json` 等会话文件）默认保存在 `instances/{region}_{port}/` 目录下。</br>未显式指定 `baseDir` 时，若未检测到 `store.json`，启动服务时会提示先完成登录。</br>通过 WebUI 移除位于 `instances/` 下的托管实例时，对应的会话目录会被一并清理。

## 配置示例 (`config.yaml`)

```yaml
server:
  web_listen: "0.0.0.0:8080"

wrapper:
  python_bin: "python3"
  path: "./Hiro.py"
  state_file: "manager.json"
  restart_patterns:
    - "Session expired"
    - "Connection reset"

# 按区域填写独立端口 或 负载均衡端口
cn:
  listen-port: "127.0.0.1:7001"
us:
  listen-port: "127.0.0.1:8001"
jp:
  listen-port: "127.0.0.1:9001"
```
