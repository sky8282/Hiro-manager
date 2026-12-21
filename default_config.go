package main

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
)

const defaultConfigYAML = `server:
  # WebUI 控制台、WebSocket 与统一网关 HTTP 接口的监听地址（仅本机访问可改为 127.0.0.1:8080）
  web_listen: "0.0.0.0:8080"
  # 超级管理员密码（同时作为管理 API 的 Bearer Token；留空时会读取环境变量 ADMIN_PASSWORD，均为空则关闭后台）
  admin_password: "admin"
  # 会话 Cookie（HMAC-SHA256）签名密钥；留空会自动基于 admin_password 派生，重启不掉登录态
  cookie_secret: ""
  # 本地 SQLite WAL 数据库路径（存储用户哈希、进程配置、远程桥接、运行时策略、L2 缓存与时序统计）
  db_path: "hiro_manager.db"
  # 是否开放登录页的「贡献 Apple ID 接入」公开自助入口（true 允许普通用户自助 2FA 挂号并隔离管理）
  public_login: true
  # 全局允许托管的本地 Hiro.py 进程最大总数上限（防止账号过多耗尽内存）
  max_processes: 64
  # 单个普通用户最多允许托管的 Apple ID 账号数量上限（不限制管理员）
  max_accounts_per_user: 5
  # 新增账号自动分配本地端口时的起始端口号（含）
  port_min: 12340
  # 新增账号自动分配本地端口时的结束端口号（含）
  port_max: 12999
  # 浏览器跨域（CORS）白名单，多个域名用英文逗号分隔 , 填 "*" 表示允许所有网页来源
  allowed_origins: "https://wm.wol.moe"
  # 是否拒绝缺少 Origin 请求头的公网直连（true 仅允许白名单浏览器访问；false 允许脚本/下载器直连）
  enforce_origin: false
  # 是否强制要求公网接口携带有效 X-Compat-Key（true 无有效 Key 返回 401；本机回环和管理员凭证不受限）
  require_compat_key: false

wrapper:
  # 启动后端脚本所用的 Python 解释器路径（虚拟环境可填写完整路径）
  python_bin: "python3"
  # Python 薄壳脚本路径（负责调用同级 hiro/ 目录）
  path: "./Hiro.py"
  # 旧版状态文件路径；首次启动且 SQLite 无进程记录时，自动从该文件迁移旧账号配置
  state_file: "manager.json"
  # 进程日志异常关键词监控；子进程输出命中任意关键词时立即强制终止并自动重启
  restart_patterns:
    - "Session expired"
    - "Connection reset"

# 分区域独立监听端口（兼容旧版下游按端口分区的调用方式，默认 /key 输出 cbcs 格式且本机直通免限流）
# 可按需增删其他区域码，例如 hk、tw、kr 等
cn: {listen-port: "0.0.0.0:7001"}
us: {listen-port: "0.0.0.0:7002"}
jp: {listen-port: "0.0.0.0:7003"}
gb: {listen-port: "0.0.0.0:7004"}
kr: {listen-port: "0.0.0.0:7005"}
tw: {listen-port: "0.0.0.0:7006"}
hk: {listen-port: "0.0.0.0:7007"}
mo: {listen-port: "0.0.0.0:7008"}
sg: {listen-port: "0.0.0.0:7009"}
my: {listen-port: "0.0.0.0:7010"}
th: {listen-port: "0.0.0.0:7011"}
vn: {listen-port: "0.0.0.0:7012"}
id: {listen-port: "0.0.0.0:7013"}
ph: {listen-port: "0.0.0.0:7014"}
in: {listen-port: "0.0.0.0:7015"}
au: {listen-port: "0.0.0.0:7016"}
nz: {listen-port: "0.0.0.0:7017"}
ca: {listen-port: "0.0.0.0:7018"}
mx: {listen-port: "0.0.0.0:7019"}
br: {listen-port: "0.0.0.0:7020"}
ar: {listen-port: "0.0.0.0:7021"}
cl: {listen-port: "0.0.0.0:7022"}
co: {listen-port: "0.0.0.0:7023"}
de: {listen-port: "0.0.0.0:7024"}
fr: {listen-port: "0.0.0.0:7025"}
it: {listen-port: "0.0.0.0:7026"}
es: {listen-port: "0.0.0.0:7027"}
nl: {listen-port: "0.0.0.0:7028"}
se: {listen-port: "0.0.0.0:7029"}
no: {listen-port: "0.0.0.0:7030"}
dk: {listen-port: "0.0.0.0:7031"}
fi: {listen-port: "0.0.0.0:7032"}
ch: {listen-port: "0.0.0.0:7033"}
at: {listen-port: "0.0.0.0:7034"}
be: {listen-port: "0.0.0.0:7035"}
ie: {listen-port: "0.0.0.0:7036"}
pl: {listen-port: "0.0.0.0:7037"}
pt: {listen-port: "0.0.0.0:7038"}
tr: {listen-port: "0.0.0.0:7039"}
ru: {listen-port: "0.0.0.0:7040"}
ae: {listen-port: "0.0.0.0:7041"}
sa: {listen-port: "0.0.0.0:7042"}
il: {listen-port: "0.0.0.0:7043"}
za: {listen-port: "0.0.0.0:7044"}
`

func resolveConfigPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		p = "config.yaml"
	}
	if filepath.IsAbs(p) {
		return p
	}
	if _, err := os.Stat(p); err == nil {
		return p
	}
	if filepath.Dir(p) == "." {
		if exePath, err := os.Executable(); err == nil {
			if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
				exePath = resolved
			}
			exeDir := filepath.Dir(exePath)
			if !strings.Contains(exeDir, "go-build") {
				return filepath.Join(exeDir, p)
			}
		}
	}
	return p
}

func ensureConfigFile(path string) error {
	_, err := os.Stat(path)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if mkErr := os.MkdirAll(dir, 0755); mkErr != nil {
			return mkErr
		}
	}
	if writeErr := os.WriteFile(path, []byte(defaultConfigYAML), 0644); writeErr != nil {
		return writeErr
	}
	log.Printf("generated default config: %s", path)
	return nil
}