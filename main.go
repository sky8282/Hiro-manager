package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"bytes"
	"container/list"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"
	"gopkg.in/yaml.v3"
)

const (
	MaxRawLogBytes        = 128 * 1024
	MaxRapidCrashes       = 5
	RapidCrashWindow      = 15 * time.Second
	MaxInFlightPerBackend = 1
	MaxRegionQueueSize    = 512
)

var (
	GlobalRestartPatterns []string
	globalHub             *Hub
	globalManager         *Manager
)

type ProcessState string

const (
	StateLoggingIn ProcessState = "LOGGING_IN"
	StateStarting  ProcessState = "STARTING"
	StateRunning   ProcessState = "RUNNING"
	StateStopping  ProcessState = "STOPPING"
	StateStopped   ProcessState = "STOPPED"
	StateFailed    ProcessState = "FAILED"
	StateRemoved   ProcessState = "REMOVED"
)

type ProcessSnapshot struct {
	ID              string       `json:"id"`
	Region          string       `json:"region"`
	Host            string       `json:"host"`
	Port            string       `json:"port"`
	BaseDir         string       `json:"baseDir"`
	Proxy           string       `json:"proxy"`
	RestartPatterns []string     `json:"restartPatterns"`
	State           ProcessState `json:"state"`
	PID             int          `json:"pid"`
	StartTime       time.Time    `json:"startTime"`
	NetSpeed        string       `json:"netSpeed"`
	ActiveConn      int64        `json:"activeConn"`
	TotalRequests   uint64       `json:"totalRequests"`
}

type ManagedProcess struct {
	ID              string
	Region          string
	Host            string
	Port            string
	TargetAddr      string
	BaseDir         string
	Proxy           string
	RestartPatterns []string
	PythonBin       string
	WrapperPath     string
	RuntimeDir      string

	State          ProcessState
	PID            int
	StartTime      time.Time
	NetSpeed       string
	prevBytes      uint64
	ProxyBytesSent uint64
	ActiveConn     int64
	TotalRequests  uint64
	LastUseTime    time.Time

	isRemoved        bool
	runSeq           uint64
	rapidCrashCount  int
	draining         atomic.Bool
	unhealthy        atomic.Bool
	consecutiveFails atomic.Int64
	circuitUntil     atomic.Int64
	ewmaLatencyNs    atomic.Int64
	ctx             context.Context
	cancel          context.CancelFunc
	cmd             *exec.Cmd
	ptmx            io.ReadWriteCloser
	done            chan struct{}
	rawLogBuf       []byte
	mutex           sync.Mutex
}

type ProcessConfig struct {
	ID              string   `json:"id"`
	Region          string   `json:"region"`
	Host            string   `json:"host"`
	Port            string   `json:"port"`
	BaseDir         string   `json:"baseDir"`
	Proxy           string   `json:"proxy"`
	RestartPatterns []string `json:"restartPatterns"`
}

type SystemStats struct {
	OSInfo      string  `json:"os_info"`
	CPUUsage    float64 `json:"cpu"`
	MemUsage    float64 `json:"mem"`
	NetDownRate float64 `json:"net_down"`
	NetUpRate   float64 `json:"net_up"`
}

type ServerConfig struct {
	WebListen string `yaml:"web_listen"`
}

type WrapperConfig struct {
	PythonBin       string   `yaml:"python_bin"`
	Path            string   `yaml:"path"`
	StateFile       string   `yaml:"state_file"`
	RestartPatterns []string `yaml:"restart_patterns"`
}

type RegionConfig struct {
	ListenPort string `yaml:"listen-port"`
}

type Manager struct {
	PythonBin      string
	WrapperPath    string
	RuntimeDir     string
	Processes      map[string]*ManagedProcess
	regionPools    atomic.Value
	regionCounters sync.Map
	scheduler      *RegionScheduler
	mutex          sync.RWMutex
	ConfigPath     string
	ServerOS       string
}

func NewManager(pythonBin string, wrapperPath string, configPath string) *Manager {
	absBin, err := filepath.Abs(wrapperPath)
	if err != nil {
		absBin = wrapperPath
	}
	py := strings.TrimSpace(pythonBin)
	if py == "" && strings.HasSuffix(strings.ToLower(absBin), ".py") {
		py = "python3"
	}
	m := &Manager{
		PythonBin:   py,
		WrapperPath: absBin,
		RuntimeDir:  filepath.Dir(absBin),
		Processes:   make(map[string]*ManagedProcess),
		ConfigPath:  configPath,
		ServerOS:    getOSName(),
	}
	m.regionPools.Store(make(map[string][]*ManagedProcess))
	m.scheduler = NewRegionScheduler(m)
	m.LoadConfig()
	return m
}

func (p *ManagedProcess) recordSuccess(d time.Duration) {
	p.consecutiveFails.Store(0)
	p.circuitUntil.Store(0)
	ns := d.Nanoseconds()
	if ns <= 0 {
		ns = 1
	}
	for {
		old := p.ewmaLatencyNs.Load()
		var next int64
		if old == 0 {
			next = ns
		} else {
			next = (old*7 + ns*3) / 10
		}
		if p.ewmaLatencyNs.CompareAndSwap(old, next) {
			return
		}
	}
}

func (p *ManagedProcess) recordFailure() {
	fails := p.consecutiveFails.Add(1)
	if fails >= 3 {
		sec := (fails - 2) * 15
		if sec > 60 {
			sec = 60
		}
		d := time.Duration(sec) * time.Second
		p.circuitUntil.Store(time.Now().Add(d).UnixNano())
		if globalManager != nil && globalManager.scheduler != nil {
			region := p.Region
			time.AfterFunc(d+50*time.Millisecond, func() {
				globalManager.scheduler.NotifyRegion(region)
			})
		}
	}
}

func (m *Manager) nextRegionCounter(region string) uint64 {
	v, ok := m.regionCounters.Load(region)
	if !ok {
		c := &atomic.Uint64{}
		v, _ = m.regionCounters.LoadOrStore(region, c)
	}
	return v.(*atomic.Uint64).Add(1)
}

func (m *Manager) rebuildRegionPools() {
	m.mutex.RLock()
	pools := make(map[string][]*ManagedProcess)
	for _, p := range m.Processes {
		p.mutex.Lock()
		running := !p.isRemoved && p.State == StateRunning && !p.draining.Load() && !p.unhealthy.Load()
		p.mutex.Unlock()
		if running {
			r := strings.ToLower(p.Region)
			pools[r] = append(pools[r], p)
		}
	}
	m.mutex.RUnlock()

	for _, list := range pools {
		sort.Slice(list, func(i, j int) bool {
			return list[i].ID < list[j].ID
		})
	}
	m.regionPools.Store(pools)
	if m.scheduler != nil {
		m.scheduler.NotifyAll()
	}
}

func getOSName() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			full := strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
			parts := strings.Fields(full)
			if len(parts) > 0 {
				return parts[0]
			}
			return full
		}
	}
	return "Linux"
}

func normalizePort(portStr string) (string, error) {
	p := strings.TrimSpace(portStr)
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("端口无效: %s（范围 1-65535）", portStr)
	}
	return strconv.Itoa(n), nil
}

func defaultBaseDir(region, port string) string {
	return filepath.Join("instances", fmt.Sprintf("%s_%s", strings.ToLower(region), port))
}

func NewManagedProcess(cfg ProcessConfig, pythonBin string, wrapperPath string, runtimeDir string) *ManagedProcess {
	region := strings.TrimSpace(strings.ToLower(cfg.Region))
	if region == "" {
		region = "cn"
	}
	port := strings.TrimSpace(cfg.Port)
	if port == "" {
		port = strings.TrimSpace(cfg.ID)
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	baseDir := strings.TrimSpace(cfg.BaseDir)
	if baseDir == "" {
		baseDir = defaultBaseDir(region, port)
	}
	patterns := cfg.RestartPatterns
	if len(patterns) == 0 && len(GlobalRestartPatterns) > 0 {
		patterns = make([]string, len(GlobalRestartPatterns))
		copy(patterns, GlobalRestartPatterns)
	}

	return &ManagedProcess{
		ID:              port,
		Region:          region,
		Host:            host,
		Port:            port,
		TargetAddr:      net.JoinHostPort(host, port),
		BaseDir:         baseDir,
		Proxy:           strings.TrimSpace(cfg.Proxy),
		RestartPatterns: patterns,
		PythonBin:       pythonBin,
		WrapperPath:     wrapperPath,
		RuntimeDir:      runtimeDir,
		State:           StateStopped,
		NetSpeed:        "N/A",
		rawLogBuf:       make([]byte, 0, 8192),
	}
}

func (p *ManagedProcess) snapshotLocked() ProcessSnapshot {
	patterns := make([]string, len(p.RestartPatterns))
	copy(patterns, p.RestartPatterns)
	return ProcessSnapshot{
		ID:              p.ID,
		Region:          p.Region,
		Host:            p.Host,
		Port:            p.Port,
		BaseDir:         p.BaseDir,
		Proxy:           p.Proxy,
		RestartPatterns: patterns,
		State:           p.State,
		PID:             p.PID,
		StartTime:       p.StartTime,
		NetSpeed:        p.NetSpeed,
		ActiveConn:      atomic.LoadInt64(&p.ActiveConn),
		TotalRequests:   atomic.LoadUint64(&p.TotalRequests),
	}
}

func (p *ManagedProcess) Snapshot() ProcessSnapshot {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return p.snapshotLocked()
}

func (p *ManagedProcess) resolveBaseDir() string {
	if filepath.IsAbs(p.BaseDir) {
		return filepath.Clean(p.BaseDir)
	}
	return filepath.Join(p.RuntimeDir, p.BaseDir)
}

func (p *ManagedProcess) buildLoginArgs(absBaseDir string) []string {
	args := []string{
		"--runtime-dir", p.RuntimeDir,
		"--base-dir", absBaseDir,
		"--region", p.Region,
		"--login",
		"-v",
	}
	if p.Proxy != "" {
		args = append(args, "--proxy", p.Proxy)
	}
	return args
}

func (p *ManagedProcess) buildServerArgs(absBaseDir string) []string {
	args := []string{
		"--runtime-dir", p.RuntimeDir,
		"--base-dir", absBaseDir,
		"--region", p.Region,
		"--host", p.Host,
		"--port", p.Port,
	}
	if p.Proxy != "" {
		args = append(args, "--proxy", p.Proxy)
	}
	return args
}

func (p *ManagedProcess) appendRawLog(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	p.mutex.Lock()
	p.rawLogBuf = append(p.rawLogBuf, chunk...)
	if len(p.rawLogBuf) > MaxRawLogBytes {
		cut := len(p.rawLogBuf) - (MaxRawLogBytes * 3 / 4)
		for cut < len(p.rawLogBuf) && (p.rawLogBuf[cut]&0xC0) == 0x80 {
			cut++
		}
		if cut < len(p.rawLogBuf) {
			trimmed := make([]byte, len(p.rawLogBuf)-cut)
			copy(trimmed, p.rawLogBuf[cut:])
			p.rawLogBuf = trimmed
		}
	}
	p.mutex.Unlock()
	globalHub.BroadcastRawLog(p.ID, string(chunk))
}

func (p *ManagedProcess) appendSystemMsg(line string) {
	p.appendRawLog([]byte(line + "\r\n"))
}

func (p *ManagedProcess) setState(newState ProcessState) {
	p.mutex.Lock()
	if p.isRemoved || p.State == StateRemoved {
		p.State = StateRemoved
		p.mutex.Unlock()
		return
	}
	if p.State == newState {
		p.mutex.Unlock()
		return
	}
	if p.State == StateStopped && newState == StateFailed {
		p.mutex.Unlock()
		return
	}

	p.State = newState
	log.Printf("进程 [%s/%s] 状态: %s", p.Region, p.ID, p.State)

	if newState == StateStopped || newState == StateFailed || newState == StateLoggingIn {
		if newState != StateLoggingIn {
			p.PID = 0
		}
		p.StartTime = time.Time{}
		p.NetSpeed = "N/A"
		p.prevBytes = 0
	}

	snap := p.snapshotLocked()
	p.mutex.Unlock()
	if globalManager != nil {
		globalManager.rebuildRegionPools()
	}
	globalHub.BroadcastStateUpdate(snap)
}

func (p *ManagedProcess) StartServer() {
	p.startWithMode(false)
}

func (p *ManagedProcess) StartLogin() {
	p.startWithMode(true)
}

func (p *ManagedProcess) startWithMode(loginFirst bool) {
	p.Stop()

	p.mutex.Lock()
	if p.isRemoved || p.State == StateRemoved {
		p.mutex.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	p.runSeq++
	seq := p.runSeq
	p.ctx = ctx
	p.cancel = cancel
	p.done = done
	p.rapidCrashCount = 0
	p.draining.Store(false)
	p.unhealthy.Store(false)
	p.consecutiveFails.Store(0)
	p.circuitUntil.Store(0)
	p.mutex.Unlock()

	go p.runLoop(seq, ctx, done, loginFirst)
}

func (p *ManagedProcess) Stop() {
	p.mutex.Lock()
	done := p.done
	cancel := p.cancel
	pidToKill := p.PID
	ptmx := p.ptmx
	alreadyIdle := done == nil
	if !alreadyIdle && !p.isRemoved {
		p.State = StateStopping
	}
	p.mutex.Unlock()

	if alreadyIdle {
		return
	}

	p.draining.Store(true)
	if globalManager != nil {
		globalManager.rebuildRegionPools()
	}

	p.appendSystemMsg("\033[33m--- 收到停止命令 ---\033[0m")
	drainDeadline := time.Now().Add(5 * time.Second)
	for atomic.LoadInt64(&p.ActiveConn) > 0 && time.Now().Before(drainDeadline) {
		time.Sleep(50 * time.Millisecond)
	}

	p.mutex.Lock()
	pidToKill = p.PID
	ptmx = p.ptmx
	p.mutex.Unlock()

	if pidToKill > 0 {
		if err := syscall.Kill(-pidToKill, syscall.SIGTERM); err != nil {
			_ = syscall.Kill(pidToKill, syscall.SIGTERM)
		}
		select {
		case <-done:
			if cancel != nil {
				cancel()
			}
			return
		case <-time.After(1500 * time.Millisecond):
		}
	}

	if cancel != nil {
		cancel()
	}
	if pidToKill > 0 {
		if err := syscall.Kill(-pidToKill, syscall.SIGKILL); err != nil {
			_ = syscall.Kill(pidToKill, syscall.SIGKILL)
		}
	}
	if ptmx != nil {
		_ = ptmx.Close()
	}

	select {
	case <-done:
	case <-time.After(3500 * time.Millisecond):
	}
}

func (p *ManagedProcess) Write(data string) error {
	p.mutex.Lock()
	ptmx := p.ptmx
	p.mutex.Unlock()
	if ptmx == nil {
		return fmt.Errorf("进程尚未启动或终端不可用")
	}
	_, err := ptmx.Write([]byte(data + "\n"))
	return err
}

func (p *ManagedProcess) forceKill() {
	p.mutex.Lock()
	pid := p.PID
	ptmx := p.ptmx
	p.mutex.Unlock()

	if pid > 0 {
		if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		p.appendSystemMsg(fmt.Sprintf("\033[31m--- 已强制终止进程组 %d ---\033[0m", pid))
	}
	if ptmx != nil {
		_ = ptmx.Close()
	}
}

func (p *ManagedProcess) isCurrentRun(seq uint64) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return p.runSeq == seq && !p.isRemoved && p.State != StateRemoved
}

func (p *ManagedProcess) runOnce(ctx context.Context, args []string, isLogin bool) (exitCode int, patternHit bool, runErr error) {
	var cmd *exec.Cmd
	if p.PythonBin != "" {
		pyArgs := append([]string{"-u", p.WrapperPath}, args...)
		cmd = exec.CommandContext(ctx, p.PythonBin, pyArgs...)
	} else {
		cmd = exec.CommandContext(ctx, p.WrapperPath, args...)
	}
	cmd.Dir = p.RuntimeDir
	cmd.Env = append(os.Environ(), "PYTHONUNBUFFERED=1", "TERM=xterm-256color")

	ptmx, err := pty.Start(cmd)
	if err != nil {
		return -1, false, err
	}

	p.mutex.Lock()
	p.cmd = cmd
	p.ptmx = ptmx
	if cmd.Process != nil {
		p.PID = cmd.Process.Pid
	}
	snap := p.snapshotLocked()
	p.mutex.Unlock()
	globalHub.BroadcastStateUpdate(snap)

	var healthCancel context.CancelFunc
	if !isLogin {
		var healthCtx context.Context
		healthCtx, healthCancel = context.WithCancel(ctx)
		go p.healthCheck(healthCtx)
	}

	buf := make([]byte, 4096)
	var lineAcc strings.Builder

	for {
		n, readErr := ptmx.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			p.appendRawLog(chunk)

			if !isLogin && len(p.RestartPatterns) > 0 {
				lineAcc.Write(chunk)
				accumulated := lineAcc.String()
				if idx := strings.LastIndexAny(accumulated, "\r\n"); idx != -1 {
					complete := accumulated[:idx]
					rest := accumulated[idx+1:]
					lineAcc.Reset()
					lineAcc.WriteString(rest)

					for _, line := range strings.FieldsFunc(complete, func(r rune) bool { return r == '\r' || r == '\n' }) {
						for _, pattern := range p.RestartPatterns {
							if pattern != "" && strings.Contains(line, pattern) {
								p.appendSystemMsg(fmt.Sprintf("\033[31m!!! [监控] 命中异常关键词 (%s)，触发重启\033[0m", pattern))
								patternHit = true
								p.forceKill()
								break
							}
						}
						if patternHit {
							break
						}
					}
					if patternHit {
						break
					}
				}
			}
		}
		if readErr != nil {
			break
		}
	}

	waitErr := cmd.Wait()
	if healthCancel != nil {
		healthCancel()
	}
	_ = ptmx.Close()

	p.mutex.Lock()
	p.ptmx = nil
	p.cmd = nil
	p.PID = 0
	p.mutex.Unlock()

	if waitErr == nil {
		return 0, patternHit, nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return exitErr.ExitCode(), patternHit, waitErr
	}
	return -1, patternHit, waitErr
}

func (p *ManagedProcess) runLoop(seq uint64, ctx context.Context, done chan struct{}, loginFirst bool) {
	defer func() {
		p.mutex.Lock()
		if p.done == done {
			p.done = nil
		}
		p.mutex.Unlock()
		close(done)
	}()

	absBaseDir := p.resolveBaseDir()
	if err := os.MkdirAll(absBaseDir, 0755); err != nil {
		p.appendSystemMsg(fmt.Sprintf("\033[31m!!! 创建会话目录失败 (%s): %v\033[0m", absBaseDir, err))
		p.setState(StateFailed)
		return
	}

	// 阶段一：一次性交互登录（--login）
	if loginFirst {
		p.setState(StateLoggingIn)
		loginArgs := p.buildLoginArgs(absBaseDir)
		p.appendSystemMsg(fmt.Sprintf("\033[36m--- 开始交互登录: %s %s ---\033[0m", filepath.Base(p.WrapperPath), strings.Join(loginArgs, " ")))

		exitCode, _, err := p.runOnce(ctx, loginArgs, true)
		if !p.isCurrentRun(seq) {
			return
		}
		if ctx.Err() != nil || p.draining.Load() {
			p.appendSystemMsg("\033[33m--- 登录已取消 ---\033[0m")
			p.setState(StateStopped)
			return
		}
		if err != nil || exitCode != 0 {
			reason := fmt.Sprintf("退出码 %d", exitCode)
			switch exitCode {
			case 1:
				reason = "认证失败或运行错误 (exit 1)"
			case 2:
				reason = "参数或输入无效 (exit 2)"
			case 124:
				reason = "认证或 2FA 超时 (exit 124)"
			}
			p.appendSystemMsg(fmt.Sprintf("\033[31m!!! 登录未完成: %s，请点击「登录」重试\033[0m", reason))
			p.setState(StateFailed)
			return
		}
		p.appendSystemMsg("\033[32m--- 登录成功 (exit 0)，自动切换启动服务... ---\033[0m")
	} else {
		storeFile := filepath.Join(absBaseDir, "store.json")
		if _, err := os.Stat(storeFile); os.IsNotExist(err) {
			p.appendSystemMsg("\033[33m--- 未检测到 store.json，请先点击「登录」完成账号认证 ---\033[0m")
			p.setState(StateStopped)
			return
		}
	}

	for {
		if !p.isCurrentRun(seq) || ctx.Err() != nil {
			if p.isCurrentRun(seq) {
				p.setState(StateStopped)
			}
			return
		}

		p.setState(StateStarting)
		serverArgs := p.buildServerArgs(absBaseDir)
		p.appendSystemMsg(fmt.Sprintf("\033[33m--- 正在启动服务: %s %s (Region: %s) ---\033[0m", filepath.Base(p.WrapperPath), strings.Join(serverArgs, " "), p.Region))

		startAt := time.Now()
		exitCode, patternHit, _ := p.runOnce(ctx, serverArgs, false)

		if !p.isCurrentRun(seq) {
			return
		}
		if ctx.Err() != nil || p.draining.Load() {
			p.appendSystemMsg("\033[33m--- 服务已停止 ---\033[0m")
			p.setState(StateStopped)
			return
		}

		p.setState(StateFailed)

		if time.Since(startAt) > RapidCrashWindow {
			p.rapidCrashCount = 0
		} else if !patternHit {
			p.rapidCrashCount++
		}

		if p.rapidCrashCount >= MaxRapidCrashes {
			p.appendSystemMsg(fmt.Sprintf("\033[31m!!! 连续 %d 次快速启动失败 (exit %d)，已暂停自动重启；如尚未登录请先点击「登录」\033[0m", MaxRapidCrashes, exitCode))
			return
		}

		delay := time.Duration(2+p.rapidCrashCount) * time.Second
		if delay > 10*time.Second {
			delay = 10 * time.Second
		}
		p.appendSystemMsg(fmt.Sprintf("\033[33m--- 服务意外退出 (exit %d)，%v 后自动重启... ---\033[0m", exitCode, delay))

		select {
		case <-ctx.Done():
			p.appendSystemMsg("\033[33m--- 服务已停止 ---\033[0m")
			p.setState(StateStopped)
			return
		case <-time.After(delay):
		}
	}
}

func (p *ManagedProcess) healthCheck(ctx context.Context) {
	checkAddr := net.JoinHostPort(p.Host, p.Port)
	healthURL := "http://" + checkAddr + "/health"
	probeClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
		},
	}

	probe := func() bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		if err != nil {
			return false
		}
		resp, err := probeClient.Do(req)
		if err != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}

	initialOK := false
	for i := 0; i < 60; i++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(1 * time.Second):
			if probe() {
				p.unhealthy.Store(false)
				p.appendSystemMsg(fmt.Sprintf("\033[32m--- 健康检查通过: http://%s ---\033[0m", checkAddr))
				p.mutex.Lock()
				if p.StartTime.IsZero() {
					p.StartTime = time.Now()
				}
				p.mutex.Unlock()
				p.setState(StateRunning)
				initialOK = true
			}
		}
		if initialOK {
			break
		}
	}

	if !initialOK {
		p.appendSystemMsg(fmt.Sprintf("\033[31m!!! 启动超时: 60秒内未监听 %s\033[0m", checkAddr))
		p.forceKill()
		return
	}

	const checkInterval = 5 * time.Second
	const ejectFailures = 2
	const maxFailures = 4
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	failCount := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !probe() {
				failCount++
				if failCount == ejectFailures {
					p.unhealthy.Store(true)
					if globalManager != nil {
						globalManager.rebuildRegionPools()
					}
					p.appendSystemMsg(fmt.Sprintf("\033[33m! 健康检查异常 (%d/%d)，已临时摘除流量: %s\033[0m", failCount, maxFailures, checkAddr))
				}
				if failCount >= maxFailures {
					p.appendSystemMsg(fmt.Sprintf("\033[31m!!! 健康检查连续 %d 次失败，执行强制重启\033[0m", failCount))
					p.forceKill()
					return
				}
			} else {
				if failCount > 0 {
					failCount = 0
					if p.unhealthy.Swap(false) && globalManager != nil {
						globalManager.rebuildRegionPools()
					}
					p.appendSystemMsg(fmt.Sprintf("\033[32m--- 健康检查已恢复 (%s) ---\033[0m", checkAddr))
				}
				p.mutex.Lock()
				state := p.State
				p.mutex.Unlock()
				if state != StateRunning && state != StateStopped && state != StateStopping && state != StateRemoved && state != StateLoggingIn {
					p.setState(StateRunning)
				}
			}
		}
	}
}

func (m *Manager) saveConfigLocked() {
	configs := make([]ProcessConfig, 0, len(m.Processes))
	for _, p := range m.Processes {
		p.mutex.Lock()
		configs = append(configs, ProcessConfig{
			ID:              p.ID,
			Region:          p.Region,
			Host:            p.Host,
			Port:            p.Port,
			BaseDir:         p.BaseDir,
			Proxy:           p.Proxy,
			RestartPatterns: p.RestartPatterns,
		})
		p.mutex.Unlock()
	}
	sort.Slice(configs, func(i, j int) bool {
		if configs[i].Region != configs[j].Region {
			return configs[i].Region < configs[j].Region
		}
		return configs[i].Port < configs[j].Port
	})

	data, err := json.MarshalIndent(configs, "", "  ")
	if err != nil {
		log.Printf("!!! 序列化 %s 失败: %v", m.ConfigPath, err)
		return
	}
	tmpFile := m.ConfigPath + ".tmp"
	if err := os.WriteFile(tmpFile, data, 0644); err != nil {
		log.Printf("!!! 写入临时配置失败: %v", err)
		return
	}
	if err := os.Rename(tmpFile, m.ConfigPath); err != nil {
		log.Printf("!!! 替换配置文件失败: %v", err)
	}
}

func (m *Manager) LoadConfig() {
	data, err := os.ReadFile(m.ConfigPath)
	if err != nil {
		log.Printf("未找到 %s，全新启动", m.ConfigPath)
		return
	}
	var configs []ProcessConfig
	if err := json.Unmarshal(data, &configs); err != nil {
		log.Printf("%s 解析失败: %v", m.ConfigPath, err)
		return
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	for _, cfg := range configs {
		port := strings.TrimSpace(cfg.Port)
		if port == "" {
			port = strings.TrimSpace(cfg.ID)
		}
		validPort, err := normalizePort(port)
		if err != nil {
			log.Printf("跳过无效端口配置 %q: %v", port, err)
			continue
		}
		cfg.ID = validPort
		cfg.Port = validPort
		p := NewManagedProcess(cfg, m.PythonBin, m.WrapperPath, m.RuntimeDir)
		m.Processes[p.ID] = p
	}
	log.Printf("从 %s 加载了 %d 个账号进程", m.ConfigPath, len(m.Processes))
}

func configsEqual(a, b ProcessConfig) bool {
	if a.Region != b.Region || a.Host != b.Host || a.Port != b.Port || a.BaseDir != b.BaseDir || a.Proxy != b.Proxy {
		return false
	}
	if len(a.RestartPatterns) != len(b.RestartPatterns) {
		return false
	}
	for i := range a.RestartPatterns {
		if a.RestartPatterns[i] != b.RestartPatterns[i] {
			return false
		}
	}
	return true
}

func (m *Manager) ReloadConfig() {
	log.Printf("--- 收到 SIGHUP，热重载 %s ---", m.ConfigPath)
	data, err := os.ReadFile(m.ConfigPath)
	if err != nil {
		log.Printf("!!! 读取配置失败: %v", err)
		return
	}
	var configs []ProcessConfig
	if err := json.Unmarshal(data, &configs); err != nil {
		log.Printf("!!! 解析配置失败: %v", err)
		return
	}

	newConfigs := make(map[string]ProcessConfig)
	for _, cfg := range configs {
		port := strings.TrimSpace(cfg.Port)
		if port == "" {
			port = strings.TrimSpace(cfg.ID)
		}
		validPort, err := normalizePort(port)
		if err != nil {
			continue
		}
		cfg.ID = validPort
		cfg.Port = validPort
		if strings.TrimSpace(cfg.Region) == "" {
			cfg.Region = "cn"
		}
		cfg.Region = strings.ToLower(strings.TrimSpace(cfg.Region))
		if strings.TrimSpace(cfg.Host) == "" {
			cfg.Host = "127.0.0.1"
		}
		if strings.TrimSpace(cfg.BaseDir) == "" {
			cfg.BaseDir = defaultBaseDir(cfg.Region, cfg.Port)
		}
		newConfigs[cfg.ID] = cfg
	}

	m.mutex.Lock()
	var toStop []*ManagedProcess
	var toStart []ProcessConfig

	for id, proc := range m.Processes {
		curCfg := ProcessConfig{
			ID:              proc.ID,
			Region:          proc.Region,
			Host:            proc.Host,
			Port:            proc.Port,
			BaseDir:         proc.BaseDir,
			Proxy:           proc.Proxy,
			RestartPatterns: proc.RestartPatterns,
		}
		newCfg, exists := newConfigs[id]
		if !exists || !configsEqual(curCfg, newCfg) {
			proc.mutex.Lock()
			proc.isRemoved = true
			proc.mutex.Unlock()
			toStop = append(toStop, proc)
			delete(m.Processes, id)
			globalHub.BroadcastProcessRemoved(id)
		}
	}

	for id, cfg := range newConfigs {
		if _, exists := m.Processes[id]; !exists {
			toStart = append(toStart, cfg)
		}
	}
	m.mutex.Unlock()

	m.rebuildRegionPools()
	for _, p := range toStop {
		p.Stop()
	}

	m.mutex.Lock()
	for _, cfg := range toStart {
		p := NewManagedProcess(cfg, m.PythonBin, m.WrapperPath, m.RuntimeDir)
		m.Processes[p.ID] = p
		p.StartServer()
	}
	m.saveConfigLocked()
	m.mutex.Unlock()
	log.Printf("--- 配置热重载完成 ---")
}

func (m *Manager) AddOrUpdateProcess(cfg ProcessConfig, loginFirst bool) (*ManagedProcess, error) {
	validPort, err := normalizePort(cfg.Port)
	if err != nil {
		return nil, err
	}
	cfg.ID = validPort
	cfg.Port = validPort

	m.mutex.Lock()
	oldProc, exists := m.Processes[cfg.ID]
	if exists {
		oldProc.mutex.Lock()
		oldProc.isRemoved = true
		oldProc.mutex.Unlock()
	}
	p := NewManagedProcess(cfg, m.PythonBin, m.WrapperPath, m.RuntimeDir)
	m.Processes[p.ID] = p
	m.saveConfigLocked()
	m.mutex.Unlock()

	if exists {
		m.rebuildRegionPools()
		oldProc.Stop()
	}
	if loginFirst {
		p.StartLogin()
	} else {
		p.StartServer()
	}
	return p, nil
}

func (m *Manager) RemoveProcess(id string) error {
	m.mutex.Lock()
	p, exists := m.Processes[id]
	if !exists {
		m.mutex.Unlock()
		return fmt.Errorf("未找到 ID 为 %s 的进程", id)
	}
	p.mutex.Lock()
	p.isRemoved = true
	absBaseDir := p.resolveBaseDir()
	p.mutex.Unlock()

	delete(m.Processes, id)
	m.saveConfigLocked()
	m.mutex.Unlock()

	m.rebuildRegionPools()
	p.Stop()
	globalHub.BroadcastProcessRemoved(id)

	// 仅自动清理位于 instances/ 下的托管会话目录，避免误删用户手动指定的外部目录
	instancesRoot := filepath.Join(m.RuntimeDir, "instances")
	rel, err := filepath.Rel(instancesRoot, absBaseDir)
	if err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		_ = os.RemoveAll(absBaseDir)
	}
	return nil
}

func (m *Manager) GetProcess(id string) *ManagedProcess {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	return m.Processes[id]
}

func (m *Manager) GetAllSnapshots() []ProcessSnapshot {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	list := make([]ProcessSnapshot, 0, len(m.Processes))
	for _, p := range m.Processes {
		list = append(list, p.Snapshot())
	}
	return list
}

func (m *Manager) GetAllProcesses() []*ManagedProcess {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	list := make([]*ManagedProcess, 0, len(m.Processes))
	for _, p := range m.Processes {
		list = append(list, p)
	}
	return list
}

var errQueueFull = errors.New("区域请求队列已满，请稍后重试")

type cacheItem struct {
	key       string
	body      []byte
	expiresAt time.Time
}

type cacheFlight struct {
	done        chan struct{}
	body        []byte
	status      int
	contentType string
	err         error
}

type ResponseCache struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	ll         *list.List
	items      map[string]*list.Element
	flights    map[string]*cacheFlight
	validator  func([]byte) bool
}

func NewResponseCache(maxEntries int, ttl time.Duration, validator func([]byte) bool) *ResponseCache {
	return &ResponseCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		ll:         list.New(),
		items:      make(map[string]*list.Element, maxEntries),
		flights:    make(map[string]*cacheFlight),
		validator:  validator,
	}
}

func (c *ResponseCache) getLocked(key string) ([]byte, bool) {
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	item := el.Value.(*cacheItem)
	if time.Now().After(item.expiresAt) {
		c.ll.Remove(el)
		delete(c.items, key)
		return nil, false
	}
	c.ll.MoveToFront(el)
	return item.body, true
}

func (c *ResponseCache) setLocked(key string, body []byte) {
	if el, ok := c.items[key]; ok {
		item := el.Value.(*cacheItem)
		item.body = body
		item.expiresAt = time.Now().Add(c.ttl)
		c.ll.MoveToFront(el)
		return
	}
	el := c.ll.PushFront(&cacheItem{
		key:       key,
		body:      body,
		expiresAt: time.Now().Add(c.ttl),
	})
	c.items[key] = el
	for c.ll.Len() > c.maxEntries {
		back := c.ll.Back()
		if back == nil {
			break
		}
		old := back.Value.(*cacheItem)
		c.ll.Remove(back)
		delete(c.items, old.key)
	}
}

func (c *ResponseCache) Do(ctx context.Context, key string, fn func() ([]byte, int, string, error)) ([]byte, int, string, error) {
	c.mu.Lock()
	if body, ok := c.getLocked(key); ok {
		c.mu.Unlock()
		return body, http.StatusOK, "application/json; charset=utf-8", nil
	}
	f, exists := c.flights[key]
	if !exists {
		f = &cacheFlight{done: make(chan struct{})}
		c.flights[key] = f
		go func() {
			defer func() {
				c.mu.Lock()
				delete(c.flights, key)
				c.mu.Unlock()
				close(f.done)
			}()
			body, status, ct, err := fn()
			f.body = body
			f.status = status
			f.contentType = ct
			f.err = err
			if err == nil && status == http.StatusOK && (c.validator == nil || c.validator(body)) {
				c.mu.Lock()
				c.setLocked(key, body)
				c.mu.Unlock()
			}
		}()
	}
	c.mu.Unlock()

	select {
	case <-f.done:
		return f.body, f.status, f.contentType, f.err
	case <-ctx.Done():
		return nil, statusForCtxErr(ctx.Err()), "application/json; charset=utf-8", ctx.Err()
	}
}

type affinityEntry struct {
	key       string
	nodeID    string
	expiresAt time.Time
}

type AffinityMap struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	ll         *list.List
	items      map[string]*list.Element
}

func NewAffinityMap(maxEntries int, ttl time.Duration) *AffinityMap {
	return &AffinityMap{
		maxEntries: maxEntries,
		ttl:        ttl,
		ll:         list.New(),
		items:      make(map[string]*list.Element, maxEntries),
	}
}

func (a *AffinityMap) Get(key string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	el, ok := a.items[key]
	if !ok {
		return ""
	}
	entry := el.Value.(*affinityEntry)
	if time.Now().After(entry.expiresAt) {
		a.ll.Remove(el)
		delete(a.items, key)
		return ""
	}
	a.ll.MoveToFront(el)
	return entry.nodeID
}

func (a *AffinityMap) Set(key string, nodeID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if el, ok := a.items[key]; ok {
		entry := el.Value.(*affinityEntry)
		entry.nodeID = nodeID
		entry.expiresAt = time.Now().Add(a.ttl)
		a.ll.MoveToFront(el)
		return
	}
	el := a.ll.PushFront(&affinityEntry{
		key:       key,
		nodeID:    nodeID,
		expiresAt: time.Now().Add(a.ttl),
	})
	a.items[key] = el
	for a.ll.Len() > a.maxEntries {
		back := a.ll.Back()
		if back == nil {
			break
		}
		old := back.Value.(*affinityEntry)
		a.ll.Remove(back)
		delete(a.items, old.key)
	}
}

type acquireWaiter struct {
	ch         chan *ManagedProcess
	affinityID string
	tried      map[string]bool
	removed    bool
}

type regionQueue struct {
	mu      sync.Mutex
	waiters *list.List
}

type RegionScheduler struct {
	manager *Manager
	queues  sync.Map
}

func NewRegionScheduler(manager *Manager) *RegionScheduler {
	return &RegionScheduler{manager: manager}
}

func (s *RegionScheduler) getQueue(rKey string) *regionQueue {
	if v, ok := s.queues.Load(rKey); ok {
		return v.(*regionQueue)
	}
	q := &regionQueue{waiters: list.New()}
	v, _ := s.queues.LoadOrStore(rKey, q)
	return v.(*regionQueue)
}

func (s *RegionScheduler) activeCandidatesLocked(rKey string, tried map[string]bool) []*ManagedProcess {
	pools, _ := s.manager.regionPools.Load().(map[string][]*ManagedProcess)
	candidates := pools[rKey]
	if len(candidates) == 0 {
		return nil
	}
	now := time.Now().UnixNano()
	healthy := make([]*ManagedProcess, 0, len(candidates))
	cooling := make([]*ManagedProcess, 0, len(candidates))
	for _, p := range candidates {
		if tried != nil && tried[p.ID] {
			continue
		}
		if p.circuitUntil.Load() <= now {
			healthy = append(healthy, p)
		} else {
			cooling = append(cooling, p)
		}
	}
	if len(healthy) > 0 {
		return healthy
	}
	return cooling
}

func (s *RegionScheduler) pickAndReserveLocked(rKey string, affinityID string, tried map[string]bool) (*ManagedProcess, bool) {
	active := s.activeCandidatesLocked(rKey, tried)
	n := len(active)
	if n == 0 {
		return nil, false
	}

	if affinityID != "" {
		for _, p := range active {
			if p.ID == affinityID && atomic.LoadInt64(&p.ActiveConn) < MaxInFlightPerBackend {
				atomic.AddInt64(&p.ActiveConn, 1)
				atomic.AddUint64(&p.TotalRequests, 1)
				return p, true
			}
		}
	}

	startIdx := int(s.manager.nextRegionCounter(rKey) % uint64(n))
	var best *ManagedProcess
	var bestConn int64 = -1
	var bestLat int64 = -1
	for i := 0; i < n; i++ {
		p := active[(startIdx+i)%n]
		c := atomic.LoadInt64(&p.ActiveConn)
		if c >= MaxInFlightPerBackend {
			continue
		}
		lat := p.ewmaLatencyNs.Load()
		if best == nil || c < bestConn || (c == bestConn && ((bestLat > 0 && lat == 0) || (bestLat > 0 && lat > 0 && lat < bestLat))) {
			best = p
			bestConn = c
			bestLat = lat
		}
	}
	if best == nil {
		return nil, true
	}

	atomic.AddInt64(&best.ActiveConn, 1)
	atomic.AddUint64(&best.TotalRequests, 1)
	return best, true
}

func (s *RegionScheduler) dispatchLocked(rKey string, rq *regionQueue) {
	for el := rq.waiters.Front(); el != nil; {
		next := el.Next()
		w := el.Value.(*acquireWaiter)
		p, hasCand := s.pickAndReserveLocked(rKey, w.affinityID, w.tried)
		if !hasCand {
			rq.waiters.Remove(el)
			w.removed = true
			w.ch <- nil
			el = next
			continue
		}
		if p != nil {
			rq.waiters.Remove(el)
			w.removed = true
			w.ch <- p
			el = next
			continue
		}
		if len(w.tried) == 0 {
			break
		}
		el = next
	}
}

func (s *RegionScheduler) Acquire(ctx context.Context, region string, affinityID string, tried map[string]bool) (*ManagedProcess, error) {
	rKey := strings.ToLower(region)
	rq := s.getQueue(rKey)

	rq.mu.Lock()
	if rq.waiters.Len() == 0 {
		p, hasCand := s.pickAndReserveLocked(rKey, affinityID, tried)
		if p != nil {
			rq.mu.Unlock()
			return p, nil
		}
		if !hasCand {
			rq.mu.Unlock()
			return nil, nil
		}
	} else {
		if len(s.activeCandidatesLocked(rKey, tried)) == 0 {
			rq.mu.Unlock()
			return nil, nil
		}
		if rq.waiters.Len() >= MaxRegionQueueSize {
			rq.mu.Unlock()
			return nil, errQueueFull
		}
	}

	w := &acquireWaiter{
		ch:         make(chan *ManagedProcess, 1),
		affinityID: affinityID,
		tried:      tried,
	}
	el := rq.waiters.PushBack(w)
	s.dispatchLocked(rKey, rq)
	rq.mu.Unlock()

	select {
	case p := <-w.ch:
		return p, nil
	case <-ctx.Done():
		rq.mu.Lock()
		if !w.removed {
			rq.waiters.Remove(el)
			w.removed = true
			rq.mu.Unlock()
			return nil, ctx.Err()
		}
		rq.mu.Unlock()
		p := <-w.ch
		if p != nil {
			s.Release(p)
		}
		return nil, ctx.Err()
	}
}

func (s *RegionScheduler) Release(p *ManagedProcess) {
	if p == nil {
		return
	}
	rKey := strings.ToLower(p.Region)
	rq := s.getQueue(rKey)
	rq.mu.Lock()
	if atomic.AddInt64(&p.ActiveConn, -1) < 0 {
		atomic.StoreInt64(&p.ActiveConn, 0)
	}
	s.dispatchLocked(rKey, rq)
	rq.mu.Unlock()
}

func (s *RegionScheduler) NotifyRegion(region string) {
	rKey := strings.ToLower(region)
	rq := s.getQueue(rKey)
	rq.mu.Lock()
	s.dispatchLocked(rKey, rq)
	rq.mu.Unlock()
}

func (s *RegionScheduler) NotifyAll() {
	s.queues.Range(func(key, value any) bool {
		rKey := key.(string)
		rq := value.(*regionQueue)
		rq.mu.Lock()
		s.dispatchLocked(rKey, rq)
		rq.mu.Unlock()
		return true
	})
}

func statusForCtxErr(err error) int {
	if errors.Is(err, context.DeadlineExceeded) {
		return http.StatusGatewayTimeout
	}
	return 499
}

func isOKJSON(body []byte) bool {
	var resp struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return false
	}
	return resp.Code == 0
}

func isOKTokenJSON(body []byte) bool {
	var resp struct {
		Code int `json:"code"`
		Data struct {
			MusicToken string `json:"music_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return false
	}
	return resp.Code == 0 && resp.Data.MusicToken != ""
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code": status,
		"msg":  msg,
	})
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHopHeader(k) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func (m *Manager) GetRunningRegions() ([]string, map[string]int) {
	pools, _ := m.regionPools.Load().(map[string][]*ManagedProcess)
	regions := make([]string, 0, len(pools))
	counts := make(map[string]int, len(pools))
	for r, list := range pools {
		if len(list) > 0 {
			regions = append(regions, r)
			counts[r] = len(list)
		}
	}
	sort.Strings(regions)
	return regions, counts
}

type RegionalProxy struct {
	manager    *Manager
	transport  *http.Transport
	keyCache   *ResponseCache
	tokenCache *ResponseCache
	affinity   *AffinityMap
}

func NewRegionalProxy(manager *Manager) *RegionalProxy {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 60 * time.Second,
		}).DialContext,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		WriteBufferSize:       32 * 1024,
		ReadBufferSize:        32 * 1024,
		ForceAttemptHTTP2:     false,
	}
	return &RegionalProxy{
		manager:    manager,
		transport:  transport,
		keyCache:   NewResponseCache(4096, 12*time.Hour, isOKJSON),
		tokenCache: NewResponseCache(128, 15*time.Second, isOKTokenJSON),
		affinity:   NewAffinityMap(4096, 2*time.Minute),
	}
}

func (rp *RegionalProxy) executeUpstream(ctx context.Context, r *http.Request, region string, targetPath string, reqBody []byte) ([]byte, int, http.Header, error) {
	rKey := strings.ToLower(region)
	adamID := strings.TrimSpace(r.URL.Query().Get("adamId"))
	preferredNodeID := ""
	if targetPath == "/key" && adamID != "" {
		preferredNodeID = rp.affinity.Get(rKey + "|" + adamID)
	}

	canRetry := r.Method == http.MethodGet || r.Method == http.MethodHead
	maxAttempts := 1
	if canRetry {
		maxAttempts = 3
	}

	tried := make(map[string]bool, maxAttempts)
	var lastBody []byte
	var lastStatus int
	var lastHeaders http.Header
	var lastErr error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, statusForCtxErr(ctx.Err()), nil, ctx.Err()
		}

		affID := ""
		if attempt == 0 {
			affID = preferredNodeID
		}
		target, acqErr := rp.manager.scheduler.Acquire(ctx, rKey, affID, tried)
		if acqErr != nil {
			if errors.Is(acqErr, errQueueFull) {
				return nil, http.StatusTooManyRequests, nil, acqErr
			}
			return nil, statusForCtxErr(acqErr), nil, acqErr
		}
		if target == nil {
			if attempt == 0 {
				return nil, http.StatusServiceUnavailable, nil, fmt.Errorf("区域 [%s] 暂无运行中的后端账号", region)
			}
			break
		}
		tried[target.ID] = true

		rawURL := "http://" + target.TargetAddr + targetPath
		if r.URL.RawQuery != "" {
			rawURL += "?" + r.URL.RawQuery
		}

		var bodyReader io.Reader
		if len(reqBody) > 0 {
			bodyReader = bytes.NewReader(reqBody)
		}
		upReq, err := http.NewRequestWithContext(ctx, r.Method, rawURL, bodyReader)
		if err != nil {
			rp.manager.scheduler.Release(target)
			return nil, http.StatusBadRequest, nil, err
		}
		copyHeaders(upReq.Header, r.Header)
		upReq.Host = target.TargetAddr

		start := time.Now()
		resp, err := rp.transport.RoundTrip(upReq)
		if err != nil {
			if ctx.Err() != nil {
				rp.manager.scheduler.Release(target)
				return nil, statusForCtxErr(ctx.Err()), nil, ctx.Err()
			}
			target.recordFailure()
			rp.manager.scheduler.Release(target)
			lastErr = err
			continue
		}

		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		elapsed := time.Since(start)
		atomic.AddUint64(&target.ProxyBytesSent, uint64(len(respBody)))

		if readErr != nil {
			if ctx.Err() != nil {
				rp.manager.scheduler.Release(target)
				return nil, statusForCtxErr(ctx.Err()), nil, ctx.Err()
			}
			target.recordFailure()
			rp.manager.scheduler.Release(target)
			lastErr = readErr
			continue
		}

		if resp.StatusCode >= 500 {
			target.recordFailure()
			rp.manager.scheduler.Release(target)
			lastBody = respBody
			lastStatus = resp.StatusCode
			lastHeaders = resp.Header
			lastErr = nil
			continue
		}

		target.recordSuccess(elapsed)
		rp.manager.scheduler.Release(target)

		if targetPath == "/m3u8" && adamID != "" && resp.StatusCode == http.StatusOK && isOKJSON(respBody) {
			rp.affinity.Set(rKey+"|"+adamID, target.ID)
		}
		return respBody, resp.StatusCode, resp.Header, nil
	}

	if lastStatus > 0 {
		return lastBody, lastStatus, lastHeaders, nil
	}
	if lastErr != nil {
		return nil, http.StatusBadGateway, nil, lastErr
	}
	return nil, http.StatusServiceUnavailable, nil, fmt.Errorf("区域 [%s] 暂无可用后端", region)
}

func (rp *RegionalProxy) forward(w http.ResponseWriter, r *http.Request, region string, targetPath string) {
	if r.Method == http.MethodGet && targetPath == "/key" {
		uri := strings.TrimSpace(r.URL.Query().Get("uri"))
		if uri != "" {
			cacheKey := strings.ToLower(region) + "|" + uri
			reqSnap := r.Clone(context.Background())
			body, status, ct, err := rp.keyCache.Do(r.Context(), cacheKey, func() ([]byte, int, string, error) {
				upCtx, upCancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer upCancel()
				b, s, h, e := rp.executeUpstream(upCtx, reqSnap, region, targetPath, nil)
				contentType := "application/json; charset=utf-8"
				if h != nil && h.Get("Content-Type") != "" {
					contentType = h.Get("Content-Type")
				}
				return b, s, contentType, e
			})
			if err != nil {
				writeJSONError(w, status, err.Error())
				return
			}
			w.Header().Set("Content-Type", ct)
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(status)
			_, _ = w.Write(body)
			return
		}
	}

	if r.Method == http.MethodGet && targetPath == "/token" {
		cacheKey := strings.ToLower(region)
		reqSnap := r.Clone(context.Background())
		body, status, ct, err := rp.tokenCache.Do(r.Context(), cacheKey, func() ([]byte, int, string, error) {
			upCtx, upCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer upCancel()
			b, s, h, e := rp.executeUpstream(upCtx, reqSnap, region, targetPath, nil)
			contentType := "application/json; charset=utf-8"
			if h != nil && h.Get("Content-Type") != "" {
				contentType = h.Get("Content-Type")
			}
			return b, s, contentType, e
		})
		if err != nil {
			writeJSONError(w, status, err.Error())
			return
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}

	var reqBody []byte
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		reqBody, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
	}

	body, status, headers, err := rp.executeUpstream(r.Context(), r, region, targetPath, reqBody)
	if err != nil {
		writeJSONError(w, status, err.Error())
		return
	}
	if headers != nil {
		copyHeaders(w.Header(), headers)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func handleRegionsAPI(w http.ResponseWriter, r *http.Request) {
	regions, counts := globalManager.GetRunningRegions()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"regions": regions,
		"counts":  counts,
	})
}

func handleUnifiedRegionProxy(w http.ResponseWriter, r *http.Request, rp *RegionalProxy) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/region/")
	parts := strings.SplitN(trimmed, "/", 2)
	region := strings.ToLower(strings.TrimSpace(parts[0]))
	if region == "" {
		writeJSONError(w, http.StatusBadRequest, "missing region")
		return
	}
	subPath := "/"
	if len(parts) == 2 && parts[1] != "" {
		subPath = "/" + parts[1]
	}
	rp.forward(w, r, region, subPath)
}

func startRegionalHTTPProxy(region string, addr string, rp *RegionalProxy, ready chan struct{}) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rp.forward(w, r, region, r.URL.Path)
	})

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("[PROXY-%s] HTTP 负载均衡启动失败 (%s): %v", strings.ToUpper(region), addr, err)
		close(ready)
		return
	}

	srv := &http.Server{
		Handler:      handler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 90 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	log.Printf("[PROXY-%s] HTTP 负载均衡已启动 -> http://%s", strings.ToUpper(region), addr)
	close(ready)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("[PROXY-%s] 服务异常退出: %v", strings.ToUpper(region), err)
	}
}

// ==================== 系统监控 ====================

func readCPUSample() (idle, total uint64) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	if scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) > 4 && fields[0] == "cpu" {
			for i := 1; i < len(fields); i++ {
				val, _ := strconv.ParseUint(fields[i], 10, 64)
				total += val
				if i == 4 {
					idle += val
				}
			}
		}
	}
	return
}

func readMemUsage() float64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	var total, avail float64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) < 2 {
			continue
		}
		if parts[0] == "MemTotal:" {
			total, _ = strconv.ParseFloat(parts[1], 64)
		} else if parts[0] == "MemAvailable:" {
			avail, _ = strconv.ParseFloat(parts[1], 64)
		}
	}
	if total > 0 {
		return ((total - avail) / total) * 100
	}
	return 0
}

func readNetStats() (rx, tx uint64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, ":") {
			continue
		}
		cleanParts := strings.Fields(strings.ReplaceAll(line, ":", " "))
		if len(cleanParts) < 10 || strings.HasPrefix(cleanParts[0], "lo") {
			continue
		}
		r, _ := strconv.ParseUint(cleanParts[1], 10, 64)
		t, _ := strconv.ParseUint(cleanParts[9], 10, 64)
		rx += r
		tx += t
	}
	return
}

func monitorSystem() {
	prevIdle, prevTotal := readCPUSample()
	prevRx, prevTx := readNetStats()
	for {
		time.Sleep(1 * time.Second)
		currIdle, currTotal := readCPUSample()
		idleDiff := float64(currIdle - prevIdle)
		totalDiff := float64(currTotal - prevTotal)
		cpuUsage := 0.0
		if totalDiff > 0 {
			cpuUsage = (1.0 - (idleDiff / totalDiff)) * 100.0
		}
		prevIdle, prevTotal = currIdle, currTotal

		memUsage := readMemUsage()
		currRx, currTx := readNetStats()
		downRate := float64(currRx - prevRx)
		upRate := float64(currTx - prevTx)
		prevRx, prevTx = currRx, currTx

		globalHub.BroadcastSystemStats(SystemStats{
			OSInfo:      globalManager.ServerOS,
			CPUUsage:    cpuUsage,
			MemUsage:    memUsage,
			NetDownRate: downRate,
			NetUpRate:   upRate,
		})
	}
}

func formatProcessSpeed(bytes uint64) string {
	if bytes < 1024 {
		return fmt.Sprintf("%d B/s", bytes)
	}
	k := float64(bytes) / 1024
	if k < 1024 {
		return fmt.Sprintf("%.1f KB/s", k)
	}
	return fmt.Sprintf("%.1f MB/s", k/1024)
}

func monitorNetworkSpeed() {
	for {
		time.Sleep(1 * time.Second)
		procs := globalManager.GetAllProcesses()
		for _, p := range procs {
			p.mutex.Lock()
			if p.State == StateRunning {
				currBytes := atomic.LoadUint64(&p.ProxyBytesSent)
				diff := uint64(0)
				if p.prevBytes > 0 && currBytes >= p.prevBytes {
					diff = currBytes - p.prevBytes
				}
				p.prevBytes = currBytes
				p.NetSpeed = formatProcessSpeed(diff)
				snap := p.snapshotLocked()
				p.mutex.Unlock()
				globalHub.BroadcastStateUpdate(snap)
			} else {
				p.prevBytes = 0
				if p.NetSpeed != "N/A" {
					p.NetSpeed = "N/A"
					snap := p.snapshotLocked()
					p.mutex.Unlock()
					globalHub.BroadcastStateUpdate(snap)
				} else {
					p.mutex.Unlock()
				}
			}
		}
	}
}

// ==================== WebSocket Hub ====================

type Client struct {
	hub  *Hub
	conn *websocket.Conn
	send chan []byte
}

func (c *Client) writePump() {
	defer c.conn.Close()
	for msg := range c.send {
		_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
			return
		}
	}
}

type UnicastReq struct {
	Client *Client
	Msg    []byte
}

type Hub struct {
	clients     map[*Client]bool
	clientCount atomic.Int64
	broadcast   chan []byte
	unicast     chan UnicastReq
	register    chan *Client
	unregister  chan *Client
	mutex       sync.Mutex
}

func newHub() *Hub {
	return &Hub{
		clients:    make(map[*Client]bool),
		broadcast:  make(chan []byte, 256),
		unicast:    make(chan UnicastReq, 256),
		register:   make(chan *Client),
		unregister: make(chan *Client),
	}
}

func (h *Hub) SendJSON(client *Client, v interface{}) {
	data, err := json.Marshal(v)
	if err == nil {
		select {
		case h.unicast <- UnicastReq{Client: client, Msg: data}:
		default:
		}
	}
}

func (h *Hub) run() {
	for {
		select {
		case client := <-h.register:
			h.mutex.Lock()
			h.clients[client] = true
			h.clientCount.Store(int64(len(h.clients)))
			h.mutex.Unlock()
		case client := <-h.unregister:
			h.mutex.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				close(client.send)
				h.clientCount.Store(int64(len(h.clients)))
			}
			h.mutex.Unlock()
		case message := <-h.broadcast:
			h.mutex.Lock()
			for client := range h.clients {
				select {
				case client.send <- message:
				default:
					delete(h.clients, client)
					close(client.send)
				}
			}
			h.clientCount.Store(int64(len(h.clients)))
			h.mutex.Unlock()
		case req := <-h.unicast:
			h.mutex.Lock()
			if _, ok := h.clients[req.Client]; ok {
				select {
				case req.Client.send <- req.Msg:
				default:
					delete(h.clients, req.Client)
					close(req.Client.send)
					h.clientCount.Store(int64(len(h.clients)))
				}
			}
			h.mutex.Unlock()
		}
	}
}

type WSMessage struct {
	Type       string      `json:"type"`
	ID         string      `json:"id,omitempty"`
	Region     string      `json:"region,omitempty"`
	Host       string      `json:"host,omitempty"`
	Port       string      `json:"port,omitempty"`
	BaseDir    string      `json:"baseDir,omitempty"`
	Proxy      string      `json:"proxy,omitempty"`
	LoginFirst bool        `json:"loginFirst,omitempty"`
	Data       string      `json:"data,omitempty"`
	Payload    interface{} `json:"payload,omitempty"`
}

func (h *Hub) tryBroadcast(msg WSMessage) {
	if h.clientCount.Load() == 0 {
		return
	}
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}
	select {
	case h.broadcast <- data:
	default:
	}
}

func (h *Hub) BroadcastStateUpdate(snap ProcessSnapshot) {
	h.tryBroadcast(WSMessage{
		Type:    "state_update",
		ID:      snap.ID,
		Payload: snap,
	})
}

func (h *Hub) BroadcastRawLog(id string, chunk string) {
	h.tryBroadcast(WSMessage{
		Type: "log_raw",
		ID:   id,
		Data: chunk,
	})
}

func (h *Hub) BroadcastProcessRemoved(id string) {
	h.tryBroadcast(WSMessage{
		Type: "process_removed",
		ID:   id,
	})
}

func (h *Hub) BroadcastSystemStats(stats SystemStats) {
	h.tryBroadcast(WSMessage{
		Type:    "system_stats",
		Payload: stats,
	})
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

func handleWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Println(err)
		return
	}
	client := &Client{
		hub:  globalHub,
		conn: conn,
		send: make(chan []byte, 256),
	}
	globalHub.register <- client
	go client.writePump()

	globalHub.SendJSON(client, WSMessage{
		Type:    "full_status",
		Payload: globalManager.GetAllSnapshots(),
	})

	for {
		msgType, message, err := conn.ReadMessage()
		if err != nil {
			globalHub.unregister <- client
			break
		}
		if msgType != websocket.TextMessage {
			continue
		}
		var msg WSMessage
		if err := json.Unmarshal(message, &msg); err != nil {
			continue
		}

		switch msg.Type {
		case "add_process":
			cfg := ProcessConfig{
				Region:  msg.Region,
				Host:    msg.Host,
				Port:    msg.Port,
				BaseDir: msg.BaseDir,
				Proxy:   msg.Proxy,
			}
			if _, err := globalManager.AddOrUpdateProcess(cfg, msg.LoginFirst); err != nil {
				globalHub.SendJSON(client, WSMessage{
					Type: "error",
					Data: err.Error(),
				})
			}

		case "login_process":
			if p := globalManager.GetProcess(msg.ID); p != nil {
				go p.StartLogin()
			}

		case "start_process", "restart_process":
			if p := globalManager.GetProcess(msg.ID); p != nil {
				go p.StartServer()
			}

		case "stop_process":
			if p := globalManager.GetProcess(msg.ID); p != nil {
				go p.Stop()
			}

		case "remove_process":
			go func(id string) {
				if err := globalManager.RemoveProcess(id); err != nil {
					log.Printf("移除进程 [%s] 失败: %v", id, err)
				}
			}(msg.ID)

		case "stdin":
			p := globalManager.GetProcess(msg.ID)
			if p != nil {
				if err := p.Write(msg.Data); err != nil {
					globalHub.SendJSON(client, WSMessage{
						Type: "log_raw",
						ID:   msg.ID,
						Data: fmt.Sprintf("\r\n\033[31m写入失败: %v\033[0m\r\n", err),
					})
				}
			} else {
				globalHub.SendJSON(client, WSMessage{
					Type: "log_raw",
					ID:   msg.ID,
					Data: "\r\n\033[31m写入失败: 进程不存在\033[0m\r\n",
				})
			}

		case "get_logs":
			if p := globalManager.GetProcess(msg.ID); p != nil {
				p.mutex.Lock()
				rawCopy := string(p.rawLogBuf)
				p.mutex.Unlock()
				globalHub.SendJSON(client, WSMessage{
					Type: "full_log_raw",
					ID:   p.ID,
					Data: rawCopy,
				})
			}
		}
	}
}

func handleSignals(m *Manager) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	for range c {
		m.ReloadConfig()
	}
}

func main() {
	configPath := flag.String("config", "config.yaml", "path to config.yaml")
	flag.Parse()

	data, err := os.ReadFile(*configPath)
	if err != nil {
		log.Fatalf("读取配置文件失败: %v", err)
	}

	var rawMap map[string]yaml.Node
	if err := yaml.Unmarshal(data, &rawMap); err != nil {
		log.Fatalf("解析配置文件失败: %v", err)
	}

	var serverCfg ServerConfig
	if node, ok := rawMap["server"]; ok {
		_ = node.Decode(&serverCfg)
		delete(rawMap, "server")
	}
	if serverCfg.WebListen == "" {
		serverCfg.WebListen = "0.0.0.0:8080"
	}

	var wrapperCfg WrapperConfig
	if node, ok := rawMap["wrapper"]; ok {
		_ = node.Decode(&wrapperCfg)
		delete(rawMap, "wrapper")
	}
	if wrapperCfg.Path == "" {
		wrapperCfg.Path = "./Hiro.py"
	}
	if wrapperCfg.StateFile == "" {
		wrapperCfg.StateFile = "manager.json"
	}
	if len(wrapperCfg.RestartPatterns) > 0 {
		GlobalRestartPatterns = wrapperCfg.RestartPatterns
	}

	if _, err := os.Stat(wrapperCfg.Path); os.IsNotExist(err) {
		log.Fatalf("找不到解密后端程序: %s", wrapperCfg.Path)
	}

	globalHub = newHub()
	globalManager = NewManager(wrapperCfg.PythonBin, wrapperCfg.Path, wrapperCfg.StateFile)

	go globalHub.run()
	go monitorSystem()
	go monitorNetworkSpeed()
	go handleSignals(globalManager)

	fmt.Println()
	procs := globalManager.GetAllProcesses()
	sort.Slice(procs, func(i, j int) bool { return procs[i].ID < procs[j].ID })
	for _, p := range procs {
		p.StartServer()
		time.Sleep(50 * time.Millisecond)
	}

	regionNames := make([]string, 0, len(rawMap))
	for k := range rawMap {
		regionNames = append(regionNames, k)
	}
	sort.Strings(regionNames)

	sharedProxy := NewRegionalProxy(globalManager)

	for _, regionName := range regionNames {
		var rCfg RegionConfig
		node := rawMap[regionName]
		if err := node.Decode(&rCfg); err == nil && rCfg.ListenPort != "" {
			ready := make(chan struct{})
			go startRegionalHTTPProxy(regionName, rCfg.ListenPort, sharedProxy, ready)
			<-ready
		}
	}

	http.HandleFunc("/ws", handleWebSocket)
	http.HandleFunc("/api/regions", handleRegionsAPI)
	http.HandleFunc("/region/", func(w http.ResponseWriter, r *http.Request) {
		handleUnifiedRegionProxy(w, r, sharedProxy)
	})
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "index.html")
	})

	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM)
		<-c
		log.Println("正在停止所有账号进程...")
		for _, p := range globalManager.GetAllProcesses() {
			p.Stop()
		}
		os.Exit(0)
	}()

	fmt.Println()
	log.Printf("WebUI: http://%s", serverCfg.WebListen)
	httpServer := &http.Server{
		Addr:         serverCfg.WebListen,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 90 * time.Second,
	}
	if err := httpServer.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}