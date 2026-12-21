package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/creack/pty"
)

var (
	reLoginStorefront = regexp.MustCompile(`login ok:\s*storefront=([0-9A-Za-z_-]+)`)
)

type loginClaim struct {
	Code      string
	UserID    string
	Email     string
	CompatKey string
	ProcessID string
	Region    string
	ExpiresAt int64
}

type ManagedProcess struct {
	ID              string
	OwnerID         string
	OwnerEmail      string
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
	Enabled         bool

	State          ProcessState
	PID            int
	StartTime      time.Time
	NetSpeed       string
	prevBytes      uint64
	ProxyBytesSent uint64
	ActiveConn     int64
	TotalRequests  uint64

	isRemoved       bool
	isPublicTemp    bool
	publicToken     string
	loginStage      string
	capturedEmail   string
	capturedPass    string
	runSeq          uint64
	rapidCrashCount int
	draining        atomic.Bool
	unhealthy       atomic.Bool
	ctx             context.Context
	cancel          context.CancelFunc
	cmd             *exec.Cmd
	ptmx            io.ReadWriteCloser
	done            chan struct{}
	rawLogBuf       []byte
	mutex           sync.Mutex
	manager         *Manager
}

type Manager struct {
	AppCfg      AppConfig
	PythonBin   string
	WrapperPath string
	RuntimeDir  string
	ServerOS    string

	store     *Store
	eafp      *EafpPoolTracker
	cache     *TieredCache
	telemetry *TelemetryService
	hub       *Hub

	Processes map[string]*ManagedProcess
	claims    map[string]loginClaim
	mutex     sync.RWMutex
	claimsMu  sync.Mutex
}

func NewManager(appCfg AppConfig, store *Store, eafp *EafpPoolTracker, cache *TieredCache, telemetry *TelemetryService, hub *Hub) *Manager {
	wPath := strings.TrimSpace(appCfg.Wrapper.Path)
	if wPath == "" {
		wPath = "./Hiro.py"
	}
	absBin, err := filepath.Abs(wPath)
	if err != nil {
		absBin = wPath
	}
	runtimeDir := filepath.Dir(absBin)
	pyBin := strings.TrimSpace(appCfg.Wrapper.PythonBin)
	if pyBin == "" && strings.HasSuffix(strings.ToLower(absBin), ".py") {
		pyBin = "python3"
	}
	if appCfg.Server.PortMin <= 0 {
		appCfg.Server.PortMin = 12340
	}
	if appCfg.Server.PortMax <= appCfg.Server.PortMin {
		appCfg.Server.PortMax = appCfg.Server.PortMin + 600
	}
	if appCfg.Server.MaxProcesses <= 0 {
		appCfg.Server.MaxProcesses = 64
	}
	if appCfg.Server.MaxAccountsPerUser <= 0 {
		appCfg.Server.MaxAccountsPerUser = 3
	}

	m := &Manager{
		AppCfg:      appCfg,
		PythonBin:   pyBin,
		WrapperPath: absBin,
		RuntimeDir:  runtimeDir,
		ServerOS:    getOSName(),
		store:       store,
		eafp:        eafp,
		cache:       cache,
		telemetry:   telemetry,
		hub:         hub,
		Processes:   make(map[string]*ManagedProcess),
		claims:      make(map[string]loginClaim),
	}
	m.loadProcessesFromStore()
	return m
}

func (m *Manager) loadProcessesFromStore() {
	configs, err := m.store.ListProcessConfigs()
	if err != nil {
		log.Printf("load processes failed: %v", err)
		return
	}
	m.mutex.Lock()
	defer m.mutex.Unlock()
	for _, cfg := range configs {
		p := m.newManagedProcess(cfg)
		m.Processes[p.ID] = p
	}
	log.Printf("loaded %d managed account processes", len(m.Processes))
}

func defaultBaseDir(ownerID, region, port string) string {
	reg := strings.ToLower(strings.TrimSpace(region))
	if reg == "" {
		reg = "cn"
	}
	if ownerID != "" {
		safeOwner := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
				return r
			}
			return '_'
		}, ownerID)
		return filepath.Join("instances", fmt.Sprintf("%s_%s_%s", safeOwner, reg, port))
	}
	return filepath.Join("instances", fmt.Sprintf("%s_%s", reg, port))
}

func (m *Manager) newManagedProcess(cfg ProcessConfig) *ManagedProcess {
	region := strings.ToLower(strings.TrimSpace(cfg.Region))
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
		baseDir = defaultBaseDir(cfg.OwnerID, region, port)
	}
	patterns := cfg.RestartPatterns
	if len(patterns) == 0 && len(m.AppCfg.Wrapper.RestartPatterns) > 0 {
		patterns = make([]string, len(m.AppCfg.Wrapper.RestartPatterns))
		copy(patterns, m.AppCfg.Wrapper.RestartPatterns)
	}
	return &ManagedProcess{
		ID:              port,
		OwnerID:         strings.TrimSpace(cfg.OwnerID),
		OwnerEmail:      strings.ToLower(strings.TrimSpace(cfg.OwnerEmail)),
		Region:          region,
		Host:            host,
		Port:            port,
		TargetAddr:      net.JoinHostPort(host, port),
		BaseDir:         baseDir,
		Proxy:           strings.TrimSpace(cfg.Proxy),
		RestartPatterns: patterns,
		PythonBin:       m.PythonBin,
		WrapperPath:     m.WrapperPath,
		RuntimeDir:      m.RuntimeDir,
		Enabled:         cfg.Enabled,
		State:           StateStopped,
		NetSpeed:        "N/A",
		rawLogBuf:       make([]byte, 0, 8192),
		manager:         m,
	}
}

func (p *ManagedProcess) resolveBaseDir() string {
	if filepath.IsAbs(p.BaseDir) {
		return filepath.Clean(p.BaseDir)
	}
	return filepath.Join(p.RuntimeDir, p.BaseDir)
}

func hasAccountSessionFiles(absBaseDir string) bool {
	found := false
	_ = filepath.WalkDir(absBaseDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		switch strings.ToLower(d.Name()) {
		case "accounts.json", "session.json", "store.json", "device.json":
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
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

func (p *ManagedProcess) Snapshot() ProcessSnapshot {
	p.mutex.Lock()
	snap := p.snapshotLocked()
	p.mutex.Unlock()
	if p.manager != nil {
		meta := p.manager.store.GetSourceMeta(snap.ID)
		snap.Weight = meta.Weight
		snap.Limits = SourceLimits{
			MaxPerMinute:           meta.MaxPerMinute,
			MaxConcurrency:         meta.MaxConcurrency,
			MaxPlaybackConcurrency: meta.MaxPlaybackConcurrency,
		}
		if p.manager.eafp != nil {
			snap.Health = p.manager.eafp.GetHealthView(snap.ID, time.Now().UnixMilli())
		}
		eff := ResolveEffectiveConfig(p.manager.AppCfg.Server, p.manager.store.LoadRuntimeConfig())
		snap.IsDefault = eff.DefaultSourceID == snap.ID
	}
	return snap
}

func (p *ManagedProcess) snapshotLocked() ProcessSnapshot {
	patterns := make([]string, len(p.RestartPatterns))
	copy(patterns, p.RestartPatterns)
	return ProcessSnapshot{
		ID:              p.ID,
		OwnerID:         p.OwnerID,
		OwnerEmail:      p.OwnerEmail,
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
		Enabled:         p.Enabled,
	}
}

func (p *ManagedProcess) appendRawLog(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	p.mutex.Lock()
	ownerID := p.OwnerID
	pubTok := p.publicToken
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
	if p.manager != nil && p.manager.hub != nil {
		p.manager.hub.BroadcastRawLog(ownerID, pubTok, p.ID, string(chunk))
	}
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
	log.Printf("process [%s/%s] state: %s", p.Region, p.ID, p.State)

	if newState == StateStopped || newState == StateFailed || newState == StateExpired || newState == StateLoggingIn {
		if newState != StateLoggingIn {
			p.PID = 0
		}
		p.StartTime = time.Time{}
		p.NetSpeed = "N/A"
		p.prevBytes = 0
	}
	p.mutex.Unlock()

	if p.manager != nil && p.manager.hub != nil {
		p.manager.hub.BroadcastStateUpdate(p.Snapshot())
	}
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
	p.loginStage = ""
	p.capturedEmail = ""
	p.capturedPass = ""
	p.draining.Store(false)
	p.unhealthy.Store(false)
	p.mutex.Unlock()

	go p.runLoop(seq, ctx, done, loginFirst)
}

func (p *ManagedProcess) Stop() {
	p.mutex.Lock()
	done := p.done
	cancel := p.cancel
	alreadyIdle := done == nil
	if !alreadyIdle && !p.isRemoved {
		p.State = StateStopping
	}
	p.mutex.Unlock()
	if alreadyIdle {
		return
	}

	p.draining.Store(true)
	p.appendSystemMsg("\033[33m--- stopping process ---\033[0m")

	deadline := time.Now().Add(5 * time.Second)
	for atomic.LoadInt64(&p.ActiveConn) > 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}

	p.mutex.Lock()
	pidToKill := p.PID
	ptmx := p.ptmx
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

func sanitizeNonAdminInput(data string) string {
	var b strings.Builder
	b.Grow(len(data))
	for _, r := range data {
		if r < 32 || r == 127 {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (p *ManagedProcess) Write(data string, isAdmin bool) error {
	clean := data
	if !isAdmin {
		clean = sanitizeNonAdminInput(data)
	}
	p.mutex.Lock()
	ptmx := p.ptmx
	stage := p.loginStage
	if stage == "email" && strings.TrimSpace(clean) != "" {
		p.capturedEmail = strings.ToLower(strings.TrimSpace(clean))
	} else if stage == "password" && clean != "" {
		p.capturedPass = clean
	}
	p.mutex.Unlock()

	if ptmx == nil {
		return errors.New("process not running or pty unavailable")
	}
	_, err := ptmx.Write([]byte(clean + "\n"))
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
		p.appendSystemMsg(fmt.Sprintf("\033[31m--- force killed process group %d ---\033[0m", pid))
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

func (p *ManagedProcess) runOnce(ctx context.Context, args []string, isLogin bool) (int, bool, string, error) {
	var cmd *exec.Cmd
	if p.PythonBin != "" {
		fullArgs := append([]string{"-u", p.WrapperPath}, args...)
		cmd = exec.CommandContext(ctx, p.PythonBin, fullArgs...)
	} else {
		cmd = exec.CommandContext(ctx, p.WrapperPath, args...)
	}
	cmd.Dir = p.RuntimeDir
	cmd.Env = append(os.Environ(), "PYTHONUNBUFFERED=1", "TERM=xterm-256color")

	ptmx, err := pty.Start(cmd)
	if err != nil {
		return -1, false, "", err
	}

	p.mutex.Lock()
	p.cmd = cmd
	p.ptmx = ptmx
	if cmd.Process != nil {
		p.PID = cmd.Process.Pid
	}
	p.mutex.Unlock()

	if p.manager != nil && p.manager.hub != nil {
		p.manager.hub.BroadcastStateUpdate(p.Snapshot())
	}

	var healthCancel context.CancelFunc
	if !isLogin {
		var healthCtx context.Context
		healthCtx, healthCancel = context.WithCancel(ctx)
		go p.healthCheck(healthCtx)
	}

	var loginTimeoutTimer *time.Timer
	if isLogin && p.isPublicTemp {
		loginTimeoutTimer = time.AfterFunc(3*time.Minute, func() {
			p.appendSystemMsg("\033[31m!!! login timed out (3m)\033[0m")
			p.forceKill()
		})
	}

	buf := make([]byte, 4096)
	var lineAcc strings.Builder
	detectedStorefront := ""
	patternHit := false

	for {
		n, readErr := ptmx.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			chunkStr := string(chunk)

			if isLogin {
				p.mutex.Lock()
				if strings.Contains(chunkStr, "Apple ID / Email:") {
					p.loginStage = "email"
				} else if strings.Contains(chunkStr, "Password:") {
					p.loginStage = "password"
				} else if strings.Contains(chunkStr, "2FA Code") {
					p.loginStage = "2fa"
				}
				if p.capturedPass != "" && strings.Contains(chunkStr, p.capturedPass) {
					chunkStr = strings.ReplaceAll(chunkStr, p.capturedPass, "********")
					chunk = []byte(chunkStr)
				}
				p.mutex.Unlock()

				if m := reLoginStorefront.FindStringSubmatch(chunkStr); len(m) >= 2 {
					detectedStorefront = strings.TrimSpace(m[1])
				}
			}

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
								p.appendSystemMsg(fmt.Sprintf("\033[31m!!! matched restart pattern (%s)\033[0m", pattern))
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

	if loginTimeoutTimer != nil {
		loginTimeoutTimer.Stop()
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
		return 0, patternHit, detectedStorefront, nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return exitErr.ExitCode(), patternHit, detectedStorefront, waitErr
	}
	return -1, patternHit, detectedStorefront, waitErr
}

func (p *ManagedProcess) runLoop(seq uint64, ctx context.Context, done chan struct{}, loginFirst bool) {
	defer func() {
		p.mutex.Lock()
		p.capturedPass = ""
		if p.done == done {
			p.done = nil
		}
		p.mutex.Unlock()
		close(done)
	}()

	absBaseDir := p.resolveBaseDir()

	if loginFirst {
		if err := os.MkdirAll(absBaseDir, 0755); err != nil {
			p.appendSystemMsg(fmt.Sprintf("\033[31m!!! mkdir failed (%s): %v\033[0m", absBaseDir, err))
			p.setState(StateFailed)
			return
		}
		p.setState(StateLoggingIn)
		loginArgs := p.buildLoginArgs(absBaseDir)
		p.appendSystemMsg("\033[36m--- starting interactive login ---\033[0m")

		exitCode, _, detectedSF, err := p.runOnce(ctx, loginArgs, true)
		if !p.isCurrentRun(seq) {
			return
		}
		if ctx.Err() != nil || p.draining.Load() {
			p.appendSystemMsg("\033[33m--- login cancelled ---\033[0m")
			p.setState(StateStopped)
			if p.isPublicTemp && p.manager != nil {
				go func() { _ = p.manager.RemoveProcess(p.ID) }()
			}
			return
		}
		if err != nil || exitCode != 0 {
			p.appendSystemMsg(fmt.Sprintf("\033[31m!!! login failed (exit %d)\033[0m", exitCode))
			p.setState(StateFailed)
			if p.isPublicTemp && p.manager != nil {
				p.mutex.Lock()
				tok := p.publicToken
				p.mutex.Unlock()
				if p.manager.hub != nil && tok != "" {
					p.manager.hub.BroadcastPublicLoginResult(tok, map[string]any{
						"ok":  false,
						"msg": fmt.Sprintf("login failed (exit %d)", exitCode),
					})
				}
				go func() {
					time.Sleep(3 * time.Second)
					_ = p.manager.RemoveProcess(p.ID)
				}()
			}
			return
		}

		p.mutex.Lock()
		email := p.capturedEmail
		plainPass := p.capturedPass
		p.capturedPass = ""
		wasPublic := p.isPublicTemp
		pubTok := p.publicToken
		if detectedSF != "" {
			p.Region = StorefrontToRegion(detectedSF, p.Region)
		}
		curRegion := p.Region
		p.mutex.Unlock()

		if p.manager != nil {
			p.manager.finalizeLoginSuccess(p, email, plainPass, curRegion, wasPublic, pubTok)
		}
		p.appendSystemMsg("\033[32m--- login succeeded, starting worker service ---\033[0m")
	} else {
		if !hasAccountSessionFiles(absBaseDir) {
			p.appendSystemMsg("\033[33m--- no session file found, sign in first ---\033[0m")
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
		p.appendSystemMsg(fmt.Sprintf("\033[33m--- starting worker on %s (region=%s) ---\033[0m", p.TargetAddr, p.Region))

		startAt := time.Now()
		exitCode, patternHit, _, runErr := p.runOnce(ctx, serverArgs, false)

		if !p.isCurrentRun(seq) {
			return
		}
		if ctx.Err() != nil || p.draining.Load() {
			p.appendSystemMsg("\033[33m--- worker stopped ---\033[0m")
			p.setState(StateStopped)
			return
		}

		if p.State == StateExpired {
			return
		}

		p.mutex.Lock()
		tail := string(p.rawLogBuf)
		p.mutex.Unlock()
		if len(tail) > 400 {
			tail = tail[len(tail)-400:]
		}
		tail = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(tail, "\r", " "), "\n", " | "))
		log.Printf("process [%s/%s] exited (code=%d err=%v): %s", p.Region, p.ID, exitCode, runErr, tail)

		p.setState(StateFailed)
		if time.Since(startAt) > RapidCrashWindow {
			p.rapidCrashCount = 0
		} else if !patternHit {
			p.rapidCrashCount++
		}
		if p.rapidCrashCount >= MaxRapidCrashes {
			p.appendSystemMsg(fmt.Sprintf("\033[31m!!! crashed %d times rapidly (exit %d), auto-restart paused\033[0m", MaxRapidCrashes, exitCode))
			return
		}

		delay := time.Duration(2+p.rapidCrashCount) * time.Second
		if delay > 10*time.Second {
			delay = 10 * time.Second
		}
		p.appendSystemMsg(fmt.Sprintf("\033[33m--- worker exited (%d), restarting in %v ---\033[0m", exitCode, delay))

		select {
		case <-ctx.Done():
			p.setState(StateStopped)
			return
		case <-time.After(delay):
		}
	}
}

func (p *ManagedProcess) healthCheck(ctx context.Context) {
	healthURL := "http://" + p.TargetAddr + "/health"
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
		case <-time.After(time.Second):
			if probe() {
				p.unhealthy.Store(false)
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
		p.appendSystemMsg(fmt.Sprintf("\033[31m!!! startup timeout: %s not ready within 60s\033[0m", p.TargetAddr))
		p.forceKill()
		return
	}

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	failCount := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !probe() {
				failCount++
				if failCount == 2 {
					p.unhealthy.Store(true)
					p.appendSystemMsg(fmt.Sprintf("\033[33m! health probe failed (%d/4), traffic drained\033[0m", failCount))
				}
				if failCount >= 4 {
					p.appendSystemMsg("\033[31m!!! health probe failed 4 times, restarting\033[0m")
					p.forceKill()
					return
				}
			} else {
				if failCount > 0 {
					failCount = 0
					p.unhealthy.Store(false)
					p.appendSystemMsg("\033[32m--- health probe recovered ---\033[0m")
				}
				p.mutex.Lock()
				st := p.State
				p.mutex.Unlock()
				if st != StateRunning && st != StateStopped && st != StateStopping && st != StateRemoved && st != StateLoggingIn && st != StateExpired {
					p.setState(StateRunning)
				}
			}
		}
	}
}

func (m *Manager) finalizeLoginSuccess(p *ManagedProcess, email, plainPass, region string, wasPublic bool, pubTok string) {
	var user *UserRecord
	if email != "" && plainPass != "" {
		if hash, err := HashPassword(plainPass); err == nil {
			if u, err := m.store.UpsertUserByEmail(email, hash, RoleUser, ""); err == nil {
				user = u
			}
		}
	}

	p.mutex.Lock()
	if user != nil && (p.OwnerID == "" || wasPublic) {
		p.OwnerID = user.ID
		p.OwnerEmail = user.Email
	}
	p.Region = region
	p.Enabled = true
	p.isPublicTemp = false
	p.publicToken = ""
	cfg := ProcessConfig{
		ID:              p.ID,
		OwnerID:         p.OwnerID,
		OwnerEmail:      p.OwnerEmail,
		Region:          p.Region,
		Host:            p.Host,
		Port:            p.Port,
		BaseDir:         p.BaseDir,
		Proxy:           p.Proxy,
		RestartPatterns: p.RestartPatterns,
		Enabled:         p.Enabled,
	}
	p.mutex.Unlock()

	_ = m.store.SaveProcessConfig(cfg)
	_ = m.store.SetSourceEnabled(p.ID, true)
	if m.eafp != nil {
		m.eafp.ResetSource(p.ID, []string{region})
	}
	_, _ = m.store.BumpCacheEpoch()

	if wasPublic && user != nil && pubTok != "" {
		code := randomHex(24)
		m.claimsMu.Lock()
		m.claims[code] = loginClaim{
			Code:      code,
			UserID:    user.ID,
			Email:     user.Email,
			CompatKey: user.CompatKey,
			ProcessID: p.ID,
			Region:    region,
			ExpiresAt: time.Now().Add(2 * time.Minute).UnixMilli(),
		}
		m.claimsMu.Unlock()
		if m.hub != nil {
			m.hub.BroadcastPublicLoginResult(pubTok, map[string]any{
				"ok":        true,
				"claimCode": code,
				"email":     user.Email,
				"region":    region,
				"id":        p.ID,
			})
		}
	}
}

func (m *Manager) ConsumeLoginClaim(code string) (*loginClaim, bool) {
	m.claimsMu.Lock()
	defer m.claimsMu.Unlock()
	now := time.Now().UnixMilli()
	for k, c := range m.claims {
		if c.ExpiresAt <= now {
			delete(m.claims, k)
		}
	}
	c, ok := m.claims[code]
	if !ok {
		return nil, false
	}
	delete(m.claims, code)
	return &c, true
}

func (m *Manager) AllocateFreePort() (string, error) {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	if len(m.Processes) >= m.AppCfg.Server.MaxProcesses {
		return "", fmt.Errorf("maximum process limit reached (%d)", m.AppCfg.Server.MaxProcesses)
	}
	for port := m.AppCfg.Server.PortMin; port <= m.AppCfg.Server.PortMax; port++ {
		ps := strconv.Itoa(port)
		if _, exists := m.Processes[ps]; exists {
			continue
		}
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", ps))
		if err != nil {
			continue
		}
		_ = ln.Close()
		return ps, nil
	}
	return "", errors.New("no free port available in configured range")
}

func (m *Manager) StartPublicLoginSession(region string) (*ManagedProcess, string, error) {
	port, err := m.AllocateFreePort()
	if err != nil {
		return nil, "", err
	}
	reg := strings.ToLower(strings.TrimSpace(region))
	if !regionCodeRe.MatchString(reg) {
		reg = "us"
	}
	pubTok := "pub_" + randomHex(18)
	cfg := ProcessConfig{
		ID:      port,
		Region:  reg,
		Host:    "127.0.0.1",
		Port:    port,
		BaseDir: defaultBaseDir("pub_"+randomHex(4), reg, port),
		Enabled: true,
	}
	p := m.newManagedProcess(cfg)
	p.isPublicTemp = true
	p.publicToken = pubTok

	m.mutex.Lock()
	m.Processes[p.ID] = p
	m.mutex.Unlock()

	p.StartLogin()
	return p, pubTok, nil
}

func (m *Manager) FindProcessByPublicToken(token string) *ManagedProcess {
	if token == "" {
		return nil
	}
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	for _, p := range m.Processes {
		p.mutex.Lock()
		match := p.isPublicTemp && p.publicToken == token
		p.mutex.Unlock()
		if match {
			return p
		}
	}
	return nil
}

func (m *Manager) AddOrUpdateProcess(cfg ProcessConfig, loginFirst bool) (*ManagedProcess, error) {
	port := strings.TrimSpace(cfg.Port)
	if port == "" {
		alloc, err := m.AllocateFreePort()
		if err != nil {
			return nil, err
		}
		port = alloc
	}
	validPort, err := NormalizePort(port)
	if err != nil {
		return nil, err
	}
	cfg.ID = validPort
	cfg.Port = validPort
	cfg.Enabled = true

	m.mutex.Lock()
	oldProc, exists := m.Processes[cfg.ID]
	if !exists && len(m.Processes) >= m.AppCfg.Server.MaxProcesses {
		m.mutex.Unlock()
		return nil, fmt.Errorf("maximum process limit reached (%d)", m.AppCfg.Server.MaxProcesses)
	}
	if exists {
		oldProc.mutex.Lock()
		oldProc.isRemoved = true
		oldProc.mutex.Unlock()
	}
	p := m.newManagedProcess(cfg)
	m.Processes[p.ID] = p
	m.mutex.Unlock()

	_ = m.store.SaveProcessConfig(ProcessConfig{
		ID:              p.ID,
		OwnerID:         p.OwnerID,
		OwnerEmail:      p.OwnerEmail,
		Region:          p.Region,
		Host:            p.Host,
		Port:            p.Port,
		BaseDir:         p.BaseDir,
		Proxy:           p.Proxy,
		RestartPatterns: p.RestartPatterns,
		Enabled:         p.Enabled,
	})
	_ = m.store.SetSourceEnabled(p.ID, true)
	_, _ = m.store.BumpCacheEpoch()

	if exists {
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
		return fmt.Errorf("process %s not found", id)
	}
	p.mutex.Lock()
	p.isRemoved = true
	p.State = StateRemoved
	absBaseDir := p.resolveBaseDir()
	ownerID := p.OwnerID
	region := p.Region
	p.mutex.Unlock()

	delete(m.Processes, id)
	m.mutex.Unlock()

	if err := m.store.DeleteProcessConfig(id); err != nil {
		log.Printf("delete process [%s] from db failed: %v", id, err)
	}
	_ = m.store.DeleteSourceMeta(id)
	if m.eafp != nil {
		m.eafp.RemoveSource(id, []string{region})
	}
	if m.telemetry != nil {
		m.telemetry.DeleteSource(id)
	}
	if m.cache != nil {
		m.cache.Clear()
	}
	m.store.ClearCatalog()

	cfg := m.store.LoadRuntimeConfig()
	if cfg.DefaultSourceID == id {
		cfg.DefaultSourceID = ""
		cfg.CacheEpoch++
		_, _ = m.store.SaveRuntimeConfig(cfg)
	} else {
		_, _ = m.store.BumpCacheEpoch()
	}
	m.store.IncrementalVacuum(128)

	p.Stop()
	if m.hub != nil {
		m.hub.BroadcastProcessRemoved(ownerID, id)
	}

	instancesRoot := filepath.Join(m.RuntimeDir, "instances")
	rel, err := filepath.Rel(instancesRoot, absBaseDir)
	if err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		_ = os.RemoveAll(absBaseDir)
	}
	return nil
}

func (m *Manager) ToggleSource(id string, enabled bool) error {
	if m.store.GetRelay(id) != nil {
		if err := m.store.SetRelayEnabled(id, enabled); err != nil {
			return err
		}
	} else {
		if err := m.store.SetSourceEnabled(id, enabled); err != nil {
			return err
		}
		if p := m.GetProcess(id); p != nil {
			p.mutex.Lock()
			p.Enabled = enabled
			cfg := ProcessConfig{
				ID:              p.ID,
				OwnerID:         p.OwnerID,
				OwnerEmail:      p.OwnerEmail,
				Region:          p.Region,
				Host:            p.Host,
				Port:            p.Port,
				BaseDir:         p.BaseDir,
				Proxy:           p.Proxy,
				RestartPatterns: p.RestartPatterns,
				Enabled:         enabled,
			}
			p.mutex.Unlock()
			_ = m.store.SaveProcessConfig(cfg)
			if m.hub != nil {
				m.hub.BroadcastStateUpdate(p.Snapshot())
			}
		}
	}
	if enabled && m.eafp != nil {
		m.eafp.ResetSource(id, nil)
	}
	_, _ = m.store.BumpCacheEpoch()
	return nil
}

func (m *Manager) StartAll() {
	procs := m.GetAllProcesses()
	sort.Slice(procs, func(i, j int) bool { return procs[i].ID < procs[j].ID })
	for _, p := range procs {
		p.StartServer()
		time.Sleep(50 * time.Millisecond)
	}
}

func (m *Manager) StopAll() {
	for _, p := range m.GetAllProcesses() {
		p.Stop()
	}
}

func (m *Manager) GetProcess(id string) *ManagedProcess {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	return m.Processes[id]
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

func (m *Manager) GetSnapshotsForSession(sess *AuthSession) []ProcessSnapshot {
	procs := m.GetAllProcesses()
	out := make([]ProcessSnapshot, 0, len(procs))
	for _, p := range procs {
		snap := p.Snapshot()
		if sess == nil {
			continue
		}
		if sess.Role == RoleAdmin || (snap.OwnerID != "" && snap.OwnerID == sess.UserID) {
			out = append(out, snap)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Region != out[j].Region {
			return out[i].Region < out[j].Region
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (m *Manager) CountUserProcesses(ownerID string) int {
	if ownerID == "" {
		return 0
	}
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	n := 0
	for _, p := range m.Processes {
		p.mutex.Lock()
		if !p.isRemoved && p.OwnerID == ownerID {
			n++
		}
		p.mutex.Unlock()
	}
	return n
}

func (m *Manager) HasHealthyAccountForOwner(ownerID string) bool {
	if ownerID == "" {
		return false
	}
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	for _, p := range m.Processes {
		p.mutex.Lock()
		ok := !p.isRemoved && p.OwnerID == ownerID && p.Enabled && p.State == StateRunning && !p.unhealthy.Load()
		p.mutex.Unlock()
		if ok {
			return true
		}
	}
	return false
}

func (m *Manager) ListUnifiedSources(eff EffectiveConfig) []UnifiedSource {
	nowMs := time.Now().UnixMilli()
	procs := m.GetAllProcesses()
	sort.Slice(procs, func(i, j int) bool { return procs[i].ID < procs[j].ID })

	sources := make([]UnifiedSource, 0, len(procs)+4)
	for _, p := range procs {
		p.mutex.Lock()
		if p.isRemoved || p.isPublicTemp {
			p.mutex.Unlock()
			continue
		}
		runningReady := p.Enabled && p.State == StateRunning && !p.draining.Load() && !p.unhealthy.Load()
		name := p.OwnerEmail
		if name == "" {
			name = fmt.Sprintf("%s:%s", strings.ToUpper(p.Region), p.Port)
		}
		src := UnifiedSource{
			ID:         p.ID,
			Kind:       SourceKindLocal,
			Name:       name,
			OwnerID:    p.OwnerID,
			OwnerEmail: p.OwnerEmail,
			Regions:    []string{strings.ToLower(p.Region)},
			Enabled:    runningReady,
			URL:        "http://" + p.TargetAddr,
			State:      p.State,
			Process:    p,
		}
		p.mutex.Unlock()
		meta := m.store.GetSourceMeta(src.ID)
		src.Weight = meta.Weight
		src.Limits = SourceLimits{
			MaxPerMinute:           meta.MaxPerMinute,
			MaxConcurrency:         meta.MaxConcurrency,
			MaxPlaybackConcurrency: meta.MaxPlaybackConcurrency,
		}
		if m.eafp != nil {
			src.Health = m.eafp.GetHealthView(src.ID, nowMs)
		}
		sources = append(sources, src)
	}

	for _, r := range m.store.ListRelays() {
		meta := m.store.GetSourceMeta(r.ID)
		src := UnifiedSource{
			ID:       r.ID,
			Kind:     SourceKindRelay,
			Name:     r.Name,
			Regions:  r.Regions,
			Enabled:  r.Enabled,
			URL:      r.URL,
			HasToken: r.HasToken,
			Token:    r.Token,
			Weight:   meta.Weight,
			Limits: SourceLimits{
				MaxPerMinute:           meta.MaxPerMinute,
				MaxConcurrency:         meta.MaxConcurrency,
				MaxPlaybackConcurrency: meta.MaxPlaybackConcurrency,
			},
		}
		if m.eafp != nil {
			src.Health = m.eafp.GetHealthView(src.ID, nowMs)
		}
		sources = append(sources, src)
	}

	defID := eff.DefaultSourceID
	defValid := false
	for _, s := range sources {
		if s.ID == defID && s.Enabled {
			defValid = true
			break
		}
	}
	if !defValid {
		defID = ""
		for _, s := range sources {
			if s.Enabled {
				defID = s.ID
				break
			}
		}
	}
	for i := range sources {
		sources[i].IsDefault = defID != "" && sources[i].ID == defID
	}
	return sources
}

func (m *Manager) GetRunningRegions() ([]string, map[string]int) {
	eff := ResolveEffectiveConfig(m.AppCfg.Server, m.store.LoadRuntimeConfig())
	sources := m.ListUnifiedSources(eff)
	counts := make(map[string]int)
	for _, s := range sources {
		if !s.Enabled {
			continue
		}
		for _, r := range s.Regions {
			counts[r]++
		}
	}
	regions := make([]string, 0, len(counts))
	for r := range counts {
		regions = append(regions, r)
	}
	sort.Strings(regions)
	return regions, counts
}

func (m *Manager) CheckProcessSession(ctx context.Context, id string) (map[string]any, error) {
	p := m.GetProcess(id)
	if p == nil {
		return nil, fmt.Errorf("process %s not found", id)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+p.TargetAddr+"/check", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return map[string]any{"valid": false, "reason": "invalid json from worker"}, nil
	}
	if data, ok := out["data"].(map[string]any); ok {
		if valid, vok := data["valid"].(bool); vok && !valid {
			p.setState(StateExpired)
		}
		return data, nil
	}
	return out, nil
}

func (m *Manager) FetchAnyDeveloperToken(ctx context.Context) string {
	client := &http.Client{Timeout: 5 * time.Second}
	for _, p := range m.GetAllProcesses() {
		p.mutex.Lock()
		ok := !p.isRemoved && p.Enabled && p.State == StateRunning && !p.unhealthy.Load()
		addr := p.TargetAddr
		p.mutex.Unlock()
		if !ok {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/token", nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		_ = resp.Body.Close()
		var parsed struct {
			Code int `json:"code"`
			Data struct {
				DeveloperToken string `json:"developer_token"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &parsed) == nil && parsed.Code == 0 && parsed.Data.DeveloperToken != "" {
			return parsed.Data.DeveloperToken
		}
	}
	return ""
}

func (m *Manager) StartSessionPatrol(ctx context.Context) {
	ticker := time.NewTicker(6 * time.Hour)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, p := range m.GetAllProcesses() {
					p.mutex.Lock()
					running := !p.isRemoved && p.Enabled && p.State == StateRunning
					id := p.ID
					p.mutex.Unlock()
					if !running {
						continue
					}
					cCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
					_, _ = m.CheckProcessSession(cCtx, id)
					cancel()
				}
			}
		}
	}()
}