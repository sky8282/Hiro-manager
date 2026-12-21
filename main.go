package main

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

//go:embed index.html
var embeddedIndexHTML []byte

//go:embed style.css
var embeddedStyleCSS []byte

func loadAppConfig(path string) (AppConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return AppConfig{}, err
	}
	var rawMap map[string]yaml.Node
	if err := yaml.Unmarshal(data, &rawMap); err != nil {
		return AppConfig{}, err
	}
	cfg := AppConfig{
		Regions: make(map[string]RegionConfig),
	}
	if node, ok := rawMap["server"]; ok {
		_ = node.Decode(&cfg.Server)
		delete(rawMap, "server")
	}
	if cfg.Server.WebListen == "" {
		cfg.Server.WebListen = "0.0.0.0:8080"
	}
	if cfg.Server.DBPath == "" {
		cfg.Server.DBPath = "hiro_manager.db"
	}
	if envPass := strings.TrimSpace(os.Getenv("ADMIN_PASSWORD")); envPass != "" && cfg.Server.AdminPassword == "" {
		cfg.Server.AdminPassword = envPass
	}

	if node, ok := rawMap["wrapper"]; ok {
		_ = node.Decode(&cfg.Wrapper)
		delete(rawMap, "wrapper")
	}
	if cfg.Wrapper.Path == "" {
		cfg.Wrapper.Path = "./Hiro.py"
	}
	if cfg.Wrapper.StateFile == "" {
		cfg.Wrapper.StateFile = "manager.json"
	}

	for regionName, node := range rawMap {
		var rCfg RegionConfig
		if err := node.Decode(&rCfg); err == nil && strings.TrimSpace(rCfg.ListenPort) != "" {
			cfg.Regions[strings.ToLower(strings.TrimSpace(regionName))] = rCfg
		}
	}
	return cfg, nil
}

func main() {
	configPath := flag.String("config", "config.yaml", "path to config.yaml")
	flag.Parse()

	cfgPath := resolveConfigPath(*configPath)
	if err := ensureConfigFile(cfgPath); err != nil {
		log.Fatalf("create default config failed: %v", err)
	}

	appCfg, err := loadAppConfig(cfgPath)
	if err != nil {
		log.Fatalf("load config failed: %v", err)
	}
	if err := ensureEmbeddedRuntime(&appCfg, cfgPath); err != nil {
		log.Fatalf("extract embedded python runtime failed: %v", err)
	}

	store, err := OpenStore(appCfg.Server.DBPath)
	if err != nil {
		log.Fatalf("open sqlite failed: %v", err)
	}
	defer store.Close()

	if err := store.MigrateLegacyJSON(appCfg.Wrapper.StateFile); err != nil {
		log.Printf("migrate legacy manager.json warning: %v", err)
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	auth := NewAuthService(store, appCfg.Server)
	cache := NewTieredCache(store, DefaultMaxL1Entries, DefaultMaxL2Entries)
	eafp := NewEafpPoolTracker()
	telemetry := NewTelemetryService(store)
	hub := NewHub()
	manager := NewManager(appCfg, store, eafp, cache, telemetry, hub)
	catalog := NewCatalogProbe(store, manager.FetchAnyDeveloperToken)
	proxy := NewGatewayProxy(manager, store, auth, cache, eafp, catalog, telemetry)
	adminAPI := NewAdminAPI(auth, store, manager, proxy, cache, eafp, telemetry)

	go hub.Run(rootCtx)
	cache.StartCleaner(rootCtx)
	StartMonitors(rootCtx, manager, telemetry, hub)
	manager.StartSessionPatrol(rootCtx)

	manager.StartAll()

	regionNames := make([]string, 0, len(appCfg.Regions))
	for r := range appCfg.Regions {
		regionNames = append(regionNames, r)
	}
	sort.Strings(regionNames)
	for _, r := range regionNames {
		addr := appCfg.Regions[r].ListenPort
		if _, err := proxy.StartRegionalProxy(rootCtx, r, addr); err != nil {
			log.Printf("[PROXY-%s] start failed (%s): %v", strings.ToUpper(r), addr, err)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", HandleWebSocket(hub, auth, manager))
	mux.Handle("/_admin/", adminAPI)
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		proxy.ServePublic(w, r, "", "", false)
	})
	mux.HandleFunc("/m3u8", func(w http.ResponseWriter, r *http.Request) {
		proxy.ServePublic(w, r, "", "", false)
	})
	mux.HandleFunc("/key", func(w http.ResponseWriter, r *http.Request) {
		proxy.ServePublic(w, r, "", "", false)
	})
	mux.HandleFunc("/lyrics", func(w http.ResponseWriter, r *http.Request) {
		proxy.ServePublic(w, r, "", "", false)
	})
	mux.HandleFunc("/license", func(w http.ResponseWriter, r *http.Request) {
		proxy.ServePublic(w, r, "", "", false)
	})
	mux.HandleFunc("/webplayback", func(w http.ResponseWriter, r *http.Request) {
		proxy.ServePublic(w, r, "", "", false)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		proxy.ServePublic(w, r, "", "", false)
	})
	mux.HandleFunc("/api/regions", func(w http.ResponseWriter, r *http.Request) {
		proxy.ServePublic(w, r, "", "", false)
	})
	mux.HandleFunc("/api/compat_status", func(w http.ResponseWriter, r *http.Request) {
		proxy.ServePublic(w, r, "", "", false)
	})
	mux.HandleFunc("/region/", func(w http.ResponseWriter, r *http.Request) {
		proxy.ServePublic(w, r, "", KeyFormatCBCS, false)
	})
	mux.HandleFunc("/style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		http.ServeContent(w, r, "style.css", time.Time{}, bytes.NewReader(embeddedStyleCSS))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" && r.URL.Path != "/admin" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(embeddedIndexHTML))
	})

	httpServer := &http.Server{
		Addr:         appCfg.Server.WebListen,
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 90 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)
	go func() {
		for range sighupCh {
			if reloaded, err := loadAppConfig(cfgPath); err == nil {
				manager.AppCfg = reloaded
				eff := ResolveEffectiveConfig(reloaded.Server, store.LoadRuntimeConfig())
				proxy.SyncLimits(eff)
				_, _ = store.BumpCacheEpoch()
				log.Printf("reloaded config.yaml via SIGHUP")
			}
		}
	}()

	stopCh := make(chan os.Signal, 1)
	signal.Notify(stopCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stopCh
		log.Printf("shutting down...")
		rootCancel()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpServer.Shutdown(shCtx)
		cancel()
		manager.StopAll()
	}()

	log.Printf("Hiro-manager WebUI: http://%s", appCfg.Server.WebListen)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}