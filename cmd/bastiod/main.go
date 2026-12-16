// bastiod is the WireGuard Bastio control plane.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pvk689/bastio/internal/api"
	"github.com/pvk689/bastio/internal/auth"
	"github.com/pvk689/bastio/internal/config"
	"github.com/pvk689/bastio/internal/gateway"
	"github.com/pvk689/bastio/internal/peer"
	"github.com/pvk689/bastio/internal/store"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	check := flag.Bool("check", false, "validate configuration and exit without connecting to dependencies")
	migrateOnly := flag.Bool("migrate", false, "apply migrations and exit")
	configPath := flag.String("config", "", "path to config.yaml (optional, env overrides apply)")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("config: %v", err)
	}
	if err := cfg.ValidateProduction(); err != nil {
		log.Fatalf("insecure production config: %v", err)
	}
	if cfg.Server.DevMode && cfg.Admin.JWTSecret == "" {
		// All dev/E2E replicas must verify each other's admin JWTs, so use a
		// fixed secret. ValidateProduction rejects it outside dev mode.
		cfg.Admin.JWTSecret = config.DevAdminJWTSecret
		log.Printf("WARNING: dev mode: using fixed admin JWT secret shared by all dev replicas; never use this outside local/E2E")
	}
	if *check {
		out, _ := json.MarshalIndent(map[string]any{
			"status": "ok", "addr": cfg.Server.Addr, "subnet": cfg.WireGuard.Subnet,
			"default_action": cfg.Policy.DefaultAction, "dev_mode": cfg.Server.DevMode,
			"embedded_dataplane": cfg.Server.EmbeddedDataplane,
		}, "", "  ")
		fmt.Println(string(out))
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := store.NewPostgres(ctx, cfg.Database.URL, cfg.Database.MaxConns)
	if err != nil {
		log.Fatalf("postgres: %v", err)
	}
	defer db.Close()
	rdb, err := store.NewRedis(ctx, cfg.Redis.Addr, cfg.Redis.Password, cfg.Redis.DB)
	if err != nil {
		log.Fatalf("redis: %v", err)
	}
	defer rdb.Close()

	if err := store.Migrate(ctx, db); err != nil {
		log.Fatalf("migrate: %v", err)
	}
	if *migrateOnly {
		log.Printf("migrations applied")
		return
	}

	serverKey, err := loadServerKey(cfg.WireGuard.KeyFile)
	if err != nil {
		log.Fatalf("server key: %v", err)
	}
	log.Printf("server public key: %s", serverKey.PublicKey().String())

	authSvc, err := auth.New(cfg, db, rdb, &http.Client{Timeout: 8 * time.Second})
	if err != nil {
		log.Fatalf("auth: %v", err)
	}
	ipam, err := peer.NewRedisIPAM(rdb, cfg.WireGuard.Subnet, cfg.Policy.SessionTTL)
	if err != nil {
		log.Fatalf("ipam: %v", err)
	}

	var manager peer.Manager
	var firewall peer.Firewall
	if !cfg.Server.EmbeddedDataplane {
		// Control plane only: no WireGuard/nftables here, gateways do the
		// forwarding. Production validation above still applies.
		manager = peer.NewDisabledManager()
		firewall = peer.NewNoopFirewall()
		log.Printf("embedded data plane disabled (BASTIO_EMBEDDED_DATAPLANE=0): sessions need a remote gateway")
	} else if cfg.Server.DevMode {
		manager = peer.NewFakeManager()
		firewall = peer.NewNoopFirewall()
		log.Printf("dev mode: using fake WireGuard manager and noop firewall")
	} else {
		manager, err = peer.NewWgctrlManager(cfg.WireGuard.Interface)
		if err != nil {
			log.Fatalf("wireguard manager: %v", err)
		}
		firewall = peer.NewNftablesFirewall(cfg.WireGuard.Interface, true)
	}
	defer manager.Close()

	gatewayStore := store.NewGatewayStore(db)
	selector := gateway.New(gatewayStore, cfg.Gateway.Region, cfg.Gateway.StaleAfter)
	apiServer := api.New(cfg, authSvc, store.NewPolicyStore(db), ipam, manager, firewall,
		serverKey.PublicKey().String())
	apiServer.SetGateways(gatewayStore, selector, rdb)
	// A confirmed refresh-token reuse revokes every session of the user; the
	// hook removes their peers right away instead of at the next reaper pass.
	authSvc.SetRevokeHook(apiServer.CleanupUserSessions)
	// Resync the embedded data plane before serving: WireGuard peers survive a
	// restart in the kernel while the firewall's client list does not. Without
	// this the first connect after a restart would rebuild the ruleset from
	// scratch and leave every earlier client unfiltered.
	if cfg.Server.EmbeddedDataplane {
		syncCtx, cancelSync := context.WithTimeout(ctx, 30*time.Second)
		err := apiServer.SyncEmbedded(syncCtx)
		cancelSync()
		if err != nil {
			log.Fatalf("embedded data plane resync: %v", err)
		}
		log.Printf("embedded data plane resynced from the database")
	}
	// Expiry cleanup releases IP leases through the same helper the API uses
	// for live disconnects, so leases cannot leak when the reaper removes peers.
	go store.RunReaperLoop(ctx, db, cfg.Maintenance.ReaperInterval, apiServer.ReleaseReapedLease)
	// Time windows open and close without an admin action, and leases must
	// outlive Redis restarts and session extension: reconcile periodically.
	go apiServer.RunMaintenance(ctx, cfg.Maintenance.ReaperInterval)
	// Acked commands are kept briefly for review, then pruned so the queue
	// does not grow with every session ever created.
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				n, err := gatewayStore.PurgeCommands(ctx, 24*time.Hour)
				if err != nil {
					log.Printf("purge gateway commands: %v", err)
				} else if n > 0 {
					log.Printf("purged %d delivered gateway commands", n)
				}
			}
		}
	}()

	root := http.NewServeMux()
	root.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	})
	root.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := db.Ping(r.Context()); err != nil {
			writeReadyError(w, "postgres", err)
			return
		}
		if err := rdb.Ping(r.Context()).Err(); err != nil {
			writeReadyError(w, "redis", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ready"}`)
	})
	root.Handle("/", apiServer.Handler())
	srv := &http.Server{
		Addr:              cfg.Server.Addr,
		Handler:           root,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		// /policy/stream holds a request for up to 30s, so leave writes
		// unbounded and reclaim idle keep-alives instead.
		IdleTimeout: 120 * time.Second,
	}
	errCh := make(chan error, 1)
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", apiServer.MetricsHandler(3*time.Second))
	metricsSrv, metricsListener, err := startMetricsServer(cfg.Monitoring.Addr, metricsMux)
	if err != nil {
		log.Fatalf("metrics listener: %v", err)
	}
	if metricsSrv != nil {
		log.Printf("metrics listener enabled on %s", cfg.Monitoring.Addr)
		go func() {
			if err := metricsSrv.Serve(metricsListener); err != nil && err != http.ErrServerClosed {
				errCh <- fmt.Errorf("metrics listener: %w", err)
			}
		}()
	}

	go func() {
		log.Printf("bastiod listening on %s", cfg.Server.Addr)
		var err error
		if cfg.Server.TLSCert != "" && cfg.Server.TLSKey != "" {
			err = srv.ListenAndServeTLS(cfg.Server.TLSCert, cfg.Server.TLSKey)
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		log.Fatalf("http server: %v", err)
	case <-ctx.Done():
		log.Printf("shutting down")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("shutdown: %v", err)
	}
	if metricsSrv != nil {
		if err := metricsSrv.Shutdown(shutdownCtx); err != nil {
			log.Printf("metrics shutdown: %v", err)
		}
	}
}

func startMetricsServer(addr string, handler http.Handler) (*http.Server, net.Listener, error) {
	if addr == "" {
		return nil, nil, nil
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("bind %s: %w", addr, err)
	}
	return &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 2 * time.Second}, listener, nil
}

func writeReadyError(w http.ResponseWriter, dependency string, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status": "not_ready", "dependency": dependency, "error": err.Error(),
	})
}

func loadServerKey(path string) (wgtypes.Key, error) {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return wgtypes.Key{}, err
		}
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return wgtypes.Key{}, err
		}
		if err := os.WriteFile(path, []byte(key.String()+"\n"), 0600); err != nil {
			return wgtypes.Key{}, err
		}
		log.Printf("generated server key at %s", path)
		return key, nil
	}
	if err != nil {
		return wgtypes.Key{}, err
	}
	key, err := wgtypes.ParseKey(strings.TrimSpace(string(b)))
	if err != nil {
		return wgtypes.Key{}, err
	}
	// An existing key may have been deployed with loose permissions; tighten
	// it before use instead of trusting the file mode.
	return key, os.Chmod(path, 0600)
}
