package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/fox-baixi/v6forge/internal/auth"
	"github.com/fox-baixi/v6forge/internal/engine"
	"github.com/fox-baixi/v6forge/internal/model"
	"github.com/fox-baixi/v6forge/internal/netmgr"
	"github.com/fox-baixi/v6forge/internal/store"
	"github.com/fox-baixi/v6forge/internal/web"
	"github.com/fox-baixi/v6forge/internal/wg"
)

// Version is injected at build time via -ldflags "-X main.Version=vX.Y.Z".
var Version = "dev"

func main() {
	web.AppVersion = Version

	showVersion := flag.Bool("version", false, "Print V6Forge version and exit")
	listenAddr := flag.String("listen", "0.0.0.0:8090", "Web UI listen address (e.g. 0.0.0.0:8090 or [::]:8090)")
	panelPort := flag.Int("port", 8090, "Panel port excluded from full-port nftables forwarding")
	dataDir := flag.String("data", "/var/lib/v6forge", "Directory for state.json, realm.toml, and nftables.nft")
	initUser := flag.String("user", "", "Default admin username on first run (fallback: V6FORGE_INIT_USER or 'admin')")
	initPass := flag.String("pass", "", "Default admin password on first run (fallback: V6FORGE_INIT_PASS or random)")
	initOnly := flag.Bool("init-only", false, "Initialize state.json if missing and exit without starting the server")
	resetPass := flag.Bool("reset-pass", false, "Reset admin password (uses -pass / V6FORGE_INIT_PASS or generates random) and exit")
	cleanupNet := flag.Bool("cleanup-network", false, "Unbind all panel-managed addr IPs and remove legacy AnyIP routes from state.json, then exit")
	tlsCert := flag.String("tls-cert", "", "Optional path to TLS certificate PEM file to enable HTTPS")
	tlsKey := flag.String("tls-key", "", "Optional path to TLS private key PEM file to enable HTTPS")
	flag.Parse()

	if *showVersion {
		fmt.Println(Version)
		return
	}

	statePath := filepath.Join(*dataDir, "state.json")
	if *cleanupNet {
		if _, err := os.Stat(statePath); errors.Is(err, os.ErrNotExist) {
			log.Printf("[cleanup] state file not found (%s), nothing to unbind", statePath)
			return
		}
		st, err := store.New(statePath, *panelPort, "admin", "")
		if err != nil {
			log.Fatalf("load state for cleanup failed: %v", err)
		}
		snap := st.Snapshot()
		nm := netmgr.NewManager()
		unboundIPs, removedRoutes, warns := nm.CleanupBindings(snap.AnyIPRoutes, snap.ManagedIPs)
		for _, w := range warns {
			log.Printf("[cleanup] warning: %s", w)
		}
		wm := wg.NewManager(st, nm, *dataDir)
		wm.Cleanup()
		log.Printf("[cleanup] unbound %d panel IP(s), removed %d legacy AnyIP route(s), and cleaned up WireGuard bindings", unboundIPs, removedRoutes)
		return
	}

	explicitUser := *initUser
	if explicitUser == "" {
		explicitUser = os.Getenv("V6FORGE_INIT_USER")
	}
	if explicitUser == "" {
		explicitUser = os.Getenv("REALM_PANEL_INIT_USER")
	}
	user := explicitUser
	if user == "" {
		user = "admin"
	}
	pass := *initPass
	if pass == "" {
		pass = os.Getenv("V6FORGE_INIT_PASS")
	}
	if pass == "" {
		pass = os.Getenv("REALM_PANEL_INIT_PASS")
	}

	st, err := store.New(statePath, *panelPort, user, pass)
	if err != nil {
		log.Fatalf("init store failed: %v", err)
	}
	if *resetPass {
		newPass := pass
		if newPass == "" {
			newPass, err = auth.GenerateRandomPassword(16)
			if err != nil {
				log.Fatalf("generate random password failed: %v", err)
			}
		}
		if len(newPass) < 8 {
			log.Fatalf("password must be at least 8 characters")
		}
		newHash, err := auth.HashPassword(newPass)
		if err != nil {
			log.Fatalf("hash password failed: %v", err)
		}
		newSecret, err := auth.GenerateSecret(32)
		if err != nil {
			log.Fatalf("generate session secret failed: %v", err)
		}
		if err := st.UpdateSettings(func(s *model.Settings) error {
			if explicitUser != "" {
				s.AdminUsername = explicitUser
			}
			s.AdminPasswordHash = newHash
			s.SessionSecret = newSecret
			return nil
		}); err != nil {
			log.Fatalf("reset password failed: %v", err)
		}
		fmt.Printf("ADMIN_USER=%s\nADMIN_PASS=%s\n", st.Settings().AdminUsername, newPass)
		return
	}
	if genPass := st.GeneratedPassword(); genPass != "" {
		log.Printf("[auth] initialized random admin credentials -> username: %s | password: %s (change in Settings after login)", st.Settings().AdminUsername, genPass)
	}
	if *initOnly {
		log.Printf("state initialized at %s", statePath)
		return
	}

	nm := netmgr.NewManager()
	em := engine.NewManager(st, nm, *dataDir)
	wm := wg.NewManager(st, nm, *dataDir)

	snap := st.Snapshot()
	if snap.Settings.AutoApplyOnBoot {
		if warns := nm.RestoreBindings(snap.AnyIPRoutes, snap.ManagedIPs); len(warns) > 0 {
			for _, w := range warns {
				log.Printf("[netmgr] warning: %s", w)
			}
		}
		if err := em.ApplyAll(); err != nil {
			log.Printf("[engine] startup apply warning: %v", err)
		}
		if snap.WireGuard.Enabled {
			if err := wm.Apply(); err != nil {
				log.Printf("[wg] startup apply warning: %v", err)
			}
		}
	}

	// Background DDNS watcher for nftables domain targets
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			sec := st.Settings().DDNSIntervalSec
			if sec < 15 {
				sec = 60
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(sec) * time.Second):
				em.SyncDDNS()
			}
		}
	}()

	// Background WireGuard peer liveness, traffic quota & auto-expiration watcher
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				wm.SyncLiveness(now)
			}
		}
	}()

	srv := web.NewServer(st, nm, em, wm)
	httpServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		if *tlsCert != "" && *tlsKey != "" {
			log.Printf("v6forge listening on https://%s (data: %s)", *listenAddr, *dataDir)
			if err := httpServer.ListenAndServeTLS(*tlsCert, *tlsKey); err != nil && err != http.ErrServerClosed {
				log.Fatalf("https server error: %v", err)
			}
			return
		}
		if *tlsCert != "" || *tlsKey != "" {
			log.Fatalf("both -tls-cert and -tls-key must be specified together")
		}
		log.Printf("v6forge listening on http://%s (data: %s)", *listenAddr, *dataDir)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	fmt.Println()
	log.Printf("received signal %s, shutting down...", sig)

	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = httpServer.Shutdown(shutdownCtx)
	em.Stop()
	log.Printf("v6forge stopped cleanly")
}
