package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/alerts"
	"github.com/cobrapreta-labs/cobrapreta/internal/cobrapreta"
	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/fleet"
	"github.com/cobrapreta-labs/cobrapreta/internal/funnelweb"
	"github.com/cobrapreta-labs/cobrapreta/internal/immune"
	"github.com/cobrapreta-labs/cobrapreta/internal/octopus"
	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
	"github.com/cobrapreta-labs/cobrapreta/internal/ratel"
	"github.com/cobrapreta-labs/cobrapreta/internal/studio"
	"github.com/cobrapreta-labs/cobrapreta/internal/tardigrade"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
	"github.com/cobrapreta-labs/cobrapreta/internal/tlsguard"
)

const Version = "0.1.0-beta.1"

func main() {
	var (
		configPath   = flag.String("config", "", "Path to YAML configuration file (optional)")
		envPath      = flag.String("env", ".env", "Path to .env file (optional)")
		listenFlag   = flag.String("listen", "", "Override proxy listen address (e.g. :8080)")
		upstreamFlag = flag.String("upstream", "", "Override protected upstream URL (e.g. http://localhost:3000)")
		studioFlag   = flag.String("studio", "", "Override Telemetry Studio bind address (e.g. 127.0.0.1:9090)")
		tlsCertFlag  = flag.String("tls-cert", "", "Optional TLS certificate PEM path for HTTPS + ClientHello guard")
		tlsKeyFlag   = flag.String("tls-key", "", "Optional TLS private key PEM path for HTTPS + ClientHello guard")
		tlsEphFlag   = flag.Bool("tls-ephemeral", false, "Enable ephemeral in-memory ECDSA self-signed HTTPS listener")
		showVersion  = flag.Bool("version", false, "Print CobraPreta version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("CobraPreta v%s (Naja peroescobari // Sao Tome and Principe Cyber Deception Engine)\n", Version)
		return
	}

	cfg, err := config.Load(*configPath, *envPath)
	if err != nil {
		log.Fatalf("[cobrapreta] configuration error: %v", err)
	}

	if *listenFlag != "" {
		cfg.Server.ListenAddr = *listenFlag
	}
	if *upstreamFlag != "" {
		cfg.Server.UpstreamURL = *upstreamFlag
	}
	if *studioFlag != "" {
		cfg.Studio.ListenAddr = *studioFlag
	}
	if *tlsCertFlag != "" {
		cfg.Server.TLSCertFile = *tlsCertFlag
	}
	if *tlsKeyFlag != "" {
		cfg.Server.TLSKeyFile = *tlsKeyFlag
	}
	if *tlsEphFlag {
		cfg.Server.TLSEphemeral = true
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("[cobrapreta] validation error: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	brain := octopus.NewBrain(cfg.Octopus, cfg.SecretSeed)
	immuneMem := immune.NewMemory()
	immuneMem.SetMode(cfg.Immune.Mode)
	immuneMem.SetTTL(time.Duration(cfg.Immune.TTLHours) * time.Hour)
	immuneMem.SetMinDistinctSources(cfg.Immune.MinDistinctSources)
	saveImmuneState := func() {
		if strings.TrimSpace(cfg.Immune.StateFile) == "" {
			return
		}
		bw := brain.ExportBanditWeights()
		persistedBW := make(map[string]immune.PersistedBanditWeight, len(bw))
		for k, v := range bw {
			persistedBW[k] = immune.PersistedBanditWeight{
				Plays:        v.Plays,
				TotalStallMS: v.TotalStallMS,
			}
		}
		if err := immuneMem.SaveToDisk(cfg.Immune.StateFile, cfg.InstanceSecretSeed, persistedBW); err != nil {
			log.Printf("[cobrapreta] warning: immune state save skipped: %v", err)
		}
	}
	if strings.TrimSpace(cfg.Immune.StateFile) != "" {
		restoredBW, loadErr := immuneMem.LoadFromDisk(cfg.Immune.StateFile, cfg.InstanceSecretSeed)
		if loadErr != nil {
			log.Printf("[cobrapreta] security alert: rejected persisted immune state (%s): %v", cfg.Immune.StateFile, loadErr)
		} else if len(restoredBW) > 0 {
			importMap := make(map[string]octopus.PersonaWeight, len(restoredBW))
			for k, v := range restoredBW {
				importMap[k] = octopus.PersonaWeight{
					Plays:        v.Plays,
					TotalStallMS: v.TotalStallMS,
				}
			}
			brain.ImportBanditWeights(importMap)
		}
		go func() {
			ticker := time.NewTicker(20 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					saveImmuneState()
				}
			}
		}()
	}
	hub := telemetry.NewHub(250, brain.ActiveMode())
	ep := cfg.EgressReport()
	hub.SetProxyMode(cfg.Server.ProxyMode)
	hub.SetEgressPolicy(telemetry.EgressStatus{
		UpstreamOrigin: ep.UpstreamOrigin,
		ExternalAI:     ep.ExternalAI,
		LocalOllama:    ep.LocalOllama,
		FleetGossip:    ep.FleetGossip,
		AlertWebhooks:  ep.AlertWebhooks,
	})
	hub.ConfigureBrainTiers(brain.GeminiConfigured(), brain.OllamaConfigured())
	hub.SetAdaptiveProviders(func() (uint64, uint64, uint64) {
		st := immuneMem.SnapshotStats()
		return st.AntibodiesActive, st.MutationsQuarantined, st.PoisonAttemptsBlocked
	}, brain.TopPersona)

	siemDispatcher := alerts.NewDispatcher(cfg.Alerts, hub)
	siemDispatcher.Start(ctx)
	hub.SetAlertHook(siemDispatcher.Enqueue)

	phero := pheromone.NewTracker(
		cfg.Pheromone,
		cfg.SecretSeed,
		cfg.Server.TrustXForwardedFor,
		cfg.Server.TrustedProxies...,
	)
	phero.SetAllowedHosts(cfg.Server.AllowedHosts)
	phero.SetAllowWebSockets(cfg.Server.AllowWebSockets)
	phero.SetImmuneMemory(immuneMem)

	fleetNode := fleet.NewNode(cfg.Fleet, phero, hub)
	fleetNode.Start(ctx)

	ratelGuard := ratel.NewGuard(cfg.Ratel, cfg.SecretSeed)
	labyrinth := funnelweb.NewLabyrinth(cfg.FunnelWeb, cfg.SecretSeed)
	venomEngine := cobrapreta.NewEngine(ctx, cfg.CobraPreta, cfg.SecretSeed)

	canaryWatcher := cobrapreta.NewCanaryWatcher(cfg.CobraPreta, cfg.SecretSeed, hub)
	if err := canaryWatcher.Deploy(); err != nil {
		log.Printf("[cobrapreta] warning: canary deployment skipped: %v", err)
	} else {
		canaryWatcher.Start(ctx)
	}

	shield, err := tardigrade.NewShield(tardigrade.Dependencies{
		UpstreamURL:   cfg.Server.UpstreamURL,
		ProxyMode:     cfg.Server.ProxyMode,
		RoutePolicies: cfg.Server.RoutePolicies,
		Hub:           hub,
		Pheromone:     phero,
		Ratel:         ratelGuard,
		FunnelWeb:     labyrinth,
		CobraVenom:    venomEngine,
		Octopus:       brain,
		OnTrapEvent: func(ev telemetry.Event, fromFleet bool) {
			fleetNode.BroadcastTrap(ev.ClientIP, ev.Score, ev.Vector, ev.Detail, fromFleet)
		},
	})
	if err != nil {
		log.Fatalf("[cobrapreta] failed to initialize Tardigrade shield: %v", err)
	}

	var st *studio.Server
	if cfg.Studio.Enabled {
		st, err = studio.NewServer(cfg.Studio, hub)
		if err != nil {
			log.Fatalf("[cobrapreta] failed to initialize Telemetry Studio: %v", err)
		}
		st.MountFleetGossip(fleetNode.HandleGossip)
		cfg.Studio.AuthToken = st.AuthToken()
		cfg.Studio.AutoGeneratedToken = st.IsTokenAutoGenerated()
	}

	printBanner(os.Stdout, cfg, brain.ActiveMode())

	errCh := make(chan error, 2)

	var studioSrv *http.Server
	if cfg.Studio.Enabled && st != nil {
		studioSrv = &http.Server{
			Addr:              cfg.Studio.ListenAddr,
			Handler:           st.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    65536,
		}
		go func() {
			if err := studioSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("studio server: %w", err)
			}
		}()
	}

	proxySrv := &http.Server{
		Addr:              cfg.Server.ListenAddr,
		Handler:           shield,
		ConnContext:       tlsguard.ConnContext,
		ReadHeaderTimeout: time.Duration(cfg.Server.ReadHeaderTimeoutMS) * time.Millisecond,
		ReadTimeout:       time.Duration(cfg.Server.ReadTimeoutMS) * time.Millisecond,
		WriteTimeout:      time.Duration(cfg.Server.WriteTimeoutMS) * time.Millisecond,
		IdleTimeout:       time.Duration(cfg.Server.IdleTimeoutMS) * time.Millisecond,
		MaxHeaderBytes:    cfg.Server.MaxHeaderBytes,
	}
	go func() {
		useTLS := cfg.Server.TLSEphemeral || cfg.Server.TLSCertFile != ""
		if !useTLS {
			if err := proxySrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("proxy server: %w", err)
			}
			return
		}

		var cert tls.Certificate
		var certErr error
		if cfg.Server.TLSCertFile != "" {
			cert, certErr = tls.LoadX509KeyPair(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile)
		} else {
			cert, certErr = tlsguard.GenerateEphemeralSelfSignedCert()
		}
		if certErr != nil {
			errCh <- fmt.Errorf("load proxy TLS certificate: %w", certErr)
			return
		}
		baseLn, lnErr := net.Listen("tcp", cfg.Server.ListenAddr)
		if lnErr != nil {
			errCh <- fmt.Errorf("proxy tcp listen: %w", lnErr)
			return
		}
		tlsLn := tlsguard.NewTLSListener(baseLn, cert)
		if err := proxySrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("proxy tls server: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		log.Println("[cobrapreta] shutting down active deception shield cleanly...")
	case srvErr := <-errCh:
		log.Printf("[cobrapreta] server error: %v", srvErr)
		stop()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	_ = proxySrv.Shutdown(shutdownCtx)
	if studioSrv != nil {
		_ = studioSrv.Shutdown(shutdownCtx)
	}
	saveImmuneState()
}

func printBanner(w io.Writer, cfg *config.Config, brainMode string) {
	noColor := os.Getenv("NO_COLOR") != ""
	emerald := "\033[38;2;18;173;43m"
	gold := "\033[38;2;255;206;0m"
	crimson := "\033[38;2;210;16;52m"
	dim := "\033[38;2;130;130;150m"
	reset := "\033[0m"
	if noColor {
		emerald, gold, crimson, dim, reset = "", "", "", "", ""
	}

	fmt.Fprintf(w, "\n%s  =========================================================================%s\n", emerald, reset)
	fmt.Fprintf(w, "%s   ★ ★  COBRAPRETA v%s // NAJA PEROESCOBARI%s\n", gold, Version, reset)
	fmt.Fprintf(w, "%s        SAO TOME & PRINCIPE ACTIVE CYBER-DECEPTION & ASYMMETRIC SHIELD%s\n", crimson, reset)
	fmt.Fprintf(w, "%s  =========================================================================%s\n", emerald, reset)
	fmt.Fprintf(w, "   %sProxy Shield (Tardigrade)%s : %s (mode=%s, immune=%s)\n", dim, reset, cfg.Server.ListenAddr, cfg.Server.ProxyMode, cfg.Immune.Mode)
	fmt.Fprintf(w, "   %sProtected Upstream%s        : %s\n", dim, reset, cfg.Server.UpstreamURL)
	if cfg.Studio.Enabled {
		fmt.Fprintf(w, "   %sMotion Command Studio%s     : http://%s\n", dim, reset, cfg.Studio.ListenAddr)
		if cfg.Studio.AutoGeneratedToken {
			fmt.Fprintf(w, "   %sStudio 256-Bit Auth Token%s : %s (auto-generated for remote/non-loopback safety)\n", gold, reset, cfg.Studio.AuthToken)
			fmt.Fprintf(w, "   %sStudio Authenticated URL%s  : http://%s/?token=%s\n", gold, reset, cfg.Studio.ListenAddr, cfg.Studio.AuthToken)
		} else if cfg.Studio.LocalArenaNoAuth {
			fmt.Fprintf(w, "   %sStudio Auth Posture%s       : LOCAL_ARENA_NOAUTH (use ONLY behind 127.0.0.1 Docker port binding)\n", crimson, reset)
		} else if cfg.Studio.AuthToken != "" {
			fmt.Fprintf(w, "   %sStudio Auth Posture%s       : Constant-time Bearer/cookie STUDIO_TOKEN enforced\n", emerald, reset)
		} else {
			fmt.Fprintf(w, "   %sStudio Auth Posture%s       : Loopback-only interface lock (127.0.0.1)\n", emerald, reset)
		}
	}
	fmt.Fprintf(w, "   %sOctopus Deception Brain%s   : %s\n", dim, reset, brainMode)
	fmt.Fprintf(w, "   %sRatel PoW Difficulty%s      : %d leading zero SHA-256 bits\n", dim, reset, cfg.Ratel.PoWDifficultyBits)
	fmt.Fprintf(w, "   %sCanary Trap Directory%s     : %s (enabled=%v)\n\n", dim, reset, cfg.CobraPreta.CanaryDir, cfg.CobraPreta.CanaryEnabled)
}
