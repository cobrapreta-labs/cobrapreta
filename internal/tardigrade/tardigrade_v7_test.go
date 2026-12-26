package tardigrade

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/alerts"
	"github.com/cobrapreta-labs/cobrapreta/internal/cobrapreta"
	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/fleet"
	"github.com/cobrapreta-labs/cobrapreta/internal/funnelweb"
	"github.com/cobrapreta-labs/cobrapreta/internal/octopus"
	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
	"github.com/cobrapreta-labs/cobrapreta/internal/ratel"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

func TestShadowModeAndRouteAllowlist(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"real_upstream":true,"path":"` + r.URL.Path + `"}`))
	}))
	defer upstream.Close()

	// 1. Global Shadow Mode: hostile SQLi probes log telemetry events with ShadowMode=true WITHOUT diverting traffic!
	cfg := config.Default()
	cfg.Server.UpstreamURL = upstream.URL
	cfg.Server.ProxyMode = "shadow"
	cfg.Octopus.OllamaEnabled = false

	brain := octopus.NewBrain(cfg.Octopus, cfg.InstanceSecretSeed)
	hub := telemetry.NewHub(64, brain.ActiveMode())
	phero := pheromone.NewTracker(cfg.Pheromone, cfg.InstanceSecretSeed, true)
	ratelGuard := ratel.NewGuard(cfg.Ratel, cfg.InstanceSecretSeed)
	labyrinth := funnelweb.NewLabyrinth(cfg.FunnelWeb, cfg.InstanceSecretSeed)
	venom := cobrapreta.NewEngine(ctx, cfg.CobraPreta, cfg.InstanceSecretSeed)

	shadowShield, err := NewShield(Dependencies{
		UpstreamURL: upstream.URL,
		ProxyMode:   "shadow",
		Hub:         hub,
		Pheromone:   phero,
		Ratel:       ratelGuard,
		FunnelWeb:   labyrinth,
		CobraVenom:  venom,
		Octopus:     brain,
	})
	if err != nil {
		t.Fatalf("NewShield shadow failed: %v", err)
	}
	shadowSrv := httptest.NewServer(shadowShield)
	defer shadowSrv.Close()

	resp, err := shadowSrv.Client().Get(shadowSrv.URL + "/api/orders?id=1'%20UNION%20SELECT%201,2--")
	if err != nil {
		t.Fatalf("shadow GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), `"real_upstream":true`) || upstreamHits.Load() != 1 {
		t.Fatalf("expected global shadow mode to forward request untouched to real upstream, got body=%s hits=%d", string(body), upstreamHits.Load())
	}
	snap := hub.Snapshot()
	if len(snap.RecentEvents) == 0 || !snap.RecentEvents[0].ShadowMode {
		t.Fatalf("expected ShadowMode=true telemetry event recorded in shadow mode, events=%+v", snap.RecentEvents)
	}

	// 2. Enforce Mode with Per-Route Policies (/healthz allowlist, /webhooks/ shadow_only, /api/ enforce)
	hub2 := telemetry.NewHub(64, brain.ActiveMode())
	phero2 := pheromone.NewTracker(cfg.Pheromone, "route-policy-seed-v7", true)
	policyShield, err := NewShield(Dependencies{
		UpstreamURL: upstream.URL,
		ProxyMode:   "enforce",
		RoutePolicies: []config.RoutePolicyConfig{
			{Prefix: "/healthz", Mode: "allowlist"},
			{Prefix: "/webhooks/", Mode: "shadow_only"},
		},
		Hub:        hub2,
		Pheromone:  phero2,
		Ratel:      ratelGuard,
		FunnelWeb:  labyrinth,
		CobraVenom: venom,
		Octopus:    brain,
	})
	if err != nil {
		t.Fatalf("NewShield policies failed: %v", err)
	}
	policySrv := httptest.NewServer(policyShield)
	defer policySrv.Close()

	before := upstreamHits.Load()
	// /healthz allowlist bypasses inspection completely
	hResp, err := policySrv.Client().Get(policySrv.URL + "/healthz?probe=1'%20OR%201=1--")
	if err != nil {
		t.Fatalf("healthz failed: %v", err)
	}
	hBody, _ := io.ReadAll(hResp.Body)
	_ = hResp.Body.Close()
	if !strings.Contains(string(hBody), `"real_upstream":true`) || upstreamHits.Load() != before+1 {
		t.Fatalf("expected allowlisted /healthz to reach upstream, body=%s", string(hBody))
	}

	// /webhooks/ shadow_only logs telemetry but still delivers webhook to upstream
	wResp, err := policySrv.Client().Post(policySrv.URL+"/webhooks/stripe", "application/json", strings.NewReader(`{"filter":{"$ne":""}}`))
	if err != nil {
		t.Fatalf("webhook shadow_only failed: %v", err)
	}
	wBody, _ := io.ReadAll(wResp.Body)
	_ = wResp.Body.Close()
	if !strings.Contains(string(wBody), `"real_upstream":true`) || upstreamHits.Load() != before+2 {
		t.Fatalf("expected shadow_only /webhooks/ route to deliver payload to upstream, body=%s", string(wBody))
	}

	// /api/ enforce diverts SQLi away from upstream
	aResp, err := policySrv.Client().Get(policySrv.URL + "/api/ledger?id=1'%20OR%201=1--")
	if err != nil {
		t.Fatalf("api enforce failed: %v", err)
	}
	aBody, _ := io.ReadAll(aResp.Body)
	_ = aResp.Body.Close()
	if strings.Contains(string(aBody), `"real_upstream":true`) || upstreamHits.Load() != before+2 {
		t.Fatalf("expected enforced /api/ route to divert SQLi away from upstream! body=%s", string(aBody))
	}
}

func TestHardenedUpstreamTransport502AccountingAndSSEFlush(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Verify streaming SSE passthrough flushes immediately via FlushInterval: 100ms
	sseDone := make(chan struct{})
	sseUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/events" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: live_chunk_1\n\n"))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			<-sseDone
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	cfg := config.Default()
	cfg.Octopus.OllamaEnabled = false
	brain := octopus.NewBrain(cfg.Octopus, cfg.InstanceSecretSeed)
	hub := telemetry.NewHub(32, brain.ActiveMode())
	phero := pheromone.NewTracker(cfg.Pheromone, cfg.InstanceSecretSeed, true)
	ratelGuard := ratel.NewGuard(cfg.Ratel, cfg.InstanceSecretSeed)
	labyrinth := funnelweb.NewLabyrinth(cfg.FunnelWeb, cfg.InstanceSecretSeed)
	venom := cobrapreta.NewEngine(ctx, cfg.CobraPreta, cfg.InstanceSecretSeed)

	shield, err := NewShield(Dependencies{
		UpstreamURL: sseUpstream.URL,
		ProxyMode:   "enforce",
		Hub:         hub,
		Pheromone:   phero,
		Ratel:       ratelGuard,
		FunnelWeb:   labyrinth,
		CobraVenom:  venom,
		Octopus:     brain,
	})
	if err != nil {
		t.Fatalf("NewShield failed: %v", err)
	}
	proxySrv := httptest.NewServer(shield)
	defer proxySrv.Close()

	// Read first SSE line while upstream handler is still open (proves streaming flush works!)
	sseResp, err := proxySrv.Client().Get(proxySrv.URL + "/events")
	if err != nil {
		close(sseDone)
		sseUpstream.Close()
		t.Fatalf("SSE request failed: %v", err)
	}
	lineCh := make(chan string, 1)
	go func() {
		rd := bufio.NewReader(sseResp.Body)
		line, _ := rd.ReadString('\n')
		lineCh <- line
	}()
	select {
	case line := <-lineCh:
		if !strings.Contains(line, "live_chunk_1") {
			t.Fatalf("expected immediate flushed SSE chunk, got %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for flushed SSE chunk through ReverseProxy")
	}
	close(sseDone)
	_, _ = io.Copy(io.Discard, sseResp.Body)
	_ = sseResp.Body.Close()

	// 2. Shut down upstream completely -> verify sanitized 502 Bad Gateway and exact traffic accounting (CP-007 & CP-010)!
	sseUpstream.Close()

	downResp, err := proxySrv.Client().Get(proxySrv.URL + "/api/status")
	if err != nil {
		t.Fatalf("proxy should stay healthy and return 502 when upstream is down, got err=%v", err)
	}
	downBody, _ := io.ReadAll(downResp.Body)
	_ = downResp.Body.Close()
	if downResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(downBody), `"bad_gateway"`) {
		t.Fatalf("expected sanitized 502 bad_gateway JSON, got status=%d body=%s", downResp.StatusCode, string(downBody))
	}

	snap := hub.Snapshot()
	if snap.CleanClassified != 2 || snap.UpstreamForwarded != 2 || snap.UpstreamCompleted != 1 || snap.UpstreamErrors != 1 {
		t.Fatalf("exact traffic counter mismatch: CleanClassified=%d Forwarded=%d Completed=%d Errors=%d",
			snap.CleanClassified, snap.UpstreamForwarded, snap.UpstreamCompleted, snap.UpstreamErrors)
	}

	// 3. Truncated multipart body is rejected with 400 Bad Request BEFORE forwarding to upstream (CP-008)
	truncReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/api/upload", strings.NewReader("--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\npartial"))
	truncReq.Header.Set("Content-Type", "multipart/form-data; boundary=b1")
	truncResp, err := proxySrv.Client().Do(truncReq)
	if err != nil {
		t.Fatalf("truncated multipart request failed: %v", err)
	}
	_ = truncResp.Body.Close()
	if truncResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on truncated multipart stream, got %d", truncResp.StatusCode)
	}
	if hub.Snapshot().UpstreamForwarded != 2 {
		t.Fatal("corrupted stream MUST NOT increment UpstreamForwarded")
	}
}

func TestStreamingAccountingHeadersVsFullBodyCompletionAndAbort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	holdAbortStream := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/complete":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("complete-stream-payload-ok"))
		case "/abort-mid-stream":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: first_chunk\n"))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-holdAbortStream:
			}
		case "/drop-mid-chunk":
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("expected httptest ResponseWriter to support Hijacker")
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n7\r\npartial\r\n")
			_ = rw.Flush()
			// Close raw TCP socket without 0\r\n\r\n chunk terminator to simulate upstream crash mid-body
			_ = conn.Close()
		}
	}))
	defer upstream.Close()
	defer close(holdAbortStream)

	cfg := config.Default()
	brain := octopus.NewBrain(cfg.Octopus, cfg.InstanceSecretSeed)
	hub := telemetry.NewHub(32, brain.ActiveMode())
	phero := pheromone.NewTracker(cfg.Pheromone, cfg.InstanceSecretSeed, false)
	ratelGuard := ratel.NewGuard(cfg.Ratel, cfg.InstanceSecretSeed)
	labyrinth := funnelweb.NewLabyrinth(cfg.FunnelWeb, cfg.InstanceSecretSeed)
	venom := cobrapreta.NewEngine(ctx, cfg.CobraPreta, cfg.InstanceSecretSeed)

	shield, err := NewShield(Dependencies{
		UpstreamURL: upstream.URL,
		ProxyMode:   "enforce",
		Hub:         hub,
		Pheromone:   phero,
		Ratel:       ratelGuard,
		FunnelWeb:   labyrinth,
		CobraVenom:  venom,
		Octopus:     brain,
	})
	if err != nil {
		t.Fatalf("NewShield failed: %v", err)
	}
	proxySrv := httptest.NewServer(shield)
	defer proxySrv.Close()

	// 1. Full stream consumed to io.EOF -> UpstreamHeadersReceived=1, UpstreamCompleted=1, ClientAborted=0, UpstreamErrors=0
	resp1, err := proxySrv.Client().Get(proxySrv.URL + "/complete")
	if err != nil {
		t.Fatalf("complete request failed: %v", err)
	}
	b1, err := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if err != nil || string(b1) != "complete-stream-payload-ok" {
		t.Fatalf("unexpected complete stream result: err=%v body=%q", err, string(b1))
	}
	s1 := hub.Snapshot()
	if s1.UpstreamHeadersReceived != 1 || s1.UpstreamCompleted != 1 || s1.ClientAborted != 0 || s1.UpstreamErrors != 0 {
		t.Fatalf("after full EOF stream: headers=%d completed=%d aborted=%d errors=%d",
			s1.UpstreamHeadersReceived, s1.UpstreamCompleted, s1.ClientAborted, s1.UpstreamErrors)
	}

	// 2. Client aborts mid-stream after headers + first chunk -> UpstreamHeadersReceived=2, UpstreamCompleted STAYS 1, ClientAborted=1
	abortCtx, cancelAbort := context.WithCancel(context.Background())
	req2, _ := http.NewRequestWithContext(abortCtx, http.MethodGet, proxySrv.URL+"/abort-mid-stream", nil)
	resp2, err := proxySrv.Client().Do(req2)
	if err != nil {
		cancelAbort()
		t.Fatalf("abort-mid-stream request failed: %v", err)
	}
	rd := bufio.NewReader(resp2.Body)
	line, err := rd.ReadString('\n')
	if err != nil || !strings.Contains(line, "first_chunk") {
		cancelAbort()
		_ = resp2.Body.Close()
		t.Fatalf("expected first streamed chunk before abort, err=%v line=%q", err, line)
	}
	cancelAbort()
	_ = resp2.Body.Close()

	deadline := time.Now().Add(800 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hub.Snapshot().ClientAborted == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	s2 := hub.Snapshot()
	if s2.UpstreamHeadersReceived != 2 || s2.UpstreamCompleted != 1 || s2.ClientAborted != 1 {
		t.Fatalf("after client mid-stream abort: headers=%d completed=%d (must stay 1) aborted=%d",
			s2.UpstreamHeadersReceived, s2.UpstreamCompleted, s2.ClientAborted)
	}

	// 3. Upstream crashes mid-chunk before EOF -> UpstreamHeadersReceived=3, UpstreamCompleted STAYS 1, UpstreamErrors=1
	resp3, err := proxySrv.Client().Get(proxySrv.URL + "/drop-mid-chunk")
	if err == nil {
		_, _ = io.ReadAll(resp3.Body)
		_ = resp3.Body.Close()
	}
	deadline = time.Now().Add(800 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hub.Snapshot().UpstreamErrors == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	s3 := hub.Snapshot()
	if s3.UpstreamHeadersReceived != 3 || s3.UpstreamCompleted != 1 || s3.UpstreamErrors != 1 {
		t.Fatalf("after upstream mid-chunk drop: headers=%d completed=%d (must stay 1) errors=%d",
			s3.UpstreamHeadersReceived, s3.UpstreamCompleted, s3.UpstreamErrors)
	}
}

func TestLongLivedUpstreamStreamNotCutByGlobalWriteTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Upstream streams 4 SSE events over ~180ms (> 3x the 50ms LocalWriteTimeout configured on Shield below)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		for i := 1; i <= 4; i++ {
			_, _ = fmt.Fprintf(w, "data: tick_%d\n\n", i)
			if fl != nil {
				fl.Flush()
			}
			if i < 4 {
				time.Sleep(55 * time.Millisecond)
			}
		}
	}))
	defer upstream.Close()

	cfg := config.Default()
	if cfg.Server.WriteTimeoutMS != 0 {
		t.Fatalf("expected Default().Server.WriteTimeoutMS == 0, got %d", cfg.Server.WriteTimeoutMS)
	}

	brain := octopus.NewBrain(cfg.Octopus, cfg.InstanceSecretSeed)
	hub := telemetry.NewHub(32, brain.ActiveMode())
	phero := pheromone.NewTracker(cfg.Pheromone, cfg.InstanceSecretSeed, false)
	ratelGuard := ratel.NewGuard(cfg.Ratel, cfg.InstanceSecretSeed)
	labyrinth := funnelweb.NewLabyrinth(cfg.FunnelWeb, cfg.InstanceSecretSeed)
	venom := cobrapreta.NewEngine(ctx, cfg.CobraPreta, cfg.InstanceSecretSeed)

	// Set LocalWriteTimeout to a tight 50ms while global Server.WriteTimeout is 0 (default):
	// proves forwardToUpstream clears per-request deadlines so legitimate streams run past LocalWriteTimeout without severance.
	shield, err := NewShield(Dependencies{
		UpstreamURL:       upstream.URL,
		ProxyMode:         "enforce",
		LocalWriteTimeout: 50 * time.Millisecond,
		Hub:               hub,
		Pheromone:         phero,
		Ratel:             ratelGuard,
		FunnelWeb:         labyrinth,
		CobraVenom:        venom,
		Octopus:           brain,
	})
	if err != nil {
		t.Fatalf("NewShield failed: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler:           shield,
		ReadHeaderTimeout: time.Duration(cfg.Server.ReadHeaderTimeoutMS) * time.Millisecond,
		ReadTimeout:       time.Duration(cfg.Server.ReadTimeoutMS) * time.Millisecond,
		WriteTimeout:      time.Duration(cfg.Server.WriteTimeoutMS) * time.Millisecond,
		IdleTimeout:       time.Duration(cfg.Server.IdleTimeoutMS) * time.Millisecond,
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	resp, err := http.Get("http://" + ln.Addr().String() + "/stream/events")
	if err != nil {
		t.Fatalf("long-lived stream GET failed: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("long-lived stream severed prematurely: %v (partial=%q)", err, string(raw))
	}
	if !strings.Contains(string(raw), "tick_1") || !strings.Contains(string(raw), "tick_4") {
		t.Fatalf("expected all 4 streamed ticks delivered intact, got %q", string(raw))
	}
	if hub.Snapshot().UpstreamCompleted != 1 {
		t.Fatalf("expected UpstreamCompleted=1 after full long-lived stream, got %+v", hub.Snapshot())
	}
}

func TestDefaultConfigDialsExclusivelyUpstreamOrigin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"origin":"sao-tome-upstream"}`))
	}))
	defer upstream.Close()

	uParsed, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	allowedHostPort := uParsed.Host

	var dialMu sync.Mutex
	var dialedTargets []string
	var forbiddenAttempts []string
	baseDialer := &net.Dialer{Timeout: 3 * time.Second}

	trapDial := func(dCtx context.Context, network, addr string) (net.Conn, error) {
		dialMu.Lock()
		dialedTargets = append(dialedTargets, addr)
		if addr != allowedHostPort {
			forbiddenAttempts = append(forbiddenAttempts, addr)
			dialMu.Unlock()
			return nil, fmt.Errorf("unexpected outbound egress dial to %s (only %s allowed)", addr, allowedHostPort)
		}
		dialMu.Unlock()
		return baseDialer.DialContext(dCtx, network, addr)
	}

	// Start from untouched config.Default(), setting ONLY UpstreamURL, CanaryDir, and even an ambient GEMINI_API_KEY
	// (which must stay inert because AllowExternalAI defaults to false!).
	cfg := config.Default()
	cfg.Server.UpstreamURL = upstream.URL
	cfg.Octopus.GeminiAPIKey = "ambient-env-key-must-never-egress"
	cfg.CobraPreta.CanaryDir = filepath.Join(t.TempDir(), "canary_trap")
	cfg.FunnelWeb.ChunkDelayMS = 1
	cfg.FunnelWeb.JitterMS = 1
	cfg.FunnelWeb.MaxStreamChunks = 1
	cfg.CobraPreta.Argon2Time = 1
	cfg.CobraPreta.Argon2MemoryKB = 4096
	cfg.CobraPreta.RowsPerDump = 1

	ep := cfg.EgressReport()
	if ep.ExternalAI || ep.LocalOllama || ep.FleetGossip || ep.AlertWebhooks {
		t.Fatalf("Default EgressReport must disable all auxiliary channels, got %+v", ep)
	}

	brain := octopus.NewBrain(cfg.Octopus, cfg.InstanceSecretSeed)
	brain.SetDialContext(trapDial)

	hub := telemetry.NewHub(64, brain.ActiveMode())
	hub.SetEgressPolicy(telemetry.EgressStatus{
		UpstreamOrigin: ep.UpstreamOrigin,
		ExternalAI:     ep.ExternalAI,
		LocalOllama:    ep.LocalOllama,
		FleetGossip:    ep.FleetGossip,
		AlertWebhooks:  ep.AlertWebhooks,
	})

	siem := alerts.NewDispatcher(cfg.Alerts, hub)
	siem.SetDialContext(trapDial)
	siem.Start(ctx)
	hub.SetAlertHook(siem.Enqueue)

	phero := pheromone.NewTracker(cfg.Pheromone, cfg.InstanceSecretSeed, true)
	fleetNode := fleet.NewNode(cfg.Fleet, phero, hub)
	fleetNode.SetDialContext(trapDial)
	fleetNode.Start(ctx)

	canary := cobrapreta.NewCanaryWatcher(cfg.CobraPreta, cfg.InstanceSecretSeed, hub)
	canary.SetDialContext(trapDial)
	if err := canary.Deploy(); err != nil {
		t.Fatalf("canary deploy: %v", err)
	}

	ratelGuard := ratel.NewGuard(cfg.Ratel, cfg.InstanceSecretSeed)
	labyrinth := funnelweb.NewLabyrinth(cfg.FunnelWeb, cfg.InstanceSecretSeed)
	venom := cobrapreta.NewEngine(ctx, cfg.CobraPreta, cfg.InstanceSecretSeed)

	// Verify both default "shadow" mode AND active "enforce" mode open zero non-upstream sockets!
	for _, mode := range []string{cfg.Server.ProxyMode, "enforce"} {
		shield, sErr := NewShield(Dependencies{
			UpstreamURL: cfg.Server.UpstreamURL,
			ProxyMode:   mode,
			DialContext: trapDial,
			Hub:         hub,
			Pheromone:   phero,
			Ratel:       ratelGuard,
			FunnelWeb:   labyrinth,
			CobraVenom:  venom,
			Octopus:     brain,
			OnTrapEvent: func(ev telemetry.Event, fromFleet bool) {
				fleetNode.BroadcastTrap(ev.ClientIP, ev.Score, ev.Vector, ev.Detail, fromFleet)
			},
		})
		if sErr != nil {
			t.Fatalf("NewShield(%s) failed: %v", mode, sErr)
		}
		srv := httptest.NewServer(shield)

		for _, path := range []string{
			"/api/status",
			"/graphql?query={__schema{types{name}}}",
			"/.env",
			"/api/orders?id=1'%20UNION%20SELECT%201,2--",
		} {
			req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
			req.Header.Set("X-Forwarded-For", "203.0.113.77")
			resp, rErr := srv.Client().Do(req)
			if rErr != nil {
				srv.Close()
				t.Fatalf("mode=%s path=%s failed: %v", mode, path, rErr)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
		srv.Close()
	}

	// Tamper with a canary file to trigger critical canary alert path as well
	_ = os.WriteFile(filepath.Join(cfg.CobraPreta.CanaryDir, "00_master_vault_recovery.kdbx.bak"), []byte("encrypted"), 0o600)
	_ = canary.CheckOnce()
	time.Sleep(30 * time.Millisecond)

	dialMu.Lock()
	totalDials := len(dialedTargets)
	badDials := append([]string(nil), forbiddenAttempts...)
	dialMu.Unlock()

	if totalDials == 0 {
		t.Fatal("expected trapDialer to intercept at least 1 upstream connection")
	}
	if len(badDials) > 0 {
		t.Fatalf("EGRESS POLICY VIOLATION: CobraPreta dialed non-upstream hosts under default config: %v", badDials)
	}
	snapEP := hub.Snapshot().EgressPolicy
	if snapEP.UpstreamOrigin != upstream.URL || snapEP.ExternalAI || snapEP.LocalOllama || snapEP.FleetGossip || snapEP.AlertWebhooks {
		t.Fatalf("unexpected snapshot EgressPolicy: %+v", snapEP)
	}
}
