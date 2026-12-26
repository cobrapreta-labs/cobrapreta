package tardigrade

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"runtime"
	"testing"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/cobrapreta"
	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/funnelweb"
	"github.com/cobrapreta-labs/cobrapreta/internal/immune"
	"github.com/cobrapreta-labs/cobrapreta/internal/octopus"
	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
	"github.com/cobrapreta-labs/cobrapreta/internal/ratel"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

func buildBenchShield(b testing.TB, upstreamURL string, immuneMode string, preloadAntibodies int, zeroTarpit bool) (*Shield, *telemetry.Hub, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())

	cfg := config.Default()
	cfg.Server.UpstreamURL = upstreamURL
	cfg.Ratel.GlobalBurst = 10000000
	cfg.Ratel.PerClientBurst = 10000000
	cfg.Octopus.OllamaEnabled = false
	cfg.CobraPreta.Argon2Time = 1
	cfg.CobraPreta.Argon2MemoryKB = 4096
	cfg.CobraPreta.RowsPerDump = 2
	if zeroTarpit {
		cfg.FunnelWeb.ChunkDelayMS = 1
		cfg.FunnelWeb.JitterMS = 1
		cfg.FunnelWeb.MaxStreamChunks = 1
	}

	brain := octopus.NewBrain(cfg.Octopus, cfg.InstanceSecretSeed)
	immuneMem := immune.NewMemory()
	immuneMem.SetMode(immuneMode)
	immuneMem.SetMinDistinctSources(1)
	for i := 0; i < preloadAntibodies; i++ {
		raw := fmt.Sprintf("/api/fuzz?k=${__bench_ab_%04d!(0x%x)}", i, i+1000)
		c := pheromone.Canonicalize(raw)
		_, _ = immuneMem.ObserveHostileMutationFromSource("203.0.113.99", 95, c.Raw, c.Canonical, "bench")
	}
	if got := immuneMem.ActiveCount(); got != preloadAntibodies {
		cancel()
		b.Fatalf("benchmark invariant violated: expected %d active antibodies, got %d", preloadAntibodies, got)
	}

	hub := telemetry.NewHub(128, brain.ActiveMode())
	phero := pheromone.NewTracker(cfg.Pheromone, cfg.InstanceSecretSeed, false)
	phero.SetImmuneMemory(immuneMem)
	ratelGuard := ratel.NewGuard(cfg.Ratel, cfg.InstanceSecretSeed)
	labyrinth := funnelweb.NewLabyrinth(cfg.FunnelWeb, cfg.InstanceSecretSeed)
	venom := cobrapreta.NewEngine(ctx, cfg.CobraPreta, cfg.InstanceSecretSeed)

	shield, err := NewShield(Dependencies{
		UpstreamURL: upstreamURL,
		ProxyMode:   "enforce",
		Hub:         hub,
		Pheromone:   phero,
		Ratel:       ratelGuard,
		FunnelWeb:   labyrinth,
		CobraVenom:  venom,
		Octopus:     brain,
	})
	if err != nil {
		cancel()
		b.Fatalf("NewShield failed: %v", err)
	}
	return shield, hub, cancel
}

// 1a. Direct standard-library ReverseProxy baseline (zero CobraPreta inspection)
func BenchmarkDirectUpstreamBaseline(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	rp := httputil.NewSingleHostReverseProxy(u)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/status?page=1", nil)
		req.RemoteAddr = "198.51.100.10:40000"
		rec := httptest.NewRecorder()
		rp.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("unexpected status %d", rec.Code)
		}
	}
}

// 1b. CobraPreta clean pass in default "observe" immune mode
func BenchmarkCobraPretaCleanPassObserve(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	shield, _, cancel := buildBenchShield(b, upstream.URL, immune.ModeObserve, 0, true)
	defer cancel()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/status?buyer=Sean+O%27Connor&page=1", nil)
		req.RemoteAddr = "198.51.100.10:40000"
		req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/126.0")
		rec := httptest.NewRecorder()
		shield.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("unexpected status %d", rec.Code)
		}
	}
}

// 1c. CobraPreta clean pass in "enforce" immune mode scaling across 0, 128, 512, 1024, and 2048 active antibodies
func BenchmarkCobraPretaCleanPassEnforceScaling(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	for _, targetN := range []int{0, 128, 512, 1024, 2048} {
		b.Run(fmt.Sprintf("antibodies=%d", targetN), func(b *testing.B) {
			shield, _, cancel := buildBenchShield(b, upstream.URL, immune.ModeEnforce, targetN, true)
			defer cancel()

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				req := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/status?buyer=Sean+O%27Connor&page=1", nil)
				req.RemoteAddr = "198.51.100.11:40001"
				req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/126.0")
				rec := httptest.NewRecorder()
				shield.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					b.Fatalf("unexpected status %d", rec.Code)
				}
			}
		})
	}
}

// 2. Multipart upload pass-through (32 KB payload) measuring boundary extraction + full upstream body integrity
func BenchmarkMultipartUploadPassthrough32KB(b *testing.B) {
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("cooperative", "Caixa d'Agua")
	fw, _ := mw.CreateFormFile("manifest", "lots.csv")
	_, _ = fw.Write(bytes.Repeat([]byte("ST-2026-01,Agua-Ize,12000\n"), 1200))
	_ = mw.Close()
	payload := mpBuf.Bytes()
	ct := mw.FormDataContentType()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		if int(n) != len(payload) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	shield, _, cancel := buildBenchShield(b, upstream.URL, immune.ModeObserve, 0, true)
	defer cancel()

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://portal.example.org/api/lots/upload", bytes.NewReader(payload))
		req.RemoteAddr = "198.51.100.15:41000"
		req.Header.Set("Content-Type", ct)
		rec := httptest.NewRecorder()
		shield.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("multipart passthrough failed with status %d", rec.Code)
		}
	}
}

// 3. Pheromone clean GET vs multi-pass obfuscated SQLi & Causal Honey-Chain synthesis CPU/memory cost
func BenchmarkPheromoneCleanGETInspection(b *testing.B) {
	tracker := pheromone.NewTracker(config.Default().Pheromone, "bench-phero-clean-seed", false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/status?buyer=Sean+O%27Connor&page=1", nil)
		req.RemoteAddr = "198.51.100.10:40000"
		req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/126.0")
		dec := tracker.Evaluate(req)
		if dec.Trapped {
			b.Fatal("unexpected trap on clean GET")
		}
	}
}

func BenchmarkPheromoneObfuscatedSQLiInspection(b *testing.B) {
	tracker := pheromone.NewTracker(config.Default().Pheromone, "bench-phero-seed", false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet,
			"http://portal.example.org/api/status?id=1%2527%20UN%2f**%2fION%20SEL%2f**%2fECT%20username,password_hash%20FR%2f**%2fOM%20sys_admin_vault--",
			nil)
		req.RemoteAddr = "203.0.113.55:50000"
		req.Header.Set("User-Agent", "sqlmap/1.8")
		dec := tracker.Evaluate(req)
		if !dec.Trapped {
			b.Fatal("expected SQLi trapped")
		}
	}
}

func BenchmarkOctopusCausalHoneyChainSynthesis(b *testing.B) {
	brain := octopus.NewBrain(config.Default().Octopus, "bench-octopus-seed")
	req := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/v1/vault/export", nil)
	syntheticBenchToken := "sk" + "_" + "live_" + "00112233445566778899aabbccddeeff"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := brain.SynthesizeCausalChain(req, syntheticBenchToken, "payment_live_key", (i%4)+1)
		if len(res.Body) == 0 {
			b.Fatal("empty mirage")
		}
	}
}

// 4. Studio SSE broadcast overhead: Idle (0 subscribers) vs Active (4 live subscribers)
func BenchmarkStudioTelemetryIdle0Subscribers(b *testing.B) {
	hub := telemetry.NewHub(128, telemetry.BrainProceduralNative)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hub.RecordRequest()
		hub.RecordUpstreamCompleted()
	}
}

func BenchmarkStudioTelemetryActive4Subscribers(b *testing.B) {
	hub := telemetry.NewHub(128, telemetry.BrainProceduralNative)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for s := 0; s < 4; s++ {
		ch, unsub, err := hub.SubscribeStream(ctx)
		if err != nil {
			b.Fatalf("subscribe failed: %v", err)
		}
		defer unsub()
		go func(c <-chan []byte) {
			for range c {
			}
		}(ch)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hub.RecordRequest()
		hub.RecordUpstreamCompleted()
	}
}

// 5. Aborted client connections goroutine leak test (verifies tarpit & SSE cancel cleanly with zero leaked goroutines)
func TestAbortedClientConnectionsNoGoroutineLeak(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	shield, hub, cancel := buildBenchShield(t, upstream.URL, immune.ModeObserve, 0, false)
	defer cancel()

	runtime.GC()
	time.Sleep(40 * time.Millisecond)
	baselineGoroutines := runtime.NumGoroutine()

	// Fire 80 hostile tarpit connections and 40 SSE subscriptions that all abort mid-flight
	for i := 0; i < 80; i++ {
		reqCtx, reqCancel := context.WithTimeout(context.Background(), 4*time.Millisecond)
		req := httptest.NewRequest(http.MethodGet, "http://portal.example.org/vault_prod_2026/", nil).WithContext(reqCtx)
		req.RemoteAddr = fmt.Sprintf("203.0.113.%d:%d", (i%200)+1, 30000+i)
		req.Header.Set("User-Agent", "gobuster/3.6")
		rec := httptest.NewRecorder()
		shield.ServeHTTP(rec, req)
		reqCancel()
	}
	for i := 0; i < 40; i++ {
		sseCtx, sseCancel := context.WithCancel(context.Background())
		_, unsub, err := hub.SubscribeStream(sseCtx)
		if err == nil {
			hub.Publish(telemetry.Event{Type: telemetry.EventPheromoneTag, Module: "pheromone", Path: "/abort"})
		}
		sseCancel()
		unsub()
	}

	runtime.GC()
	time.Sleep(80 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if delta := afterGoroutines - baselineGoroutines; delta > 4 {
		t.Fatalf("GOROUTINE LEAK DETECTED after 120 aborted tarpit/SSE connections: baseline=%d after=%d delta=+%d",
			baselineGoroutines, afterGoroutines, delta)
	}
}
