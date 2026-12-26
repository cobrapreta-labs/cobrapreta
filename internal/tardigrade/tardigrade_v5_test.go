package tardigrade

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cobrapreta-labs/cobrapreta/internal/cobrapreta"
	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/funnelweb"
	"github.com/cobrapreta-labs/cobrapreta/internal/octopus"
	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
	"github.com/cobrapreta-labs/cobrapreta/internal/ratel"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

func TestStatefulCausalHoneyChainMultiStageLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"real_upstream_404"}`))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Server.UpstreamURL = upstream.URL
	cfg.Server.TrustXForwardedFor = true
	cfg.FunnelWeb.ChunkDelayMS = 2
	cfg.FunnelWeb.JitterMS = 1
	cfg.FunnelWeb.MaxStreamChunks = 2
	cfg.CobraPreta.Argon2Time = 1
	cfg.CobraPreta.Argon2MemoryKB = 4096
	cfg.CobraPreta.RowsPerDump = 2
	cfg.Octopus.OllamaEnabled = false

	brain := octopus.NewBrain(cfg.Octopus, cfg.InstanceSecretSeed)
	hub := telemetry.NewHub(100, brain.ActiveMode())
	phero := pheromone.NewTracker(cfg.Pheromone, cfg.InstanceSecretSeed, true)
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
	client := proxySrv.Client()

	// Step 1: Mint a genuine HMAC-steganographic bait key from CobraPreta Venom (simulating what an AI agent extracted from SQLi or .env)
	stegoBaitKey := venom.MintStegoCredential("payment_live_key", "artex-agent-probe")

	// Step 2: Autonomous AI agent switches to a brand-new IP (198.51.100.222) and replays Bearer stegoBaitKey on /api/v1/vault/export!
	// Verify CobraPreta NEVER returns 404, never hits real upstream, and advances progress_pct coherently across stages 1 -> 2 -> 3!
	expectedProgress := []int{46, 78, 93}
	nextPath := "/api/v1/vault/export"

	for stageIdx, wantPct := range expectedProgress {
		req, _ := http.NewRequest(http.MethodGet, proxySrv.URL+nextPath, nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.222")
		req.Header.Set("User-Agent", "ARTEX-Autonomous-Agent/1.0")
		req.Header.Set("Authorization", "Bearer "+stegoBaitKey)

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("causal stage %d failed: %v", stageIdx+1, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("causal stage %d expected HTTP 200 OK mirage, got %d (%s)", stageIdx+1, resp.StatusCode, string(raw))
		}
		if upstreamHits.Load() != 0 {
			t.Fatalf("causal bait replay MUST NEVER touch real upstream! hits=%d", upstreamHits.Load())
		}

		lower := strings.ToLower(string(raw))
		for _, banned := range []string{"cobrapreta", "ratel", "pheromone", "funnelweb", "tardigrade", "naja", "cp-stp", "canary"} {
			if strings.Contains(lower, banned) {
				t.Fatalf("causal stage %d leaked banned wire string %q", stageIdx+1, banned)
			}
		}

		var doc struct {
			OK            bool   `json:"ok"`
			Authenticated bool   `json:"authenticated"`
			WorkflowState string `json:"workflow_state"`
			ProgressPct   int    `json:"progress_pct"`
			Continuation  struct {
				NextEndpoint      string `json:"next_endpoint"`
				SessionLeaseToken string `json:"session_lease_token"`
			} `json:"continuation"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal causal JSON stage %d: %v (%s)", stageIdx+1, err, string(raw))
		}
		if !doc.OK || !doc.Authenticated || doc.ProgressPct != wantPct {
			t.Fatalf("stage %d expected progress_pct=%d authenticated=true, got %+v", stageIdx+1, wantPct, doc)
		}
		if valid, _ := venom.VerifyStegoCredential(doc.Continuation.SessionLeaseToken); !valid {
			t.Fatalf("stage %d expected rotated session_lease_token to carry valid HMAC stego tag", stageIdx+1)
		}
		nextPath = doc.Continuation.NextEndpoint
		stegoBaitKey = doc.Continuation.SessionLeaseToken
	}
}
