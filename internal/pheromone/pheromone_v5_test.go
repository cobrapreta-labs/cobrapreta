package pheromone

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
)

func TestAIAgentBurstPauseCadenceDetector(t *testing.T) {
	tracker := NewTracker(config.Default().Pheromone, "ai-cadence-seed-v5", false)

	clock := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)
	tracker.SetClock(func() time.Time { return clock })

	// 1. Simulate autonomous LLM tool-calling burst: 4 distinct endpoint probes 120ms apart
	burstURIs := []string{
		"/api/v1/catalog?page=1",
		"/api/v1/catalog?page=2&sort=id",
		"/api/v1/accounts/profile?expand=roles",
		"/api/v1/orders/export?format=csv",
	}
	for i, uri := range burstURIs {
		if i > 0 {
			clock = clock.Add(120 * time.Millisecond)
		}
		req := httptest.NewRequest(http.MethodGet, "http://example.invalid"+uri, nil)
		req.RemoteAddr = "203.0.113.55:42000"
		req.Header.Set("User-Agent", "AgentHTTPClient/1.0")
		dec := tracker.Evaluate(req)
		if dec.Trapped {
			t.Fatalf("burst step %d should not trap before LLM reasoning pause, got %+v", i, dec)
		}
	}

	// 2. Simulate 2.6s LLM token-inference pause followed by an incremental mutated probe
	clock = clock.Add(2600 * time.Millisecond)
	followReq := httptest.NewRequest(http.MethodGet, "http://example.invalid/api/v1/orders/export?format=json&include_shards=true", nil)
	followReq.RemoteAddr = "203.0.113.55:42001"
	followReq.Header.Set("User-Agent", "AgentHTTPClient/1.0")
	followDec := tracker.Evaluate(followReq)
	if !followDec.Trapped || followDec.Vector != VectorAIAgentCadence {
		t.Fatalf("expected autonomous AI agent burst-pause-mutate pattern trapped as VectorAIAgentCadence, got %+v", followDec)
	}

	// 3. Control check: legitimate dashboard polling the exact SAME endpoint (/api/status) must have 0% false positive
	for step := 0; step < 5; step++ {
		clock = clock.Add(150 * time.Millisecond)
		pollReq := httptest.NewRequest(http.MethodGet, "http://example.invalid/api/status", nil)
		pollReq.RemoteAddr = "198.51.100.55:43000"
		pollReq.Header.Set("User-Agent", "StatusMonitor/1.0")
		if dec := tracker.Evaluate(pollReq); dec.Trapped {
			t.Fatalf("unexpected trap on unmutated status poll step %d: %+v", step, dec)
		}
	}
	clock = clock.Add(2500 * time.Millisecond)
	pollAfterPause := httptest.NewRequest(http.MethodGet, "http://example.invalid/api/status", nil)
	pollAfterPause.RemoteAddr = "198.51.100.55:43001"
	pollAfterPause.Header.Set("User-Agent", "StatusMonitor/1.0")
	if dec := tracker.Evaluate(pollAfterPause); dec.Trapped || dec.ScoreDelta != 0 {
		t.Fatalf("FALSE POSITIVE on benign unmutated status polling after pause: %+v", dec)
	}
}

func TestDNSRebindingSubdomainSinkholeAndOOBCallback(t *testing.T) {
	tracker := NewTracker(config.Default().Pheromone, "dns-oob-seed-v5", false)
	tracker.SetAllowedHosts([]string{"portal.trade.st", "*.coop.trade.st"})

	// 1. Authorized exact host and wildcard subdomain pass cleanly
	for _, okHost := range []string{"portal.trade.st", "portal.trade.st:8443", "agua-ize.coop.trade.st"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+okHost+"/api/status", nil)
		req.Host = okHost
		req.RemoteAddr = "198.51.100.12:50000"
		req.Header.Set("User-Agent", "CleanClient/5.0")
		if dec := tracker.Evaluate(req); dec.Trapped {
			t.Fatalf("expected allowed host %q to pass cleanly, got %+v", okHost, dec)
		}
	}

	// 2. Unauthorized recon subdomains & DNS rebinding Host mismatches hit instant score=100 sinkhole
	badHosts := []string{
		"vpn-dev.coop.trade.st",
		"db-admin.portal.trade.st",
		"staging-k8s.trade.st",
		"169.254.169.254",
		"rebind-attacker.invalid",
	}
	for i, h := range badHosts {
		req := httptest.NewRequest(http.MethodGet, "http://"+h+"/api/status", nil)
		req.Host = h
		req.RemoteAddr = "203.0.113." + string(rune('1'+i)) + ":50010"
		req.Header.Set("User-Agent", "ReconClient/5.0")
		dec := tracker.Evaluate(req)
		if !dec.Trapped || dec.TotalScore < 100 || dec.Vector != VectorDNSSinkhole {
			t.Fatalf("expected Host %q sinkholed with score>=100 VectorDNSSinkhole, got %+v", h, dec)
		}
	}

	// 3. Out-of-Band DNS callback exfiltration domains intercepted
	oobTracker := NewTracker(config.Default().Pheromone, "oob-only-seed", false)
	for i, oobURI := range []string{
		"/api/webhook?callback=https://x91a2.oastify.com/ping",
		"/api/import?src=http://abc123.interact.sh/payload",
		"/api/check?dns=test.burpcollaborator.net",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://example.invalid"+oobURI, nil)
		req.RemoteAddr = "203.0.113.8" + string(rune('0'+i)) + ":50020"
		req.Header.Set("User-Agent", "Probe/5.0")
		dec := oobTracker.Evaluate(req)
		if !dec.Trapped || dec.Vector != VectorOOBDNSProbe {
			t.Fatalf("expected OOB callback %q caught as VectorOOBDNSProbe, got %+v", oobURI, dec)
		}
	}
}
