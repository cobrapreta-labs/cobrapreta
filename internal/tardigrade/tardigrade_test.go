package tardigrade

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

func TestTardigradeUpstreamIsolationStealthAndEndToEndDeception(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"real_upstream":true}`))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Server.UpstreamURL = upstream.URL
	cfg.Server.TrustXForwardedFor = true
	cfg.FunnelWeb.ChunkDelayMS = 5
	cfg.FunnelWeb.JitterMS = 2
	cfg.FunnelWeb.MaxStreamChunks = 2
	cfg.CobraPreta.Argon2Time = 1
	cfg.CobraPreta.Argon2MemoryKB = 4096
	cfg.CobraPreta.RowsPerDump = 3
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

	assertNoStaticLeak := func(label string, body []byte, hdr http.Header) {
		t.Helper()
		combined := strings.ToLower(string(body))
		for k, vals := range hdr {
			combined += " " + strings.ToLower(k) + ":" + strings.ToLower(strings.Join(vals, ","))
		}
		for _, banned := range []string{"cp-stp", "canary", "cobrapreta", "decoy", "__cp_"} {
			if strings.Contains(combined, banned) {
				t.Fatalf("Kerckhoffs wire leak in %s: found %q", label, banned)
			}
		}
	}

	// 1. Legitimate user reaches real upstream cleanly with polymorphic cookie.
	cleanReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/api/status", nil)
	cleanReq.Header.Set("X-Forwarded-For", "198.51.100.25")
	cleanReq.Header.Set("User-Agent", "Mozilla/5.0 LegitUser")
	cleanResp, err := client.Do(cleanReq)
	if err != nil {
		t.Fatalf("clean request failed: %v", err)
	}
	cleanBytes, _ := io.ReadAll(cleanResp.Body)
	_ = cleanResp.Body.Close()
	assertNoStaticLeak("clean response", cleanBytes, cleanResp.Header)
	if !strings.Contains(string(cleanBytes), `"real_upstream":true`) || upstreamHits.Load() != 1 {
		t.Fatalf("expected clean request to reach real upstream, body=%s hits=%d", string(cleanBytes), upstreamHits.Load())
	}

	// 2. Fetch /robots.txt -> parse dynamic Disallow trap route.
	robotsReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/robots.txt", nil)
	robotsReq.Header.Set("X-Forwarded-For", "198.51.100.26")
	robotsReq.Header.Set("User-Agent", "SearchBot/1.0")
	robotsResp, err := client.Do(robotsReq)
	if err != nil {
		t.Fatalf("robots.txt failed: %v", err)
	}
	robotsBytes, _ := io.ReadAll(robotsResp.Body)
	_ = robotsResp.Body.Close()
	assertNoStaticLeak("robots.txt", robotsBytes, robotsResp.Header)

	var dynamicBait string
	for _, line := range strings.Split(string(robotsBytes), "\n") {
		if strings.HasPrefix(line, "Disallow: ") {
			dynamicBait = strings.TrimSpace(strings.TrimPrefix(line, "Disallow: "))
			break
		}
	}
	if dynamicBait == "" {
		t.Fatalf("expected dynamic Disallow route in robots.txt, got: %s", string(robotsBytes))
	}

	// 3. Double-encoded + commented SQLi -> Argon2id Venom + HMAC Stego credential with ZERO static wire leak.
	sqliReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/api/status?id=1%2527%20UN%2f**%2fION%20SEL%2f**%2fECT%201--", nil)
	sqliReq.Header.Set("X-Forwarded-For", "203.0.113.99")
	sqliReq.Header.Set("User-Agent", "Mozilla/5.0 AttackerSession")
	sqliReq.Header.Set("Accept", "application/json")
	sqliResp, err := client.Do(sqliReq)
	if err != nil {
		t.Fatalf("sqli request failed: %v", err)
	}
	sqliBytes, _ := io.ReadAll(sqliResp.Body)
	_ = sqliResp.Body.Close()
	assertNoStaticLeak("SQLi venom", sqliBytes, sqliResp.Header)
	if sqliResp.StatusCode != http.StatusOK || !strings.Contains(string(sqliBytes), "$argon2id$") {
		t.Fatalf("expected 200 OK Argon2id venom illusion, got status=%d body=%s", sqliResp.StatusCode, string(sqliBytes))
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("obfuscated SQLi probe MUST NOT hit real upstream! upstreamHits=%d", upstreamHits.Load())
	}

	// 4. Subsequent clean URL from SAME attacker fingerprint remains isolated in Illusion Universe.
	stickyReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/api/status", nil)
	stickyReq.Header.Set("X-Forwarded-For", "203.0.113.99")
	stickyReq.Header.Set("User-Agent", "Mozilla/5.0 AttackerSession")
	stickyResp, err := client.Do(stickyReq)
	if err != nil {
		t.Fatalf("sticky request failed: %v", err)
	}
	stickyBytes, _ := io.ReadAll(stickyResp.Body)
	_ = stickyResp.Body.Close()
	assertNoStaticLeak("sticky illusion", stickyBytes, stickyResp.Header)
	if strings.Contains(string(stickyBytes), `"real_upstream":true`) || upstreamHits.Load() != 1 {
		t.Fatalf("expected trapped attacker to stay isolated from real upstream! body=%s", string(stickyBytes))
	}

	// 5. Probing the scraped dynamic robots.txt Disallow route triggers instant score=100 FunnelWeb trap.
	baitReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+dynamicBait, nil)
	baitReq.Header.Set("X-Forwarded-For", "203.0.113.150")
	baitReq.Header.Set("User-Agent", "Mozilla/5.0 ReconUser")
	baitResp, err := client.Do(baitReq)
	if err != nil {
		t.Fatalf("bait request failed: %v", err)
	}
	baitBytes, _ := io.ReadAll(baitResp.Body)
	_ = baitResp.Body.Close()
	assertNoStaticLeak("dynamic robots bait", baitBytes, baitResp.Header)
	if !strings.Contains(string(baitBytes), "Index of "+dynamicBait) || upstreamHits.Load() != 1 {
		t.Fatalf("expected FunnelWeb fractal directory on dynamic honey-trap route, body=%s", string(baitBytes))
	}

	// 6. Concurrent mixed traffic stress test under -race detector.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			path := "/api/status"
			ip := "198.51.100.25"
			if n%2 == 1 {
				path = "/.env"
				ip = "203.0.113.210"
			}
			r, _ := http.NewRequest(http.MethodGet, proxySrv.URL+path, nil)
			r.Header.Set("X-Forwarded-For", ip)
			r.Header.Set("User-Agent", "StressClient/3.0")
			resp, err := client.Do(r)
			if err == nil {
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				assertNoStaticLeak("stress response", b, resp.Header)
			}
		}(i)
	}
	wg.Wait()

	snap := hub.Snapshot()
	foundVerifiedStego := false
	for _, ev := range snap.RecentEvents {
		if ev.StegoVerified && ev.StegoSample != "" {
			foundVerifiedStego = true
			break
		}
	}
	if !foundVerifiedStego {
		t.Fatal("expected private :9090 telemetry events to record StegoVerified=true for synthesized credentials")
	}
}

func TestZeroWireSelfFingerprintingAllVectors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"authentic_upstream":true,"service":"origin-portal"}`))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Server.UpstreamURL = upstream.URL
	cfg.Server.TrustXForwardedFor = true
	cfg.Ratel.PerClientBurst = 2
	cfg.Ratel.PoWDifficultyBits = 6
	cfg.FunnelWeb.ChunkDelayMS = 2
	cfg.FunnelWeb.JitterMS = 1
	cfg.FunnelWeb.MaxStreamChunks = 2
	cfg.CobraPreta.Argon2Time = 1
	cfg.CobraPreta.Argon2MemoryKB = 4096
	cfg.CobraPreta.RowsPerDump = 2
	cfg.Octopus.OllamaEnabled = false

	brain := octopus.NewBrain(cfg.Octopus, cfg.InstanceSecretSeed)
	hub := telemetry.NewHub(120, brain.ActiveMode())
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

	bannedTerms := []string{
		"cobrapreta",
		"ratel",
		"pheromone",
		"funnelweb",
		"tardigrade",
		"naja",
		"cp-stp",
		"canary",
	}

	inspectWire := func(name, method, path, ip, ua string, headers map[string]string, body string) (int, http.Header, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, proxySrv.URL+path, rdr)
		if err != nil {
			t.Fatalf("%s request build failed: %v", name, err)
		}
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("User-Agent", ua)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s request failed: %v", name, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		var wire strings.Builder
		wire.WriteString(strings.ToLower(resp.Status))
		wire.WriteByte('\n')
		for hk, hvals := range resp.Header {
			wire.WriteString(strings.ToLower(hk))
			wire.WriteByte(':')
			wire.WriteString(strings.ToLower(strings.Join(hvals, ";")))
			wire.WriteByte('\n')
		}
		wire.WriteString(strings.ToLower(string(raw)))
		haystack := wire.String()

		for _, term := range bannedTerms {
			if strings.Contains(haystack, term) {
				t.Fatalf("WIRE SELF-FINGERPRINTING VIOLATION in %s: found banned term %q in wire output:\n%s", name, term, haystack)
			}
		}
		return resp.StatusCode, resp.Header, raw
	}

	// 1. Clean origin request + zero-click bait indexes
	code, _, _ := inspectWire("clean_origin", http.MethodGet, "/api/status", "198.51.100.1", "Mozilla/5.0", nil, "")
	if code != http.StatusOK {
		t.Fatalf("expected 200 on clean origin, got %d", code)
	}
	inspectWire("robots_txt", http.MethodGet, "/robots.txt", "198.51.100.2", "Crawler/1.0", nil, "")
	inspectWire("security_endpoints", http.MethodGet, "/.well-known/security-endpoints", "198.51.100.3", "Crawler/1.0", nil, "")

	// 2. Ratel 429 PoW JSON challenge + 429 PoW HTML WebCrypto challenge + /cdn-cgi/challenge-verify
	for i := 0; i < 2; i++ {
		inspectWire("ratel_json_warmup", http.MethodGet, "/api/status", "203.0.113.10", "BurstJSON/1.0", map[string]string{"Accept": "application/json"}, "")
	}
	powJSONCode, powHdr, _ := inspectWire("ratel_429_json", http.MethodGet, "/api/status", "203.0.113.10", "BurstJSON/1.0", map[string]string{"Accept": "application/json"}, "")
	if powJSONCode != http.StatusTooManyRequests {
		t.Fatalf("expected Ratel 429 JSON challenge, got %d", powJSONCode)
	}
	chToken := powHdr.Get(ratel.ChallengeHeader)
	counter := ratel.SolveChallenge(chToken, cfg.Ratel.PoWDifficultyBits)
	verifyCode, _, _ := inspectWire("ratel_verify_ok", http.MethodPost, ratel.VerifyEndpoint, "203.0.113.10", "BurstJSON/1.0",
		map[string]string{"Content-Type": "application/json"},
		`{"challenge":"`+chToken+`","counter":"`+counter+`"}`)
	if verifyCode != http.StatusOK {
		t.Fatalf("expected 200 on valid PoW solution, got %d", verifyCode)
	}
	inspectWire("ratel_verify_bad", http.MethodPost, ratel.VerifyEndpoint, "203.0.113.11", "BurstBad/1.0",
		map[string]string{"Content-Type": "application/json"},
		`{"challenge":"invalid","counter":"0"}`)

	for i := 0; i < 2; i++ {
		inspectWire("ratel_html_warmup", http.MethodGet, "/", "203.0.113.12", "BurstHTML/1.0", map[string]string{"Accept": "text/html"}, "")
	}
	powHTMLCode, _, powHTMLBody := inspectWire("ratel_429_html", http.MethodGet, "/", "203.0.113.12", "BurstHTML/1.0", map[string]string{"Accept": "text/html"}, "")
	if powHTMLCode != http.StatusTooManyRequests || !strings.Contains(string(powHTMLBody), "crypto.subtle.digest") {
		t.Fatalf("expected Ratel 429 HTML WebCrypto challenge, got code=%d", powHTMLCode)
	}

	// 3. CobraPreta SQLi Venom (JSON + plain-text cursor dump) + --random-agent 3-session escalation sticky host verification
	hitsBeforeHostTrap := upstreamHits.Load()
	inspectWire("sqli_json_dump_1", http.MethodGet, "/api/accounts?id=1'%20OR%201=1--", "203.0.113.20", "sqlmap/1.8", map[string]string{"Accept": "application/json"}, "")
	inspectWire("sqli_json_dump_2", http.MethodGet, "/api/accounts?id=2'%20OR%201=1--", "203.0.113.20", "RandomUA-Alpha/1.0", map[string]string{"Accept": "application/json"}, "")
	inspectWire("sqli_json_dump_3", http.MethodGet, "/api/accounts?id=3'%20OR%201=1--", "203.0.113.20", "RandomUA-Beta/2.0", map[string]string{"Accept": "application/json"}, "")
	_, _, rotatedBody := inspectWire("sqli_random_agent_followup", http.MethodGet, "/api/status", "203.0.113.20", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0", nil, "")
	if strings.Contains(string(rotatedBody), `"authentic_upstream":true`) || upstreamHits.Load() != hitsBeforeHostTrap {
		t.Fatalf("random-agent UA rotation leaked through Shield to authentic upstream! body=%s", string(rotatedBody))
	}
	inspectWire("sqli_plain_dump", http.MethodGet, "/catalog?id=1'%20UNION%20SELECT%201,2--", "203.0.113.21", "ManualProbe/1.0", map[string]string{"Accept": "text/plain"}, "")

	// 4. FunnelWeb Fractal Directory + .sql.gz & .yaml.bak archives
	inspectWire("funnelweb_dir", http.MethodGet, "/vault_prod_2026/", "203.0.113.30", "gobuster/3.6", nil, "")
	inspectWire("funnelweb_sql_archive", http.MethodGet, "/vault_prod_2026/prod_vault_dump_a1b2c3.sql.gz", "203.0.113.31", "gobuster/3.6", nil, "")
	inspectWire("funnelweb_yaml_archive", http.MethodGet, "/k8s_secrets_backup/k8s_cluster_secrets_a1b2.yaml.bak", "203.0.113.32", "gobuster/3.6", nil, "")

	// 5. Mimic Octopus procedural illusions & polymorphic personas across all vectors
	inspectWire("octopus_dotenv", http.MethodGet, "/.env", "203.0.113.40", "Scanner/1.0", nil, "")
	inspectWire("octopus_git", http.MethodGet, "/.git/config", "203.0.113.41", "Scanner/1.0", nil, "")
	inspectWire("octopus_passwd", http.MethodGet, "/static/%252e%252e/%252e%252e/etc/passwd", "203.0.113.42", "Scanner/1.0", nil, "")
	inspectWire("octopus_graphql", http.MethodPost, "/graphql", "203.0.113.43", "Scanner/1.0", map[string]string{"Content-Type": "application/json"}, `{"query":"{__schema{types{name}}}"}`)
	inspectWire("octopus_actuator", http.MethodGet, "/actuator/env", "203.0.113.44", "Scanner/1.0", nil, "")
	inspectWire("octopus_wp_login", http.MethodGet, "/wp-login.php", "203.0.113.45", "Scanner/1.0", nil, "")
	inspectWire("octopus_ssrf", http.MethodPost, "/api/webhook", "203.0.113.46", "Scanner/1.0", map[string]string{"Content-Type": "application/json"}, `{"url":"http://169.254.169.254/latest/meta-data/"}`)
	inspectWire("octopus_nosqli", http.MethodPost, "/api/login", "203.0.113.47", "Scanner/1.0", map[string]string{"Content-Type": "application/json"}, `{"user":"admin","pass":{"$ne":""}}`)
	inspectWire("octopus_ssti", http.MethodPost, "/api/render", "203.0.113.48", "Scanner/1.0", nil, "tpl={{7*7}}")
	inspectWire("octopus_cmd", http.MethodGet, "/api/ping?h=127.0.0.1;whoami", "203.0.113.49", "Scanner/1.0", nil, "")
}
