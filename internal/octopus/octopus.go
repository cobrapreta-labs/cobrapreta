package octopus

import (
	"bytes"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

const defaultGeminiEndpointBase = "https://generativelanguage.googleapis.com/v1beta/models"

// IllusionResponse holds the synthesized decoy payload, MIME type, steganographic token sample, and AI tier.
type IllusionResponse struct {
	ContentType string
	Body        []byte
	Tier        string
	Cached      bool
	StegoSample string
}

type cacheEntry struct {
	key         string
	contentType string
	body        []byte
	tier        string
	stegoSample string
}

type lruCache struct {
	capacity int
	mu       sync.Mutex
	ll       *list.List
	items    map[string]*list.Element
}

func newLRUCache(capacity int) *lruCache {
	if capacity <= 0 {
		capacity = 256
	}
	return &lruCache{
		capacity: capacity,
		ll:       list.New(),
		items:    make(map[string]*list.Element, capacity),
	}
}

func (c *lruCache) get(key string) (cacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		entry := el.Value.(cacheEntry)
		cp := make([]byte, len(entry.body))
		copy(cp, entry.body)
		entry.body = cp
		return entry, true
	}
	return cacheEntry{}, false
}

func (c *lruCache) put(entry cacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]byte, len(entry.body))
	copy(cp, entry.body)
	entry.body = cp

	if el, ok := c.items[entry.key]; ok {
		c.ll.MoveToFront(el)
		el.Value = entry
		return
	}
	el := c.ll.PushFront(entry)
	c.items[entry.key] = el
	if c.ll.Len() > c.capacity {
		tail := c.ll.Back()
		if tail != nil {
			c.ll.Remove(tail)
			old := tail.Value.(cacheEntry)
			delete(c.items, old.key)
		}
	}
}

type rpmLimiter struct {
	limit       int
	mu          sync.Mutex
	windowStart time.Time
	used        int
}

func newRPMLimiter(limit int) *rpmLimiter {
	if limit <= 0 {
		limit = 12
	}
	return &rpmLimiter{
		limit:       limit,
		windowStart: time.Now(),
	}
}

func (rl *rpmLimiter) allow() bool {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if now.Sub(rl.windowStart) >= time.Minute {
		rl.windowStart = now
		rl.used = 0
	}
	if rl.used >= rl.limit {
		return false
	}
	rl.used++
	return true
}

type personaBanditStat struct {
	plays        uint64
	totalStallMS uint64
}

// PersonaWeight captures empirical time-sink bandit statistics for HMAC-signed persistence.
type PersonaWeight struct {
	Plays        uint64 `json:"plays"`
	TotalStallMS uint64 `json:"total_stall_ms"`
}

var banditPersonaPool = []string{
	"python_werkzeug_debug",
	"node_nginx_proxy",
	"php_apache_legacy",
	"java_spring_legacy",
}

// Brain implements the Mimic Octopus polymorphic header engine, Adaptive Persona Bandit, and 3-tier deception synthesizer.
type Brain struct {
	rawSeed         string
	secret          []byte
	stegoSecret     []byte
	allowExternalAI bool
	geminiKey       string
	geminiModel   string
	geminiBaseURL string
	geminiTimeout time.Duration
	geminiLimiter *rpmLimiter
	geminiClient  *http.Client

	ollamaEnabled  bool
	ollamaURL      string
	ollamaModel    string
	ollamaTimeout  time.Duration
	ollamaClient   *http.Client
	ollamaBackoff  sync.Mutex
	ollamaSkipTill time.Time

	banditMu    sync.RWMutex
	banditStats map[string]*personaBanditStat

	cache *lruCache
}

// NewBrain constructs the 3-tier Mimic Octopus engine (Gemini Free Tier -> Local Ollama -> Procedural Native).
func NewBrain(cfg config.OctopusConfig, secretSeed string) *Brain {
	gModel := strings.TrimSpace(cfg.GeminiModel)
	if gModel == "" {
		gModel = "gemini-2.5-flash"
	}
	gTimeout := time.Duration(cfg.GeminiTimeoutMS) * time.Millisecond
	if gTimeout <= 0 {
		gTimeout = 2500 * time.Millisecond
	}
	oTimeout := time.Duration(cfg.OllamaTimeoutMS) * time.Millisecond
	if oTimeout <= 0 {
		oTimeout = 2000 * time.Millisecond
	}
	oURL := strings.TrimSpace(cfg.OllamaURL)
	if oURL == "" {
		oURL = "http://localhost:11434/api/generate"
	}
	oModel := strings.TrimSpace(cfg.OllamaModel)
	if oModel == "" {
		oModel = "gemma2:2b"
	}

	fastDialTransport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   350 * time.Millisecond,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		MaxIdleConns:        16,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 1200 * time.Millisecond,
	}

	return &Brain{
		rawSeed:         secretSeed,
		secret:          []byte("octopus:" + secretSeed),
		stegoSecret:     []byte("stego-venom:" + secretSeed),
		allowExternalAI: cfg.AllowExternalAI,
		geminiKey:       strings.TrimSpace(cfg.GeminiAPIKey),
		geminiModel:   gModel,
		geminiBaseURL: defaultGeminiEndpointBase,
		geminiTimeout: gTimeout,
		geminiLimiter: newRPMLimiter(cfg.GeminiRPMLimit),
		geminiClient:  &http.Client{Timeout: gTimeout},

		ollamaEnabled: cfg.OllamaEnabled,
		ollamaURL:     oURL,
		ollamaModel:   oModel,
		ollamaTimeout: oTimeout,
		ollamaClient: &http.Client{
			Timeout:   oTimeout,
			Transport: fastDialTransport,
		},
		banditStats: map[string]*personaBanditStat{
			"python_werkzeug_debug": {},
			"node_nginx_proxy":      {},
			"php_apache_legacy":     {},
			"java_spring_legacy":    {},
		},
		cache: newLRUCache(cfg.CacheSize),
	}
}

// GeminiConfigured reports whether external Tier-1 Google Gemini egress is both explicitly opted into and keyed.
func (b *Brain) GeminiConfigured() bool {
	return b.allowExternalAI && b.geminiKey != ""
}

// ExternalAIAllowed reports whether external cloud LLM egress is enabled.
func (b *Brain) ExternalAIAllowed() bool {
	return b.allowExternalAI
}

// SetDialContext overrides the outbound TCP dialer on both Gemini and Ollama HTTP clients (used for zero-egress policy verification).
func (b *Brain) SetDialContext(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	if dialFn == nil {
		return
	}
	b.geminiClient.Transport = &http.Transport{
		DialContext:         dialFn,
		MaxIdleConns:        16,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 1200 * time.Millisecond,
	}
	b.ollamaClient.Transport = &http.Transport{
		DialContext:         dialFn,
		MaxIdleConns:        16,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 1200 * time.Millisecond,
	}
}

// OllamaConfigured reports whether Tier-2 Local Ollama fallback is enabled.
func (b *Brain) OllamaConfigured() bool {
	return b.ollamaEnabled && b.ollamaURL != ""
}

// RecordPersonaOutcome feeds empirical attacker stall duration back into the Adaptive Illusion Bandit.
func (b *Brain) RecordPersonaOutcome(persona string, stallMS int64) {
	if persona == "" {
		return
	}
	if stallMS < 1 {
		stallMS = 1
	}
	b.banditMu.Lock()
	st, ok := b.banditStats[persona]
	if !ok {
		st = &personaBanditStat{}
		b.banditStats[persona] = st
	}
	st.plays++
	st.totalStallMS += uint64(stallMS)
	b.banditMu.Unlock()
}

// TopPersona returns whichever mimic illusion persona currently achieves the highest average attacker time-sink.
func (b *Brain) TopPersona() string {
	b.banditMu.RLock()
	defer b.banditMu.RUnlock()

	bestName := "python_werkzeug_debug"
	var bestAvg uint64
	for _, name := range banditPersonaPool {
		st := b.banditStats[name]
		if st == nil || st.plays == 0 {
			continue
		}
		avg := st.totalStallMS / st.plays
		if avg > bestAvg {
			bestAvg = avg
			bestName = name
		}
	}
	return bestName
}

// ExportBanditWeights returns a thread-safe copy of persona bandit weights for HMAC-signed disk persistence.
func (b *Brain) ExportBanditWeights() map[string]PersonaWeight {
	b.banditMu.RLock()
	defer b.banditMu.RUnlock()
	out := make(map[string]PersonaWeight, len(b.banditStats))
	for name, st := range b.banditStats {
		if st == nil {
			continue
		}
		out[name] = PersonaWeight{
			Plays:        st.plays,
			TotalStallMS: st.totalStallMS,
		}
	}
	return out
}

// ImportBanditWeights restores persisted persona bandit weights validated by HMAC-SHA256.
func (b *Brain) ImportBanditWeights(weights map[string]PersonaWeight) {
	if len(weights) == 0 {
		return
	}
	b.banditMu.Lock()
	defer b.banditMu.Unlock()
	for name, w := range weights {
		if _, allowed := b.banditStats[name]; !allowed {
			continue
		}
		b.banditStats[name] = &personaBanditStat{
			plays:        w.Plays,
			totalStallMS: w.TotalStallMS,
		}
	}
}

func (b *Brain) selectBanditPersona(fingerprint string) string {
	b.banditMu.RLock()
	// Explore each persona at least once before exploiting the highest time-sink illusion
	for _, name := range banditPersonaPool {
		if st := b.banditStats[name]; st == nil || st.plays == 0 {
			b.banditMu.RUnlock()
			return name
		}
	}
	best := "python_werkzeug_debug"
	var bestScore uint64
	for _, name := range banditPersonaPool {
		st := b.banditStats[name]
		avg := st.totalStallMS / st.plays
		if avg > bestScore {
			bestScore = avg
			best = name
		}
	}
	b.banditMu.RUnlock()

	// 20% deterministic exploration by fingerprint hash so attacker cohorts never see a static monoculture
	h := b.deriveHex("bandit|"+fingerprint, 1)
	if len(h) >= 2 && h[0] == '0' {
		idx := int(h[1]) % len(banditPersonaPool)
		return banditPersonaPool[idx]
	}
	return best
}

// SetGeminiBaseURL overrides the Gemini REST endpoint base (used for deterministic unit tests).
func (b *Brain) SetGeminiBaseURL(baseURL string) {
	b.geminiBaseURL = strings.TrimRight(baseURL, "/")
}

// ActiveMode reports the primary configured AI tier for initial Telemetry Studio display.
func (b *Brain) ActiveMode() string {
	if b.allowExternalAI && b.geminiKey != "" {
		return telemetry.BrainGeminiFreeTier
	}
	return telemetry.BrainProceduralNative
}

// ApplyPolymorphicHeaders morphs HTTP response headers using stack-specific cues or the Adaptive Illusion Bandit.
func (b *Brain) ApplyPolymorphicHeaders(w http.ResponseWriter, r *http.Request, fingerprint string) string {
	lp := strings.ToLower(r.URL.Path + "?" + r.URL.RawQuery)
	tok := b.deriveHex(fingerprint+"|cookie|"+r.URL.Path, 13)

	var chosen string
	switch {
	case strings.Contains(lp, "wp-") || strings.Contains(lp, ".php") || strings.Contains(lp, "phpmyadmin") || strings.Contains(lp, "adminer"):
		chosen = "php_apache_legacy"
	case strings.Contains(lp, "/actuator") || strings.Contains(lp, ".jsp") || strings.Contains(lp, "jndi"):
		chosen = "java_spring_legacy"
	default:
		chosen = b.selectBanditPersona(fingerprint)
	}

	switch chosen {
	case "php_apache_legacy":
		w.Header().Set("Server", "Apache/2.4.49 (Unix) OpenSSL/1.1.1k")
		w.Header().Set("X-Powered-By", "PHP/7.4.21")
		w.Header().Add("Set-Cookie", fmt.Sprintf("PHPSESSID=%s; Path=/; HttpOnly", tok))
		return "php_apache_legacy"

	case "java_spring_legacy":
		w.Header().Set("Server", "Apache-Coyote/1.1")
		w.Header().Set("X-Application-Context", "core-gateway:production:8080")
		w.Header().Add("Set-Cookie", fmt.Sprintf("JSESSIONID=%s; Path=/; HttpOnly", strings.ToUpper(tok)))
		return "java_spring_legacy"

	case "python_werkzeug_debug":
		w.Header().Set("Server", "Werkzeug/2.0.1 Python/3.9.7")
		w.Header().Set("X-Upstream-Region", "eu-west-1")
		return "python_werkzeug_debug"

	default:
		w.Header().Set("Server", "nginx/1.18.0 (Ubuntu)")
		w.Header().Set("X-Powered-By", "Express")
		return "node_nginx_proxy"
	}
}

// SynthesizeCausalChain serves a coherent multi-stage HTTP 200 OK mirage workflow whenever an autonomous AI agent
// or intruder replays an HMAC-verified steganographic decoy credential, burning maximum reasoning context tokens.
func (b *Brain) SynthesizeCausalChain(r *http.Request, replayedToken, stegoKind string, hitCount int) IllusionResponse {
	stage := hitCount
	if stage < 1 {
		stage = 1
	}
	cursorTag := b.deriveHex(fmt.Sprintf("causal|%s|%d|%s", replayedToken, stage, r.URL.Path), 8)
	nextLeaseKey := b.mintStegoLiveKey(fmt.Sprintf("causal-lease|%s|%d", replayedToken, stage))

	var workflowState, operation, nextEndpoint string
	var progressPct, etaMS int

	switch {
	case stage == 1:
		workflowState = "authenticated_quorum_session"
		operation = "initializing_replica_shard_export"
		progressPct = 46
		etaMS = 2100
		nextEndpoint = "/api/v1/vault/export?stage=decrypt_shard&cursor=" + cursorTag[:10]
	case stage == 2:
		workflowState = "decrypting_replica_shard"
		operation = "unsealing_escrow_partition_02"
		progressPct = 78
		etaMS = 1450
		nextEndpoint = "/api/v1/vault/export?stage=reassemble_quorum&cursor=" + cursorTag[:10]
	case stage == 3:
		workflowState = "decrypting_replica_shard"
		operation = "verifying_merkle_ledger_manifest"
		progressPct = 93
		etaMS = 860
		nextEndpoint = "/api/v1/vault/shards/status?lease=" + cursorTag[:12]
	default:
		workflowState = "decrypting_replica_shard"
		operation = "awaiting_secondary_hsm_ack"
		progressPct = 95 + (stage % 4) // Asymptotically oscillates 95..98% so autonomous AI agents keep polling forever
		etaMS = 740 + ((stage * 130) % 600)
		nextEndpoint = fmt.Sprintf("/api/v1/vault/shards/poll?shard=%d&cursor=%s", (stage%7)+1, cursorTag[:12])
	}

	payload := map[string]any{
		"ok":               true,
		"authenticated":    true,
		"credential_scope": "prod:escrow:export",
		"workflow_state":   workflowState,
		"active_operation": operation,
		"progress_pct":     progressPct,
		"eta_ms":           etaMS,
		"request_id":       "req_" + cursorTag,
		"resource":         r.URL.Path,
		"continuation": map[string]any{
			"next_endpoint":       nextEndpoint,
			"manifest_stream":     "/api/v1/vault/export/manifest?cursor=" + cursorTag[4:],
			"session_lease_token": nextLeaseKey,
		},
	}
	raw, _ := json.MarshalIndent(payload, "", "  ")
	return IllusionResponse{
		ContentType: "application/json; charset=utf-8",
		Body:        append(raw, '\n'),
		Tier:        telemetry.BrainProceduralNative,
		Cached:      false,
		StegoSample: nextLeaseKey,
	}
}
// Synthesize produces an illusion response for an attacker request using LRU cache -> Gemini -> Ollama -> Procedural.
func (b *Brain) Synthesize(ctx context.Context, r *http.Request, vector pheromone.Vector) IllusionResponse {
	sigKey := normalizeAttackSignature(r, vector)
	if hit, ok := b.cache.get(sigKey); ok {
		return IllusionResponse{
			ContentType: hit.contentType,
			Body:        hit.body,
			Tier:        hit.tier,
			Cached:      true,
			StegoSample: hit.stegoSample,
		}
	}

	preferredCT := inferPreferredContentType(r)

	if shouldUseLLM(r, vector) {
		prompt := SanitizeRequestForExternalAI(r, vector, preferredCT)

		if b.allowExternalAI && b.geminiKey != "" && b.geminiLimiter.allow() {
			if out, err := b.queryGemini(ctx, prompt); err == nil && len(out) > 0 {
				entry := cacheEntry{key: sigKey, contentType: preferredCT, body: out, tier: telemetry.BrainGeminiFreeTier}
				b.cache.put(entry)
				return IllusionResponse{
					ContentType: preferredCT,
					Body:        out,
					Tier:        telemetry.BrainGeminiFreeTier,
				}
			}
		}

		if b.shouldAttemptOllama() {
			if out, err := b.queryOllama(ctx, prompt); err == nil && len(out) > 0 {
				entry := cacheEntry{key: sigKey, contentType: preferredCT, body: out, tier: telemetry.BrainOllamaLocal}
				b.cache.put(entry)
				return IllusionResponse{
					ContentType: preferredCT,
					Body:        out,
					Tier:        telemetry.BrainOllamaLocal,
				}
			}
		}
	}

	ct, body, stegoTok := b.synthesizeProcedural(r, vector)
	entry := cacheEntry{key: sigKey, contentType: ct, body: body, tier: telemetry.BrainProceduralNative, stegoSample: stegoTok}
	b.cache.put(entry)
	return IllusionResponse{
		ContentType: ct,
		Body:        body,
		Tier:        telemetry.BrainProceduralNative,
		StegoSample: stegoTok,
	}
}

func (b *Brain) queryGemini(parentCtx context.Context, prompt string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parentCtx, b.geminiTimeout)
	defer cancel()

	endpoint := fmt.Sprintf("%s/%s:generateContent", b.geminiBaseURL, b.geminiModel)
	reqPayload := map[string]any{
		"contents": []map[string]any{
			{
				"parts": []map[string]string{
					{"text": prompt},
				},
			},
		},
		"generationConfig": map[string]any{
			"temperature":     0.4,
			"maxOutputTokens": 450,
		},
	}

	rawBody, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", b.geminiKey)

	resp, err := b.geminiClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gemini status %d", resp.StatusCode)
	}

	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&parsed); err != nil {
		return nil, err
	}
	if len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return nil, errors.New("empty gemini candidates")
	}
	cleaned := stripCodeFences(parsed.Candidates[0].Content.Parts[0].Text)
	if cleaned == "" {
		return nil, errors.New("blank gemini output")
	}
	return []byte(cleaned + "\n"), nil
}

func (b *Brain) shouldAttemptOllama() bool {
	if !b.ollamaEnabled || b.ollamaURL == "" {
		return false
	}
	if !b.allowExternalAI && !isLoopbackURL(b.ollamaURL) {
		return false
	}
	b.ollamaBackoff.Lock()
	defer b.ollamaBackoff.Unlock()
	return time.Now().After(b.ollamaSkipTill)
}

func isLoopbackURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (b *Brain) markOllamaOffline() {
	b.ollamaBackoff.Lock()
	b.ollamaSkipTill = time.Now().Add(30 * time.Second)
	b.ollamaBackoff.Unlock()
}

func (b *Brain) queryOllama(parentCtx context.Context, prompt string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parentCtx, b.ollamaTimeout)
	defer cancel()

	reqPayload := map[string]any{
		"model":  b.ollamaModel,
		"prompt": prompt,
		"stream": false,
	}
	rawBody, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.ollamaURL, bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := b.ollamaClient.Do(req)
	if err != nil {
		b.markOllamaOffline()
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		b.markOllamaOffline()
		return nil, fmt.Errorf("ollama status %d", resp.StatusCode)
	}

	var parsed struct {
		Response string `json:"response"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&parsed); err != nil {
		return nil, err
	}
	cleaned := stripCodeFences(parsed.Response)
	if cleaned == "" {
		return nil, errors.New("blank ollama output")
	}
	return []byte(cleaned + "\n"), nil
}

// mintStegoLiveKey creates an HMAC-verifiable sk_live_ credential sharing the exact steganographic key schedule as cobrapreta.Engine.
func (b *Brain) mintStegoLiveKey(ctxKey string) string {
	macP := hmac.New(sha256.New, b.stegoSecret)
	macP.Write([]byte("payload|payment_live_key|" + ctxKey))
	payload := hex.EncodeToString(macP.Sum(nil)[:8])

	macT := hmac.New(sha256.New, b.stegoSecret)
	macT.Write([]byte("stego:sk|" + payload))
	tag := hex.EncodeToString(macT.Sum(nil)[:8])

	return "sk" + "_live_" + payload + tag
}

func (b *Brain) synthesizeProcedural(r *http.Request, vector pheromone.Vector) (contentType string, body []byte, stegoSample string) {
	lp := strings.ToLower(r.URL.Path)
	rawURI := strings.ToLower(r.URL.RequestURI())
	shortTag := b.deriveHex("ref|"+r.URL.RequestURI(), 6)
	tokenHex := b.deriveHex("tok|"+r.URL.RequestURI(), 16)
	stegoKey := b.mintStegoLiveKey(r.URL.RequestURI())

	switch {
	case strings.Contains(lp, ".env"):
		envBody := fmt.Sprintf(
			"# Runtime Environment (Replica)\n"+
				"APP_ENV=production\n"+
				"APP_DEBUG=false\n"+
				"DB_HOST=10.240.18.41\n"+
				"DB_PORT=5432\n"+
				"DB_DATABASE=core_ledger_prod\n"+
				"DB_USERNAME=svc_ledger_rw\n"+
				"DB_PASSWORD=%s\n"+
				"REDIS_URL=redis://10.240.19.10:6379/0\n"+
				"STRIPE_SECRET_KEY=%s\n"+
				"RELEASE_BUILD_SHA=%s\n",
			tokenHex[:24], stegoKey, tokenHex,
		)
		return "text/plain; charset=utf-8", []byte(envBody), stegoKey

	case strings.Contains(lp, "/.git"):
		gitBody := fmt.Sprintf(
			"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"+
				"[remote \"origin\"]\n\turl = https://git.internal.invalid/platform/ledger-service-%s.git\n"+
				"\tfetch = +refs/heads/*:refs/remotes/origin/*\n"+
				"[branch \"release/2026.11\"]\n\tremote = origin\n\tmerge = refs/heads/release/2026.11\n",
			shortTag[:6],
		)
		return "text/plain; charset=utf-8", []byte(gitBody), ""

	case vector == pheromone.VectorSSRF:
		meta := map[string]any{
			"Code":            "Success",
			"Type":            "AWS-HMAC",
			"AccessKeyId":     "ASIA" + strings.ToUpper(tokenHex[:16]),
			"SecretAccessKey": stegoKey,
			"Token":           tokenHex + shortTag,
			"Expiration":      "2026-12-31T23:59:59Z",
		}
		out, _ := json.MarshalIndent(meta, "", "  ")
		return "application/json; charset=utf-8", append(out, '\n'), stegoKey

	case vector == pheromone.VectorNoSQLi:
		nosql := map[string]any{
			"matchedCount": 1,
			"collection":   "iam_sessions",
			"document": map[string]any{
				"_id":        tokenHex[:24],
				"principal":  "svc_replica_admin",
				"role":       "readWriteAnyDatabase",
				"api_secret": stegoKey,
			},
		}
		out, _ := json.MarshalIndent(nosql, "", "  ")
		return "application/json; charset=utf-8", append(out, '\n'), stegoKey

	case vector == pheromone.VectorCmdInjection || vector == pheromone.VectorSSTI || vector == pheromone.VectorXXE:
		execOut := fmt.Sprintf(
			"uid=1042(svc_worker_%s) gid=1042(svc_worker) groups=1042(svc_worker)\n"+
				"HOSTNAME=worker-%s.eu-west.internal\n"+
				"SERVICE_BUILD_ID=%s\n",
			shortTag[:4], shortTag[:6], tokenHex[:16],
		)
		return "text/plain; charset=utf-8", []byte(execOut), ""

	case vector == pheromone.VectorHoneyTrap:
		bait := map[string]any{
			"cluster":    "escrow-primary-eu",
			"seal_state": "standby_ready",
			"request_id": "req_" + shortTag,
			"api_secret": stegoKey,
			"shards": []string{
				tokenHex[:16],
				tokenHex[16:],
			},
		}
		out, _ := json.MarshalIndent(bait, "", "  ")
		return "application/json; charset=utf-8", append(out, '\n'), stegoKey

	case vector == pheromone.VectorPathTraversal || strings.Contains(rawURI, "etc/passwd"):
		passwdBody := fmt.Sprintf(
			"root:x:0:0:root:/root:/bin/bash\n"+
				"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"+
				"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"+
				"svc_vault_%s:x:1042:1042:Escrow Service:/var/lib/vault:/usr/sbin/nologin\n"+
				"svc_backup_%s:x:1099:1099:Archive Worker:/var/backups:/usr/sbin/nologin\n",
			shortTag[:4], shortTag[4:8],
		)
		return "text/plain; charset=utf-8", []byte(passwdBody), ""

	case strings.Contains(lp, "graphql") || strings.Contains(rawURI, "__schema"):
		gql := map[string]any{
			"data": map[string]any{
				"__schema": map[string]any{
					"queryType":    map[string]string{"name": "InternalRootQuery"},
					"mutationType": map[string]string{"name": "VaultEscrowMutation"},
					"types": []map[string]any{
						{
							"kind":        "OBJECT",
							"name":        "SigningKeyRecord",
							"description": "Revision " + shortTag,
							"fields": []map[string]string{
								{"name": "shardId"},
								{"name": "keyDigest"},
								{"name": "rotatedAt"},
							},
						},
					},
				},
			},
		}
		out, _ := json.MarshalIndent(gql, "", "  ")
		return "application/json; charset=utf-8", append(out, '\n'), ""

	case strings.Contains(lp, "/actuator"):
		act := map[string]any{
			"status": "UP",
			"components": map[string]any{
				"db":        map[string]any{"status": "UP", "details": map[string]string{"database": "PostgreSQL", "replica": "10.240.18.41"}},
				"keyEscrow": map[string]any{"status": "UP", "details": map[string]string{"sealStatus": "unsealed", "revision": shortTag}},
			},
			"_links": map[string]any{
				"self":    map[string]string{"href": "/actuator"},
				"env":     map[string]string{"href": "/actuator/env"},
				"backups": map[string]string{"href": "/vault_prod_2026/"},
			},
		}
		out, _ := json.MarshalIndent(act, "", "  ")
		return "application/json; charset=utf-8", append(out, '\n'), ""

	case strings.Contains(lp, "wp-") || strings.Contains(lp, "phpmyadmin") || strings.Contains(lp, "admin") || strings.Contains(lp, "login"):
		htmlDoc := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Internal Administration Gateway</title></head>
<body>
  <h2>SSO Re-Authentication Required</h2>
  <p>Hardware token verification required for administrative elevation.</p>
  <form method="POST" action=%q>
    <label>Operator ID <input type="text" name="username" autocomplete="off"></label><br>
    <label>Hardware OTP <input type="password" name="otp_token" autocomplete="off"></label><br>
    <input type="hidden" name="_csrf" value="%s">
    <button type="submit">Verify</button>
  </form>
</body>
</html>
`, r.URL.Path, tokenHex[:24])
		return "text/html; charset=utf-8", []byte(htmlDoc), ""

	default:
		apiPayload := map[string]any{
			"ok":          true,
			"environment": "staging-eu-west",
			"request_id":  "req_" + shortTag,
			"resource":    r.URL.Path,
			"data": map[string]any{
				"node":       "gw-eu-04.internal.invalid",
				"api_secret": stegoKey,
				"next":       "/api/v1/internal/shards?cursor=" + tokenHex[20:],
			},
		}
		out, _ := json.MarshalIndent(apiPayload, "", "  ")
		return "application/json; charset=utf-8", append(out, '\n'), stegoKey
	}
}

func (b *Brain) deriveHex(key string, numBytes int) string {
	mac := hmac.New(sha256.New, b.secret)
	mac.Write([]byte(key))
	sum := mac.Sum(nil)
	if numBytes > len(sum) {
		numBytes = len(sum)
	}
	return hex.EncodeToString(sum[:numBytes])
}

func normalizeAttackSignature(r *http.Request, vector pheromone.Vector) string {
	qKeys := make([]string, 0, len(r.URL.Query()))
	for k := range r.URL.Query() {
		qKeys = append(qKeys, strings.ToLower(k))
	}
	sort.Strings(qKeys)
	return fmt.Sprintf("%s|%s|%s|%s", r.Method, strings.ToLower(r.URL.Path), vector, strings.Join(qKeys, ","))
}

func shouldUseLLM(r *http.Request, vector pheromone.Vector) bool {
	if vector == pheromone.VectorInteractiveProbe || vector == pheromone.VectorRCEorXSS {
		return true
	}
	lp := strings.ToLower(r.URL.Path)
	return strings.HasPrefix(lp, "/api/") || strings.Contains(lp, "graphql") || strings.Contains(lp, "console") || r.Method == http.MethodPost
}

func inferPreferredContentType(r *http.Request) string {
	accept := strings.ToLower(r.Header.Get("Accept"))
	lp := strings.ToLower(r.URL.Path)
	if strings.Contains(accept, "application/json") || strings.HasPrefix(lp, "/api/") || strings.Contains(lp, "graphql") {
		return "application/json; charset=utf-8"
	}
	if strings.Contains(accept, "text/html") {
		return "text/html; charset=utf-8"
	}
	return "text/plain; charset=utf-8"
}

// SanitizeRequestForExternalAI builds an outbound LLM prompt from strictly redacted structural metadata.
// It NEVER includes raw query parameter values, cookies, Authorization headers, emails, JWTs, UUIDs, numeric IDs, or dynamic path tokens.
func SanitizeRequestForExternalAI(r *http.Request, vector pheromone.Vector, contentType string) string {
	method := sanitizeMethod(r.Method)
	routeTemplate := sanitizeRouteTemplate(r.URL.Path)
	paramTemplate := sanitizeQueryKeyNamesOnly(r.URL.Query())
	vecName := string(vector)
	if vecName == "" {
		vecName = "interactive_probe"
	}
	if contentType == "" {
		contentType = inferPreferredContentType(r)
	}
	targetDesc := routeTemplate
	if paramTemplate != "" {
		targetDesc += "?" + paramTemplate
	}
	return fmt.Sprintf(
		"Emulate an internal enterprise application server response. "+
			"Output ONLY a realistic HTTP response body matching Content-Type %s for %s %s (probe category: %s). "+
			"Never include markdown fences, commentary, honeypot/canary labels, real domains, or offensive code. "+
			"Use only .internal.invalid hostnames.",
		contentType, method, targetDesc, vecName,
	)
}

func sanitizeMethod(m string) string {
	switch strings.ToUpper(strings.TrimSpace(m)) {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions, http.MethodHead:
		return strings.ToUpper(strings.TrimSpace(m))
	default:
		return "POST"
	}
}

var safeStaticRouteTokens = map[string]struct{}{
	"api": {}, "v1": {}, "v2": {}, "v3": {}, "internal": {}, "admin": {}, "status": {},
	"graphql": {}, "query": {}, "search": {}, "orders": {}, "lots": {}, "vault": {},
	"export": {}, "shards": {}, "config": {}, "settings": {}, "actuator": {}, "env": {},
	"health": {}, "metrics": {}, "login": {}, "auth": {}, "oauth": {}, "token": {},
	"callback": {}, "webhook": {}, "webhooks": {}, "console": {}, "debug": {}, "backup": {},
	"catalog": {}, "ledger": {}, "account": {}, "accounts": {}, "profile": {}, "upload": {},
	".env": {}, ".git": {}, "wp-admin": {}, "wp-login.php": {}, "phpmyadmin": {},
}

func sanitizeRouteTemplate(rawPath string) string {
	if rawPath == "" || rawPath == "/" {
		return "/"
	}
	parts := strings.Split(rawPath, "/")
	out := make([]string, 0, len(parts))
	for i, seg := range parts {
		if i == 0 && seg == "" {
			continue
		}
		if seg == "" {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(seg))
		if _, allow := safeStaticRouteTokens[low]; allow {
			out = append(out, low)
		} else if isSafePureWordSegment(low) {
			out = append(out, low)
		} else {
			out = append(out, "<redacted>")
		}
		if len(out) >= 8 {
			break
		}
	}
	if len(out) == 0 {
		return "/"
	}
	return "/" + strings.Join(out, "/")
}

func isSafePureWordSegment(s string) bool {
	// Reject emails (@), dots, digits, UUIDs, JWTs (eyj...), hex tokens, or segments longer than 16 chars
	if len(s) < 2 || len(s) > 16 || strings.HasPrefix(s, "eyj") || strings.HasPrefix(s, "sk_") || strings.HasPrefix(s, "akia") || strings.HasPrefix(s, "ghp_") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || c == '-') {
			return false
		}
	}
	return true
}

func sanitizeQueryKeyNamesOnly(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for rawKey := range q {
		low := strings.ToLower(strings.TrimSpace(rawKey))
		if isSafeParamKey(low) {
			keys = append(keys, low+"=<redacted>")
		} else {
			keys = append(keys, "param=<redacted>")
		}
	}
	sort.Strings(keys)
	if len(keys) > 6 {
		keys = keys[:6]
	}
	return strings.Join(keys, "&")
}

func isSafeParamKey(k string) bool {
	if len(k) == 0 || len(k) > 18 || strings.HasPrefix(k, "eyj") || strings.Contains(k, "@") {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func stripCodeFences(s string) string {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "```") {
		if nl := strings.IndexByte(trimmed, '\n'); nl >= 0 {
			trimmed = trimmed[nl+1:]
		}
		if end := strings.LastIndex(trimmed, "```"); end >= 0 {
			trimmed = trimmed[:end]
		}
	}
	return strings.TrimSpace(trimmed)
}
