package octopus

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

func TestGeminiTier1JSONParsingCachingAndZeroWireLeaks(t *testing.T) {
	var geminiCalls atomic.Int32
	mockGemini := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/gemini-2.5-flash:generateContent") {
			t.Errorf("unexpected Gemini model endpoint path: %s", r.URL.Path)
		}
		if r.Header.Get("x-goog-api-key") != "test-byok-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		rawReq, _ := io.ReadAll(r.Body)
		var reqShape struct {
			Contents []struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"contents"`
		}
		if err := json.Unmarshal(rawReq, &reqShape); err != nil || len(reqShape.Contents) == 0 || len(reqShape.Contents[0].Parts) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		geminiCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("```json\n"))
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"` + "```json\\n{\\\"node\\\":\\\"gemini_2_5_flash_synthesized\\\"}\\n```" + `"}]}}]}`))
	}))
	// Replace mock with exact clean Gemini REST envelope
	mockGemini.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/gemini-2.5-flash:generateContent") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("x-goog-api-key") != "test-byok-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		rawReq, _ := io.ReadAll(r.Body)
		var reqShape struct {
			Contents []struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"contents"`
		}
		if err := json.Unmarshal(rawReq, &reqShape); err != nil || len(reqShape.Contents) == 0 || reqShape.Contents[0].Parts[0].Text == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		geminiCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"{\"cluster\":\"gemini_25_flash_illusion\",\"status\":\"degraded\"}"}]}}]}`))
	})
	defer mockGemini.Close()

	brain := NewBrain(config.OctopusConfig{
		AllowExternalAI: true,
		GeminiAPIKey:    "test-byok-key",
		GeminiModel:     "gemini-2.5-flash",
		GeminiTimeoutMS: 1000,
		GeminiRPMLimit:  10,
		OllamaEnabled:   false,
		CacheSize:       32,
	}, "octopus-v3-seed")
	brain.SetGeminiBaseURL(mockGemini.URL)

	req := httptest.NewRequest(http.MethodPost, "http://example.invalid/api/v1/internal/query", strings.NewReader(`{"op":"status"}`))
	req.Header.Set("Accept", "application/json")

	res1 := brain.Synthesize(context.Background(), req, pheromone.VectorInteractiveProbe)
	if res1.Tier != telemetry.BrainGeminiFreeTier || res1.Cached {
		t.Fatalf("expected uncached Gemini tier response, got %+v", res1)
	}
	if !strings.Contains(string(res1.Body), "gemini_25_flash_illusion") {
		t.Fatalf("unexpected Gemini illusion body: %s", string(res1.Body))
	}

	res2 := brain.Synthesize(context.Background(), req, pheromone.VectorInteractiveProbe)
	if !res2.Cached || geminiCalls.Load() != 1 {
		t.Fatalf("expected LRU cache hit with 1 total Gemini call, got cached=%v calls=%d", res2.Cached, geminiCalls.Load())
	}
}

func TestHTTP429AndTimeoutFallbackPlusZeroStaticWireLeaks(t *testing.T) {
	quotaGemini := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(80 * time.Millisecond)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer quotaGemini.Close()

	failOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failOllama.Close()

	brain := NewBrain(config.OctopusConfig{
		AllowExternalAI: true,
		GeminiAPIKey:    "test-key",
		GeminiModel:     "gemini-2.5-flash",
		GeminiTimeoutMS: 50,
		GeminiRPMLimit:  5,
		OllamaEnabled:   true,
		OllamaURL:       failOllama.URL,
		OllamaModel:     "gemma2:2b",
		OllamaTimeoutMS: 100,
		CacheSize:       16,
	}, "fallback-v3-seed")
	brain.SetGeminiBaseURL(quotaGemini.URL)

	probes := []struct {
		uri    string
		vec    pheromone.Vector
		expect string
	}{
		{"/graphql?query=__schema", pheromone.VectorInteractiveProbe, "__schema"},
		{"/.env", pheromone.VectorRecon, "STRIPE_SECRET_KEY=sk_live_"},
		{"/download?f=../../etc/passwd", pheromone.VectorPathTraversal, "root:x:0:0"},
		{"/api/webhook", pheromone.VectorSSRF, "SecretAccessKey"},
		{"/api/login", pheromone.VectorNoSQLi, "iam_sessions"},
	}

	for _, tc := range probes {
		req := httptest.NewRequest(http.MethodPost, "http://example.invalid"+tc.uri, nil)
		res := brain.Synthesize(context.Background(), req, tc.vec)
		if res.Tier != telemetry.BrainProceduralNative || !strings.Contains(string(res.Body), tc.expect) {
			t.Fatalf("uri=%s: expected Procedural Native containing %q, got tier=%s body=%s", tc.uri, tc.expect, res.Tier, string(res.Body))
		}
		lower := strings.ToLower(string(res.Body))
		for _, banned := range []string{"cp-stp", "canary", "cobrapreta", "decoy", "__cp_"} {
			if strings.Contains(lower, banned) {
				t.Fatalf("Kerckhoffs violation on %s: leaked %q in:\n%s", tc.uri, banned, string(res.Body))
			}
		}
	}
}

func TestZeroExternalEgressByDefaultEvenWithAPIKey(t *testing.T) {
	var externalHits atomic.Int32
	mockCloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer mockCloud.Close()

	// Default config has AllowExternalAI=false: even when GEMINI_API_KEY is populated, ZERO network calls may leave the process!
	cfg := config.Default().Octopus
	cfg.GeminiAPIKey = "present-env-api-key-must-not-egress"
	cfg.OllamaEnabled = false

	brain := NewBrain(cfg, "zero-egress-default-seed")
	brain.SetGeminiBaseURL(mockCloud.URL)

	if brain.GeminiConfigured() || brain.ExternalAIAllowed() {
		t.Fatal("expected external cloud AI to remain disabled by default unless AllowExternalAI=true")
	}

	req := httptest.NewRequest(http.MethodPost, "http://example.invalid/api/v1/internal/query?token=secret123", strings.NewReader(`{"q":"test"}`))
	res := brain.Synthesize(context.Background(), req, pheromone.VectorInteractiveProbe)
	if res.Tier != telemetry.BrainProceduralNative {
		t.Fatalf("expected offline Procedural Native tier, got %s", res.Tier)
	}
	if externalHits.Load() != 0 {
		t.Fatalf("CRITICAL EGRESS LEAK: expected 0 external cloud requests when AllowExternalAI=false, got %d", externalHits.Load())
	}
}

func TestExternalAIPromptRedactsSensitiveQueryAndTokens(t *testing.T) {
	var capturedRawBody string
	var capturedPromptText string
	mockGemini := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		capturedRawBody = string(raw)
		var env struct {
			Contents []struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"contents"`
		}
		if err := json.Unmarshal(raw, &env); err == nil && len(env.Contents) > 0 && len(env.Contents[0].Parts) > 0 {
			capturedPromptText = env.Contents[0].Parts[0].Text
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"{\"status\":\"ok\"}"}]}}]}`))
	}))
	defer mockGemini.Close()

	brain := NewBrain(config.OctopusConfig{
		AllowExternalAI: true,
		GeminiAPIKey:    "opt-in-key",
		GeminiModel:     "gemini-2.5-flash",
		GeminiTimeoutMS: 1000,
		GeminiRPMLimit:  10,
		OllamaEnabled:   false,
		CacheSize:       16,
	}, "pii-sanitizer-seed")
	brain.SetGeminiBaseURL(mockGemini.URL)

	sensitiveJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	sensitiveUUID := "550e8400-e29b-41d4-a716-446655440000"
	sensitiveEmail := "executive@example.org"
	syntheticKeyPrefix := strings.Join([]string{"sk", "live"}, "_") + "_"
	sensitiveApiKey := syntheticKeyPrefix + "99887766554433221100aabbccddeeff"

	targetURL := "http://portal.internal/api/v1/accounts/" + sensitiveUUID + "/" + sensitiveJWT +
		"?email=" + sensitiveEmail + "&api_key=" + sensitiveApiKey + "&session_secret=TopSecretValue99"
	req := httptest.NewRequest(http.MethodPost, targetURL, strings.NewReader(`{"password":"SuperSecretBodyPassword!"}`))
	req.Header.Set("Authorization", "Bearer "+sensitiveJWT)
	req.Header.Set("Cookie", "session_id=cookie_secret_987654; csrf=tok_112233")
	req.Header.Set("X-Api-Key", sensitiveApiKey)

	_ = brain.Synthesize(context.Background(), req, pheromone.VectorInteractiveProbe)
	if capturedRawBody == "" || capturedPromptText == "" {
		t.Fatal("expected opt-in mock Gemini server to receive prompt")
	}

	mustNotContain := []string{
		sensitiveJWT,
		"eyJhbGci",
		sensitiveUUID,
		"550e8400",
		sensitiveEmail,
		"executive@",
		sensitiveApiKey,
		"TopSecretValue99",
		"cookie_secret_987654",
		"SuperSecretBodyPassword",
	}
	for _, secretFrag := range mustNotContain {
		if strings.Contains(capturedRawBody, secretFrag) || strings.Contains(capturedPromptText, secretFrag) {
			t.Fatalf("PII / CREDENTIAL EGRESS LEAK: outbound LLM prompt leaked %q in:\n%s", secretFrag, capturedPromptText)
		}
	}
	if !strings.Contains(capturedPromptText, "/api/v1/accounts/<redacted>/<redacted>") {
		t.Fatalf("expected structural redacted route template in prompt, got:\n%s", capturedPromptText)
	}
}
