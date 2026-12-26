package ratel

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
)

func TestRatelVelocityPoWStealthAndLRUCap(t *testing.T) {
	guard := NewGuard(config.RatelConfig{
		Enabled:           true,
		WindowSeconds:     10,
		PerClientBurst:    2,
		GlobalBurst:       1000,
		PoWDifficultyBits: 8,
		CookieTTLMinutes:  15,
		MaxTrackedClients: 64,
	}, "ratel-v3-stealth-seed")

	fp := "fp_testfingerprint01"

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.invalid/api/data", nil)
		res := guard.Evaluate(rec, req, fp)
		if !res.Allowed {
			t.Fatalf("request %d should be allowed within burst", i+1)
		}
	}

	// 3rd request triggers 429 PoW challenge with zero "cobrapreta" or "ratel" strings on the wire.
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "http://example.invalid/api/data", nil)
	res3 := guard.Evaluate(rec3, req3, fp)
	if res3.Allowed || res3.ChallengeSent == "" || rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 PoW challenge, got code=%d res=%+v", rec3.Code, res3)
	}
	lowerWire := strings.ToLower(rec3.Body.String())
	for _, banned := range []string{"cobrapreta", "ratel", "cp_", "__cp_"} {
		if strings.Contains(lowerWire, banned) {
			t.Fatalf("Kerckhoffs violation: %q leaked in PoW challenge response: %s", banned, rec3.Body.String())
		}
	}

	counter := SolveChallenge(res3.ChallengeSent, 8)
	if guard.VerifySolution(res3.ChallengeSent, counter, "fp_other") {
		t.Fatal("unexpectedly accepted PoW solution bound to a different fingerprint")
	}
	if !guard.VerifySolution(res3.ChallengeSent, counter, fp) {
		t.Fatal("expected genuine PoW counter to verify cleanly")
	}

	rec4 := httptest.NewRecorder()
	req4 := httptest.NewRequest(http.MethodGet, "http://example.invalid/api/data", nil)
	req4.Header.Set(SolutionHeader, res3.ChallengeSent+":"+counter)
	res4 := guard.Evaluate(rec4, req4, fp)
	if !res4.Allowed || !res4.SolvedInline {
		t.Fatalf("expected inline PoW solution to grant access, got %+v", res4)
	}

	cookies := rec4.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != guard.CookieName() {
		t.Fatalf("expected polymorphic cookie %s, got %+v", guard.CookieName(), cookies)
	}

	rec5 := httptest.NewRecorder()
	req5 := httptest.NewRequest(http.MethodGet, "http://example.invalid/api/data", nil)
	req5.AddCookie(cookies[0])
	if res5 := guard.Evaluate(rec5, req5, fp); !res5.Allowed {
		t.Fatal("expected clearance cookie to allow subsequent requests")
	}

	// Verify O(1) LRU cap under 250-client flood never exceeds MaxTrackedClients (64).
	for i := 0; i < 250; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.invalid/", nil)
		_ = guard.Evaluate(rec, req, fmt.Sprintf("fp_bot_%d", i))
	}
	if got := guard.TrackedClientCount(); got > 64 {
		t.Fatalf("expected Ratel LRU map bounded at 64, got %d", got)
	}
}
