package ratel

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/bits"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
)

const (
	HardMaxClientsCap   = 65536
	ClearanceCookieName = "_edge_chk_v2"
	ChallengeHeader     = "X-Edge-Challenge"
	DifficultyHeader    = "X-Edge-Difficulty"
	SolutionHeader      = "X-Edge-Solution"
	VerifyEndpoint      = "/cdn-cgi/challenge-verify"
)

type rateBucket struct {
	fingerprint string
	count       int
	windowStart time.Time
}

// Guard implements the Honey Badger (Mellivora capensis) asymmetric rate detector and stateless O(1) SHA-256 Proof-of-Work gate.
type Guard struct {
	enabled      bool
	secret       []byte
	cookieName   string
	window       time.Duration
	clientBurst  int
	globalBurst  int
	difficulty   int
	clearanceTTL time.Duration
	maxClients   int

	mu           sync.Mutex
	globalBucket rateBucket
	lru          *list.List
	clients      map[string]*list.Element
}

// NewGuard constructs a thread-safe Ratel velocity monitor with 65,536-entry O(1) LRU bounds and stealth gateway wire headers.
func NewGuard(cfg config.RatelConfig, secretSeed string) *Guard {
	winSec := cfg.WindowSeconds
	if winSec <= 0 {
		winSec = 10
	}
	cBurst := cfg.PerClientBurst
	if cBurst <= 0 {
		cBurst = 25
	}
	gBurst := cfg.GlobalBurst
	if gBurst <= 0 {
		gBurst = 300
	}
	diff := cfg.PoWDifficultyBits
	if diff < 0 {
		diff = 0
	}
	ttlMin := cfg.CookieTTLMinutes
	if ttlMin <= 0 {
		ttlMin = 30
	}
	maxC := cfg.MaxTrackedClients
	if maxC <= 0 || maxC > HardMaxClientsCap {
		maxC = HardMaxClientsCap
	}

	sec := []byte("ratel:" + secretSeed)
	mac := hmac.New(sha256.New, sec)
	mac.Write([]byte("clearance-cookie"))
	cookieSuffix := hex.EncodeToString(mac.Sum(nil)[:2])

	return &Guard{
		enabled:      cfg.Enabled,
		secret:       sec,
		cookieName:   "_edge_chk_" + cookieSuffix,
		window:       time.Duration(winSec) * time.Second,
		clientBurst:  cBurst,
		globalBurst:  gBurst,
		difficulty:   diff,
		clearanceTTL: time.Duration(ttlMin) * time.Minute,
		maxClients:   maxC,
		lru:          list.New(),
		clients:      make(map[string]*list.Element),
	}
}

// CookieName returns this instance's polymorphic PoW clearance cookie name.
func (g *Guard) CookieName() string {
	return g.cookieName
}

// TrackedClientCount returns the current number of active client buckets in the bounded LRU map.
func (g *Guard) TrackedClientCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.clients)
}

// DifficultyBits returns the configured SHA-256 leading-zero bit requirement.
func (g *Guard) DifficultyBits() int {
	return g.difficulty
}

// CheckResult describes whether a request is allowed, just solved a PoW puzzle, or requires a PoW challenge.
type CheckResult struct {
	Allowed       bool
	SolvedInline  bool
	ChallengeSent string
}

// Evaluate checks velocity limits, inline PoW solutions, and signed clearance cookies.
func (g *Guard) Evaluate(w http.ResponseWriter, r *http.Request, fingerprint string) CheckResult {
	if !g.enabled {
		return CheckResult{Allowed: true}
	}

	// 1. Accept valid clearance cookie bound to this exact client fingerprint.
	for _, cName := range []string{g.cookieName, ClearanceCookieName} {
		if cookie, err := r.Cookie(cName); err == nil {
			if g.VerifyClearanceToken(cookie.Value, fingerprint) {
				return CheckResult{Allowed: true}
			}
		}
	}

	// 2. Accept inline PoW solution header ("<challenge>:<counter>") in O(1) verification time.
	if sol := strings.TrimSpace(r.Header.Get(SolutionHeader)); sol != "" {
		if idx := strings.LastIndexByte(sol, ':'); idx > 0 {
			chToken := sol[:idx]
			counter := sol[idx+1:]
			if g.VerifySolution(chToken, counter, fingerprint) {
				g.issueClearanceCookie(w, fingerprint)
				return CheckResult{Allowed: true, SolvedInline: true}
			}
		}
	}

	// 3. Measure client and global burst velocity.
	if !g.exceedsBurst(fingerprint) {
		return CheckResult{Allowed: true}
	}

	// 4. Velocity exceeded: force client CPU work via SHA-256 Proof-of-Work challenge.
	challenge := g.IssueChallenge(fingerprint)
	g.serveChallengeResponse(w, r, challenge)
	return CheckResult{
		Allowed:       false,
		ChallengeSent: challenge,
	}
}

// HandleVerifyEndpoint processes POST/GET submissions to /cdn-cgi/challenge-verify from browsers or scripts.
func (g *Guard) HandleVerifyEndpoint(w http.ResponseWriter, r *http.Request, fingerprint string) (solved bool) {
	var challenge, counter, redirectTo string

	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			Challenge string `json:"challenge"`
			Counter   string `json:"counter"`
			Redirect  string `json:"redirect"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
		challenge = body.Challenge
		counter = body.Counter
		redirectTo = body.Redirect
	} else {
		_ = r.ParseForm()
		challenge = r.FormValue("challenge")
		counter = r.FormValue("counter")
		redirectTo = r.FormValue("redirect")
	}

	if !g.VerifySolution(challenge, counter, fingerprint) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_challenge_proof"}`))
		return false
	}

	token := g.issueClearanceCookie(w, fingerprint)
	if redirectTo != "" && strings.HasPrefix(redirectTo, "/") && !strings.HasPrefix(redirectTo, "//") {
		http.Redirect(w, r, redirectTo, http.StatusSeeOther)
		return true
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":              true,
		"clearance_token": token,
		"difficulty_bits": g.difficulty,
	})
	return true
}

// IssueChallenge produces a stateless HMAC-authenticated puzzle token bound to fingerprint without exposing internal IDs.
func (g *Guard) IssueChallenge(fingerprint string) string {
	nonceBuf := make([]byte, 12)
	_, _ = rand.Read(nonceBuf)
	nonce := hex.EncodeToString(nonceBuf)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	diff := strconv.Itoa(g.difficulty)
	fpTag := g.sign("fp-bind:" + fingerprint)[:16]

	payload := strings.Join([]string{nonce, ts, diff, fpTag}, ".")
	sig := g.sign(payload)
	return payload + "." + sig
}

// VerifySolution validates an issued challenge and checks LeadingZeroBits(SHA256(challenge + ":" + counter)) >= difficulty in O(1).
func (g *Guard) VerifySolution(challenge, counter, fingerprint string) bool {
	if challenge == "" || counter == "" || len(counter) > 64 {
		return false
	}
	parts := strings.Split(challenge, ".")
	if len(parts) != 5 {
		return false
	}
	nonce, tsStr, diffStr, fpTag, sig := parts[0], parts[1], parts[2], parts[3], parts[4]
	expectedFpTag := g.sign("fp-bind:" + fingerprint)[:16]
	if nonce == "" || !hmac.Equal([]byte(fpTag), []byte(expectedFpTag)) {
		return false
	}
	payload := strings.Join(parts[:4], ".")
	if !hmac.Equal([]byte(sig), []byte(g.sign(payload))) {
		return false
	}

	issuedUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return false
	}
	age := time.Since(time.Unix(issuedUnix, 0))
	if age < -30*time.Second || age > 5*time.Minute {
		return false
	}

	reqDiff, err := strconv.Atoi(diffStr)
	if err != nil || reqDiff < 0 || reqDiff > 32 {
		return false
	}

	digest := sha256.Sum256([]byte(challenge + ":" + counter))
	return LeadingZeroBits(digest[:]) >= reqDiff
}

// SolveChallenge computes a valid counter for a challenge (used by unit tests and ethical Arena verification).
func SolveChallenge(challenge string, difficultyBits int) string {
	for i := uint64(0); ; i++ {
		counter := strconv.FormatUint(i, 10)
		sum := sha256.Sum256([]byte(challenge + ":" + counter))
		if LeadingZeroBits(sum[:]) >= difficultyBits {
			return counter
		}
	}
}

// LeadingZeroBits counts consecutive leading zero bits in a SHA-256 digest.
func LeadingZeroBits(digest []byte) int {
	total := 0
	for _, b := range digest {
		if b == 0 {
			total += 8
			continue
		}
		total += bits.LeadingZeros8(b)
		break
	}
	return total
}

// IssueClearanceToken generates a signed stateless clearance value for fingerprint without static prefixes.
func (g *Guard) IssueClearanceToken(fingerprint string) string {
	exp := strconv.FormatInt(time.Now().Add(g.clearanceTTL).Unix(), 10)
	fpTag := g.sign("clear-fp:" + fingerprint)[:16]
	payload := fpTag + "." + exp
	return payload + "." + g.sign("clear:"+payload)
}

// VerifyClearanceToken checks signature and expiration of a clearance cookie token.
func (g *Guard) VerifyClearanceToken(token, fingerprint string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	fpTag, expStr, sig := parts[0], parts[1], parts[2]
	expectedFpTag := g.sign("clear-fp:" + fingerprint)[:16]
	if !hmac.Equal([]byte(fpTag), []byte(expectedFpTag)) {
		return false
	}
	payload := fpTag + "." + expStr
	if !hmac.Equal([]byte(sig), []byte(g.sign("clear:"+payload))) {
		return false
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		return false
	}
	return time.Now().Unix() <= expUnix
}

func (g *Guard) issueClearanceCookie(w http.ResponseWriter, fingerprint string) string {
	token := g.IssueClearanceToken(fingerprint)
	http.SetCookie(w, &http.Cookie{
		Name:     g.cookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(g.clearanceTTL.Seconds()),
	})
	return token
}

func (g *Guard) exceedsBurst(fingerprint string) bool {
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()

	if now.Sub(g.globalBucket.windowStart) >= g.window {
		g.globalBucket.windowStart = now
		g.globalBucket.count = 0
	}
	g.globalBucket.count++

	// Amortized O(1) expired tail sweep
	for i := 0; i < 8; i++ {
		tail := g.lru.Back()
		if tail == nil {
			break
		}
		tb := tail.Value.(*rateBucket)
		if now.Sub(tb.windowStart) < g.window*2 {
			break
		}
		g.lru.Remove(tail)
		delete(g.clients, tb.fingerprint)
	}

	el, ok := g.clients[fingerprint]
	var cb *rateBucket
	if !ok {
		if len(g.clients) >= g.maxClients {
			if tail := g.lru.Back(); tail != nil {
				old := tail.Value.(*rateBucket)
				g.lru.Remove(tail)
				delete(g.clients, old.fingerprint)
			}
		}
		cb = &rateBucket{fingerprint: fingerprint, windowStart: now}
		el = g.lru.PushFront(cb)
		g.clients[fingerprint] = el
	} else {
		cb = el.Value.(*rateBucket)
		if now.Sub(cb.windowStart) >= g.window {
			cb.windowStart = now
			cb.count = 0
		}
		g.lru.MoveToFront(el)
	}
	cb.count++

	return cb.count > g.clientBurst || g.globalBucket.count > g.globalBurst
}

func (g *Guard) sign(data string) string {
	mac := hmac.New(sha256.New, g.secret)
	mac.Write([]byte(data))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func (g *Guard) serveChallengeResponse(w http.ResponseWriter, r *http.Request, challenge string) {
	w.Header().Set(ChallengeHeader, challenge)
	w.Header().Set(DifficultyHeader, strconv.Itoa(g.difficulty))
	w.Header().Set("Cache-Control", "no-store")

	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "text/html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprintf(w, powHTMLTemplate, challenge, g.difficulty, VerifyEndpoint, htmlEscapeAttr(r.URL.RequestURI()))
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":          "challenge_required",
		"algorithm":       "SHA-256-leading-zero-bits",
		"difficulty_bits": g.difficulty,
		"challenge":       challenge,
		"verify_endpoint": VerifyEndpoint,
		"solution_header": SolutionHeader,
	})
}

func htmlEscapeAttr(s string) string {
	r := strings.NewReplacer(`&`, "&amp;", `"`, "&quot;", `<`, "&lt;", `>`, "&gt;")
	return r.Replace(s)
}

const powHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Edge Gateway // Connection Integrity Check</title>
<style>
:root { --bg: #050507; --panel: #0B0C10; --border: #1C1E26; --fg: #ECEEF4; --muted: #8E94A5; --ok: #10B981; }
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg); color: var(--fg);
  font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
  min-height: 100vh; display: grid; place-items: center; padding: 1.5rem;
}
.card { width: 100%%; max-width: 29rem; background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 1.75rem; }
h1 { font-size: 1.05rem; font-weight: 600; margin-bottom: 0.5rem; }
p { color: var(--muted); font-size: 0.875rem; line-height: 1.5; margin-bottom: 1.25rem; }
.status { font-family: ui-monospace, monospace; font-size: 0.8125rem; color: var(--ok); background: rgba(16,185,129,0.08); border: 1px solid rgba(16,185,129,0.28); border-radius: 8px; padding: 0.75rem; }
</style>
</head>
<body>
<main class="card">
  <h1>Verifying browser session integrity</h1>
  <p>Elevated traffic volume detected on this route. Completing an automatic cryptographic check before continuing.</p>
  <div class="status" id="status">Verifying session...</div>
</main>
<script>
(async function() {
  const challenge = %q;
  const bits = %d;
  const verifyUrl = %q;
  const redirect = "%s";
  const statusEl = document.getElementById("status");
  const enc = new TextEncoder();
  function leadingZeroBits(bytes) {
    let n = 0;
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      if (b === 0) { n += 8; continue; }
      n += Math.clz32(b) - 24;
      break;
    }
    return n;
  }
  let counter = 0;
  while (true) {
    const buf = await crypto.subtle.digest("SHA-256", enc.encode(challenge + ":" + counter));
    if (leadingZeroBits(new Uint8Array(buf)) >= bits) {
      statusEl.textContent = "Verified. Redirecting...";
      const res = await fetch(verifyUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ challenge: challenge, counter: String(counter) })
      });
      if (res.ok) window.location.replace(redirect || "/");
      return;
    }
    counter++;
    if ((counter & 1023) === 0) await new Promise(r => setTimeout(r, 0));
  }
})();
</script>
</body>
</html>`
