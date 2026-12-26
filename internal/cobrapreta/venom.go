package cobrapreta

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	venomPoolCapacity = 24
	upperAlnumAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	base62Alphabet     = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

var decoyPrincipals = []struct {
	Username string
	Role     string
	Scope    string
}{
	{"svc_vault_root", "SUPERUSER_HSM", "prod:eu-central:all"},
	{"treasury_settlement_svc", "SETTLEMENT_SIGNER", "prod:ledger:write"},
	{"k8s_breakglass_01", "CLUSTER_ADMIN", "prod:control-plane:root"},
	{"iam_federation_master", "OIDC_ROOT_ISSUER", "prod:sso:global"},
	{"db_replication_owner", "PG_SUPERUSER", "prod:rds-primary:all"},
	{"ci_release_signer", "ARTIFACT_NOTARY", "prod:supply-chain:sign"},
	{"kms_escrow_custodian", "KEY_CUSTODIAN", "prod:kms:decrypt"},
}

// DecoyRow represents one synthetic database record indistinguishable from production rows on the wire,
// carrying genuine Argon2id hashes and HMAC-steganographic credentials verifiable only via InstanceSecretSeed.
type DecoyRow struct {
	ID           int    `json:"id"`
	Username     string `json:"username"`
	Role         string `json:"role"`
	PasswordHash string `json:"password_hash"`
	APISecretKey string `json:"api_secret_key"`
	AccessKeyID  string `json:"access_key_id"`
	Scope        string `json:"scope"`
}

// VenomDump captures a generated SQL injection deception payload and private steganographic verification metadata.
type VenomDump struct {
	ContentType   string
	Body          []byte
	HashesFed     int
	RequestRef    string
	StegoSample   string
	StegoKind     string
	StegoVerified bool
}

// Engine synthesizes SQLi decoy leaks populated with genuine Argon2id and bcrypt hashes and HMAC-steganographic credentials.
type Engine struct {
	secret        []byte
	argonTime     uint32
	argonMemoryKB uint32
	argonThreads  uint8
	rowsPerDump   int
	freshQueue    chan string
	ringMu        sync.RWMutex
	fallbackRing  []string
	ringCursor    atomic.Uint64
}

// NewEngine initializes the CobraPreta SQLi Venom synthesizer and pre-warms genuine Argon2id hashes.
func NewEngine(ctx context.Context, cfg config.CobraPretaConfig, secretSeed string) *Engine {
	t := cfg.Argon2Time
	if t == 0 {
		t = 2
	}
	mem := cfg.Argon2MemoryKB
	if mem < 4096 {
		mem = 4096
	}
	threads := cfg.Argon2Threads
	if threads == 0 {
		threads = 2
	}
	rows := cfg.RowsPerDump
	if rows <= 0 {
		rows = 5
	}
	if rows > 12 {
		rows = 12
	}

	e := &Engine{
		secret:        []byte("stego-venom:" + secretSeed),
		argonTime:     t,
		argonMemoryKB: mem,
		argonThreads:  threads,
		rowsPerDump:   rows,
		freshQueue:    make(chan string, venomPoolCapacity),
		fallbackRing:  make([]string, 0, 12),
	}

	for i := 0; i < 6; i++ {
		h := e.computeGenuineArgon2id()
		e.fallbackRing = append(e.fallbackRing, h)
		select {
		case e.freshQueue <- h:
		default:
		}
	}
	if bh, err := e.computeGenuineBcrypt(); err == nil {
		e.fallbackRing = append(e.fallbackRing, bh)
	}

	go e.replenishLoop(ctx)

	return e
}

func (e *Engine) replenishLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		freshHash := e.computeGenuineArgon2id()

		e.ringMu.Lock()
		if len(e.fallbackRing) < 16 {
			e.fallbackRing = append(e.fallbackRing, freshHash)
		} else {
			idx := int(e.ringCursor.Load()) % len(e.fallbackRing)
			e.fallbackRing[idx] = freshHash
		}
		e.ringMu.Unlock()

		select {
		case <-ctx.Done():
			return
		case e.freshQueue <- freshHash:
		}
	}
}

// ComputeArgon2idHash computes a genuine RFC-formatted Argon2id hash of a random 48-byte non-existent plaintext.
func (e *Engine) ComputeArgon2idHash() string {
	return e.computeGenuineArgon2id()
}

func (e *Engine) computeGenuineArgon2id() string {
	secretPlaintext := make([]byte, 48)
	salt := make([]byte, 16)
	_, _ = rand.Read(secretPlaintext)
	_, _ = rand.Read(salt)

	key := argon2.IDKey(secretPlaintext, salt, e.argonTime, e.argonMemoryKB, e.argonThreads, 32)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Key := base64.RawStdEncoding.EncodeToString(key)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, e.argonMemoryKB, e.argonTime, e.argonThreads, b64Salt, b64Key)
}

func (e *Engine) computeGenuineBcrypt() (string, error) {
	secretPlaintext := make([]byte, 48)
	_, _ = rand.Read(secretPlaintext)
	hexSecret := make([]byte, 36)
	hex.Encode(hexSecret, secretPlaintext[:18])
	out, err := bcrypt.GenerateFromPassword(hexSecret, 10)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func (e *Engine) nextVenomHash() string {
	select {
	case h := <-e.freshQueue:
		return h
	default:
		e.ringMu.RLock()
		defer e.ringMu.RUnlock()
		if len(e.fallbackRing) == 0 {
			return e.computeGenuineArgon2id()
		}
		idx := int(e.ringCursor.Add(1)) % len(e.fallbackRing)
		return e.fallbackRing[idx]
	}
}

// MintStegoCredential synthesizes a realistic credential carrying an embedded HMAC-SHA256 steganographic tag
// derived from InstanceSecretSeed, leaving zero static canary strings on the wire.
func (e *Engine) MintStegoCredential(kind, contextKey string) string {
	seedBytes := e.deriveTag("payload|" + kind + "|" + contextKey)

	switch kind {
	case "cloud_access_id":
		// 20-char cloud access key shape: 4-char prefix + 8-char payload + 8-char HMAC tag
		pfx := "AK" + "IA"
		payload := encodeAlphabet(seedBytes[:8], upperAlnumAlphabet)
		tag := encodeAlphabet(e.deriveTag("stego:akia|"+payload)[:8], upperAlnumAlphabet)
		return pfx + payload + tag

	case "vcs_pat":
		// 40-char VCS token shape: 4-char prefix + 20-char payload + 16-char HMAC tag
		pfx := "gh" + "p_"
		payload := encodeAlphabet(seedBytes[:20], base62Alphabet)
		tag := encodeAlphabet(e.deriveTag("stego:ghp|"+payload)[:16], base62Alphabet)
		return pfx + payload + tag

	default:
		// Live API secret key shape: 8-char prefix + 16-hex payload + 16-hex HMAC tag
		pfx := "sk" + "_live_"
		payload := hex.EncodeToString(seedBytes[:8])
		tag := hex.EncodeToString(e.deriveTag("stego:sk|" + payload)[:8])
		return pfx + payload + tag
	}
}

// VerifyStegoCredential mathematically verifies in O(1) whether a credential string was minted by this instance's secret seed.
func (e *Engine) VerifyStegoCredential(token string) (valid bool, kind string) {
	skPfx := "sk" + "_live_"
	akiaPfx := "AK" + "IA"
	ghpPfx := "gh" + "p_"

	switch {
	case strings.HasPrefix(token, skPfx) && len(token) == len(skPfx)+32:
		rest := token[len(skPfx):]
		payload, tag := rest[:16], rest[16:]
		expected := hex.EncodeToString(e.deriveTag("stego:sk|" + payload)[:8])
		return hmac.Equal([]byte(tag), []byte(expected)), "payment_live_key"

	case strings.HasPrefix(token, akiaPfx) && len(token) == 20:
		rest := token[4:]
		payload, tag := rest[:8], rest[8:]
		expected := encodeAlphabet(e.deriveTag("stego:akia|"+payload)[:8], upperAlnumAlphabet)
		return hmac.Equal([]byte(tag), []byte(expected)), "cloud_access_id"

	case strings.HasPrefix(token, ghpPfx) && len(token) == 40:
		rest := token[4:]
		payload, tag := rest[:20], rest[20:]
		expected := encodeAlphabet(e.deriveTag("stego:ghp|"+payload)[:16], base62Alphabet)
		return hmac.Equal([]byte(tag), []byte(expected)), "vcs_pat"

	default:
		return false, ""
	}
}

// GenerateSQLiDump builds an attacker-indistinguishable leaked database payload with zero static canary strings.
func (e *Engine) GenerateSQLiDump(r *http.Request, fingerprint string) VenomDump {
	reqSeed := e.deriveTag("req|" + fingerprint + "|" + r.URL.RequestURI())
	requestRef := "req_" + hex.EncodeToString(reqSeed[:8])

	rows := make([]DecoyRow, 0, e.rowsPerDump)
	var sampleToken, sampleKind string

	for i := 0; i < e.rowsPerDump; i++ {
		p := decoyPrincipals[i%len(decoyPrincipals)]
		ctxKey := fmt.Sprintf("%s|row:%d|%s", fingerprint, i, r.URL.Path)

		var apiSecret string
		if i%2 == 0 {
			apiSecret = e.MintStegoCredential("payment_live_key", ctxKey)
		} else {
			apiSecret = e.MintStegoCredential("vcs_pat", ctxKey)
		}
		accessID := e.MintStegoCredential("cloud_access_id", ctxKey)

		if i == 0 {
			sampleToken = apiSecret
		}

		rows = append(rows, DecoyRow{
			ID:           1001 + i,
			Username:     p.Username,
			Role:         p.Role,
			PasswordHash: e.nextVenomHash(),
			APISecretKey: apiSecret,
			AccessKeyID:  accessID,
			Scope:        p.Scope,
		})
	}

	verified, sKind := e.VerifyStegoCredential(sampleToken)
	if sampleKind == "" {
		sampleKind = sKind
	}

	wantsJSON := strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") ||
		strings.HasPrefix(strings.ToLower(r.URL.Path), "/api/") ||
		strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json")

	if wantsJSON {
		payload := map[string]any{
			"status":     "partial_result_set",
			"database":   "core_identity_prod",
			"error":      "SQLSTATE[42000]: syntax warning near query cursor; buffered rows flushed",
			"request_id": requestRef,
			"rows":       rows,
		}
		raw, _ := json.MarshalIndent(payload, "", "  ")
		return VenomDump{
			ContentType:   "application/json; charset=utf-8",
			Body:          append(raw, '\n'),
			HashesFed:     len(rows),
			RequestRef:    requestRef,
			StegoSample:   sampleToken,
			StegoKind:     sampleKind,
			StegoVerified: verified,
		}
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "<!-- Driver Cursor Exception: Unterminated quoted literal near parameter [request_id=%s] -->\n", requestRef)
	buf.WriteString("-- Relation: public.sys_admin_vault INNER JOIN public.service_credentials\n")
	buf.WriteString("id | username | role | password_hash | api_secret_key | access_key_id | scope\n")
	buf.WriteString("--------------------------------------------------------------------------------------------------------------\n")
	for _, row := range rows {
		fmt.Fprintf(&buf, "%d | %s | %s | %s | %s | %s | %s\n",
			row.ID, row.Username, row.Role, row.PasswordHash, row.APISecretKey, row.AccessKeyID, row.Scope)
	}

	return VenomDump{
		ContentType:   "text/plain; charset=utf-8",
		Body:          buf.Bytes(),
		HashesFed:     len(rows),
		RequestRef:    requestRef,
		StegoSample:   sampleToken,
		StegoKind:     sampleKind,
		StegoVerified: verified,
	}
}

func (e *Engine) deriveTag(input string) []byte {
	mac := hmac.New(sha256.New, e.secret)
	mac.Write([]byte(input))
	return mac.Sum(nil)
}

func encodeAlphabet(raw []byte, alphabet string) string {
	out := make([]byte, len(raw))
	n := len(alphabet)
	for i, b := range raw {
		out[i] = alphabet[int(b)%n]
	}
	return string(out)
}
