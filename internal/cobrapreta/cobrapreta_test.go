package cobrapreta

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

func TestSteganographicSQLiArgon2idVenomZeroStaticLeak(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	engine := NewEngine(ctx, config.CobraPretaConfig{
		Argon2Time:     1,
		Argon2MemoryKB: 8192,
		Argon2Threads:  1,
		RowsPerDump:    4,
	}, "instance-256bit-secret-seed-alpha")

	otherEngine := NewEngine(ctx, config.CobraPretaConfig{
		Argon2Time:     1,
		Argon2MemoryKB: 8192,
		Argon2Threads:  1,
		RowsPerDump:    2,
	}, "different-instance-secret-seed-beta")

	reqJSON := httptest.NewRequest(http.MethodGet, "http://example.invalid/api/users?id=1%27%20UNION%20SELECT%201--", nil)
	reqJSON.Header.Set("Accept", "application/json")
	dump := engine.GenerateSQLiDump(reqJSON, "fp_attacker01")

	if dump.HashesFed != 4 {
		t.Fatalf("expected 4 decoy hashes fed, got %d", dump.HashesFed)
	}
	if !dump.StegoVerified || dump.StegoSample == "" {
		t.Fatalf("expected HMAC steganographic token verified, got %+v", dump)
	}

	// Kerckhoffs Stealth Audit: ZERO static canary/product identifiers allowed anywhere on the wire!
	lowerBody := strings.ToLower(string(dump.Body))
	for _, banned := range []string{"cp-stp", "canary", "cobrapreta", "decoy", "__cp_"} {
		if strings.Contains(lowerBody, banned) {
			t.Fatalf("Kerckhoffs violation: banned static marker %q leaked in SQLi response:\n%s", banned, string(dump.Body))
		}
	}

	var parsed struct {
		Rows []DecoyRow `json:"rows"`
	}
	if err := json.Unmarshal(dump.Body, &parsed); err != nil {
		t.Fatalf("unmarshal venom JSON: %v", err)
	}
	if len(parsed.Rows) != 4 {
		t.Fatalf("expected 4 rows, got %d", len(parsed.Rows))
	}

	argonCount := 0
	for _, r := range parsed.Rows {
		if strings.HasPrefix(r.PasswordHash, "$argon2id$v=19$m=8192,t=1,p=1$") {
			argonCount++
		} else if !strings.HasPrefix(r.PasswordHash, "$2a$") {
			t.Fatalf("unexpected hash format %q", r.PasswordHash)
		}
		if ok, _ := engine.VerifyStegoCredential(r.APISecretKey); !ok {
			t.Fatalf("expected APISecretKey %q to verify under instance seed", r.APISecretKey)
		}
		if ok, _ := engine.VerifyStegoCredential(r.AccessKeyID); !ok {
			t.Fatalf("expected AccessKeyID %q to verify under instance seed", r.AccessKeyID)
		}
		if ok, _ := otherEngine.VerifyStegoCredential(r.APISecretKey); ok {
			t.Fatal("stego credential must NOT verify under a different instance seed")
		}
	}
	if argonCount == 0 {
		t.Fatal("expected genuine Argon2id hashes in venom output")
	}

	reqWeb := httptest.NewRequest(http.MethodGet, "http://example.invalid/products?id=1%27%20OR%201=1--", nil)
	webDump := engine.GenerateSQLiDump(reqWeb, "fp_attacker01")
	if !strings.Contains(string(webDump.Body), "sys_admin_vault") || !strings.Contains(string(webDump.Body), "$argon2id$") {
		t.Fatalf("expected SQL table dump with Argon2id hashes, got:\n%s", string(webDump.Body))
	}
	for _, banned := range []string{"cp-stp", "canary", "cobrapreta", "decoy"} {
		if strings.Contains(strings.ToLower(string(webDump.Body)), banned) {
			t.Fatalf("Kerckhoffs violation in SQL text dump: found %q", banned)
		}
	}
}

func TestCanaryWatcherTamperAlertAndLockdown(t *testing.T) {
	var webhookHits atomic.Int32
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	canaryDir := filepath.Join(t.TempDir(), "canary_trap")
	hub := telemetry.NewHub(50, telemetry.BrainProceduralNative)

	watcher := NewCanaryWatcher(config.CobraPretaConfig{
		CanaryEnabled:    true,
		CanaryDir:        canaryDir,
		CanaryPollMS:     50,
		CanaryWebhookURL: webhookSrv.URL,
		LockdownOnCanary: true,
	}, "canary-test-seed", hub)

	if err := watcher.Deploy(); err != nil {
		t.Fatalf("Deploy failed: %v", err)
	}

	if alerts := watcher.CheckOnce(); alerts != 0 {
		t.Fatalf("expected 0 alerts before tamper, got %d", alerts)
	}

	target := filepath.Join(canaryDir, "00_master_vault_recovery.kdbx.bak")
	if err := os.WriteFile(target, []byte("ENCRYPTED-BY-RANSOMWARE-SIMULATION"), 0o600); err != nil {
		t.Fatalf("tamper file: %v", err)
	}

	if alerts := watcher.CheckOnce(); alerts != 1 {
		t.Fatalf("expected 1 critical canary alert, got %d", alerts)
	}
	if !hub.IsLockdown() {
		t.Fatal("expected hub lockdown mode to engage on canary tripwire")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && webhookHits.Load() == 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if webhookHits.Load() == 0 {
		t.Fatal("expected canary webhook POST notification")
	}
}
