package alerts

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/cobrapreta"
	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

func TestSIEMWebhookJSONAndCEFSecretHygieneAndAGPLLicense(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Verify AGPL-3.0 LICENSE hygiene (official GNU AGPLv3 text, CobraPreta-Labs copyright, zero crypto/donation strings)
	licPath := filepath.Join("..", "..", "LICENSE")
	licRaw, err := os.ReadFile(licPath)
	if err != nil {
		t.Fatalf("read repository LICENSE: %v", err)
	}
	licText := string(licRaw)
	if !strings.Contains(licText, "GNU AFFERO GENERAL PUBLIC LICENSE") || !strings.Contains(licText, "Version 3, 19 November 2007") {
		t.Fatal("expected official GNU Affero General Public License v3.0 in LICENSE")
	}
	if !strings.Contains(licText, "2026 CobraPreta-Labs") {
		t.Fatal("expected 2026 CobraPreta-Labs copyright in LICENSE")
	}
	for _, forbidden := range []string{"bitcoin", "ethereum", "patreon", "ko-fi", "buymeacoffee", "donate"} {
		if strings.Contains(strings.ToLower(licText), forbidden) {
			t.Fatalf("forbidden donation/crypto term %q found in LICENSE", forbidden)
		}
	}

	// 2. Test SIEM JSON & CEF async webhook dispatch + synthetic bait masking + Canary path sanitization
	var mu sync.Mutex
	var received []string
	siemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer siemSrv.Close()

	realServerSecretSeed := "REAL_SERVER_INSTANCE_SECRET_NEVER_LEAK_998877"
	venom := cobrapreta.NewEngine(ctx, config.CobraPretaConfig{
		Argon2Time:     1,
		Argon2MemoryKB: 4096,
		Argon2Threads:  1,
		RowsPerDump:    2,
	}, realServerSecretSeed)
	fullStegoBait := venom.MintStegoCredential("payment_live_key", "siem-test")

	hub := telemetry.NewHub(32, telemetry.BrainProceduralNative)
	cefDisp := NewDispatcher(config.AlertsConfig{
		Enabled:     true,
		WebhookURL:  siemSrv.URL,
		Format:      "cef",
		MinSeverity: "critical",
		QueueSize:   32,
	}, hub)
	cefDisp.Start(ctx)

	jsonDisp := NewDispatcher(config.AlertsConfig{
		Enabled:     true,
		WebhookURL:  siemSrv.URL,
		Format:      "json",
		MinSeverity: "critical",
		QueueSize:   32,
	}, hub)
	jsonDisp.Start(ctx)

	ev := telemetry.Event{
		ID:            1,
		Timestamp:     time.Now().UTC(),
		Type:          telemetry.EventCanaryTripwire,
		Module:        "cobrapreta_canary",
		Severity:      "critical",
		ClientIP:      "203.0.113.77",
		Fingerprint:   "fp_12345678",
		Method:        "FS",
		Path:          "/tmp/canary_trap/00_master_vault_recovery.kdbx.bak",
		Vector:        "ransomware_or_tamper",
		Score:         100,
		StegoSample:   fullStegoBait,
		StegoVerified: true,
		Detail:        "Canary file modified (SHA-256 mismatch)",
	}

	cefDisp.Enqueue(ev)
	jsonDisp.Enqueue(ev)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) < 2 {
		t.Fatalf("expected 2 SIEM webhook deliveries (CEF + JSON), got %d", len(received))
	}

	combined := strings.Join(received, "\n")
	if !strings.Contains(combined, "CEF:0|CobraPreta-Labs|CobraPreta|5.0|") {
		t.Fatalf("expected valid CEF header in SIEM output:\n%s", combined)
	}
	if strings.Contains(combined, "/tmp/canary_trap") {
		t.Fatalf("container filesystem path /tmp/canary_trap leaked into SIEM payload:\n%s", combined)
	}
	if !strings.Contains(combined, "00_master_vault_recovery.kdbx.bak") {
		t.Fatalf("expected clean basename decoy filename in SIEM payload:\n%s", combined)
	}
	if strings.Contains(combined, fullStegoBait) {
		t.Fatalf("unmasked synthetic stego token should be masked in SIEM logs:\n%s", combined)
	}
	if strings.Contains(combined, realServerSecretSeed) {
		t.Fatalf("CRITICAL: server secret seed leaked into SIEM payload!")
	}
}
