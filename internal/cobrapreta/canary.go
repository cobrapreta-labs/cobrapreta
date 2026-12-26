package cobrapreta

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

// CanaryWatcher deploys decoy honeyfiles and watches for unauthorized modification, deletion, or ransomware encryption.
type CanaryWatcher struct {
	enabled          bool
	dir              string
	pollInterval     time.Duration
	webhookURL       string
	lockdownOnCanary bool
	hub              *telemetry.Hub
	httpClient       *http.Client
	secret           []byte

	mu            sync.Mutex
	expectedFiles map[string]string // filename -> hex(sha256)
	alertedStates map[string]string // filename -> last alerted state signature
}

// NewCanaryWatcher creates an anti-ransomware honeyfile monitor.
func NewCanaryWatcher(cfg config.CobraPretaConfig, secretSeed string, hub *telemetry.Hub) *CanaryWatcher {
	pollMS := cfg.CanaryPollMS
	if pollMS <= 0 {
		pollMS = 1500
	}
	return &CanaryWatcher{
		enabled:          cfg.CanaryEnabled,
		dir:              cfg.CanaryDir,
		pollInterval:     time.Duration(pollMS) * time.Millisecond,
		webhookURL:       cfg.CanaryWebhookURL,
		lockdownOnCanary: cfg.LockdownOnCanary,
		hub:              hub,
		httpClient:       &http.Client{Timeout: 4 * time.Second},
		secret:           []byte("canary-watcher:" + secretSeed),
		expectedFiles:    make(map[string]string),
		alertedStates:    make(map[string]string),
	}
}

// Deploy plants decoy canary files in the configured trap directory and records their cryptographic baselines.
func (cw *CanaryWatcher) SetDialContext(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	if dialFn == nil {
		return
	}
	cw.httpClient.Transport = &http.Transport{
		DialContext:     dialFn,
		MaxIdleConns:    4,
		IdleConnTimeout: 30 * time.Second,
	}
}

func (cw *CanaryWatcher) Deploy() error {
	if !cw.enabled || cw.dir == "" {
		return nil
	}
	if err := os.MkdirAll(cw.dir, 0o700); err != nil {
		return fmt.Errorf("create canary dir: %w", err)
	}

	tag := cw.tagHex("canary-deployment")
	decoys := map[string]string{
		"00_master_vault_recovery.kdbx.bak": fmt.Sprintf(
			"KDBX4-ESCROW-ARCHIVE\nCanary-ID: CP-STP-FILE-%s\nMaster-Shard: %s\n",
			tag[:12], cw.tagHex("kdbx-shard"),
		),
		"stp_settlement_signing_keys.json": fmt.Sprintf(
			"{\n  \"environment\": \"production-decoy\",\n  \"canary_id\": \"CP-STP-JSON-%s\",\n  \"signing_token\": \"cp_tk_canary_%s\"\n}\n",
			tag[12:24], cw.tagHex("signing-key")[:24],
		),
		"root_ca_escrow_bundle.pem.bak": fmt.Sprintf(
			"-----BEGIN ENCRYPTED PRIVATE KEY-----\n%s\n%s\n-----END ENCRYPTED PRIVATE KEY-----\n",
			cw.tagHex("pem-line-1"), cw.tagHex("pem-line-2"),
		),
	}

	cw.mu.Lock()
	defer cw.mu.Unlock()

	for name, content := range decoys {
		fullPath := filepath.Join(cw.dir, name)
		data := []byte(content)
		if err := os.WriteFile(fullPath, data, 0o600); err != nil {
			return fmt.Errorf("write canary file %s: %w", name, err)
		}
		sum := sha256.Sum256(data)
		cw.expectedFiles[name] = hex.EncodeToString(sum[:])
	}
	return nil
}

// Start launches the background integrity check loop until ctx is cancelled.
func (cw *CanaryWatcher) Start(ctx context.Context) {
	if !cw.enabled || cw.dir == "" {
		return
	}
	ticker := time.NewTicker(cw.pollInterval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cw.CheckOnce()
			}
		}
	}()
}

// CheckOnce performs an immediate integrity verification pass across all deployed honeyfiles and directory entries.
func (cw *CanaryWatcher) CheckOnce() int {
	if !cw.enabled || cw.dir == "" {
		return 0
	}

	cw.mu.Lock()
	expectedCopy := make(map[string]string, len(cw.expectedFiles))
	for k, v := range cw.expectedFiles {
		expectedCopy[k] = v
	}
	cw.mu.Unlock()

	if len(expectedCopy) == 0 {
		return 0
	}

	alertsFired := 0

	// 1. Verify each deployed decoy file still exists and matches its exact SHA-256 baseline.
	for name, expectedHash := range expectedCopy {
		fullPath := filepath.Join(cw.dir, name)
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			if cw.shouldAlert(name, "missing_or_unreadable") {
				cw.fireTripwire(name, "Canary file deleted, renamed, or locked by unauthorized process")
				alertsFired++
			}
			continue
		}
		sum := sha256.Sum256(raw)
		actualHash := hex.EncodeToString(sum[:])
		if actualHash != expectedHash {
			if cw.shouldAlert(name, "modified:"+actualHash) {
				cw.fireTripwire(name, "Canary file modified or encrypted (SHA-256 integrity mismatch)")
				alertsFired++
			}
		}
	}

	// 2. Detect unexpected new files dropped in the trap directory (such as ransom notes or .encrypted copies).
	entries, err := os.ReadDir(cw.dir)
	if err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if _, ok := expectedCopy[name]; !ok {
				if cw.shouldAlert(name, "unexpected_file") {
					cw.fireTripwire(name, "Unexpected file created inside Canary trap directory")
					alertsFired++
				}
			}
		}
	}

	return alertsFired
}

func (cw *CanaryWatcher) shouldAlert(fileName, stateSig string) bool {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if cw.alertedStates[fileName] == stateSig {
		return false
	}
	cw.alertedStates[fileName] = stateSig
	return true
}

func (cw *CanaryWatcher) fireTripwire(fileName, reason string) {
	cleanFile := filepath.Base(fileName)
	if cw.hub != nil {
		cw.hub.RecordCanaryAlert(cw.lockdownOnCanary)
		cw.hub.Publish(telemetry.Event{
			Type:     telemetry.EventCanaryTripwire,
			Module:   "cobrapreta_canary",
			Severity: "critical",
			Path:     cleanFile,
			Vector:   "ransomware_or_tamper",
			Detail:   reason,
		})
	}

	if cw.webhookURL != "" {
		payload := map[string]any{
			"engine":           "CobraPreta",
			"module":           "cobrapreta_canary_watcher",
			"severity":         "CRITICAL",
			"canary_file":      cleanFile,
			"reason":           reason,
			"lockdown_engaged": cw.lockdownOnCanary,
			"timestamp_utc":    time.Now().UTC().Format(time.RFC3339),
		}
		go cw.postWebhook(payload)
	}
}

func (cw *CanaryWatcher) postWebhook(payload map[string]any) {
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, cw.webhookURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "CobraPreta-CanaryWatcher/1.0")
	resp, err := cw.httpClient.Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

func (cw *CanaryWatcher) tagHex(label string) string {
	mac := hmac.New(sha256.New, cw.secret)
	mac.Write([]byte(label))
	return hex.EncodeToString(mac.Sum(nil))
}
