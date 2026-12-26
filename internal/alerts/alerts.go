package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

// Dispatcher is a bounded, non-blocking async enterprise SIEM and SOC webhook worker
// supporting Slack/Webhook JSON and CEF (Common Event Format) for Wazuh, Splunk, and Sentinel.
type Dispatcher struct {
	enabled     bool
	webhookURL  string
	format      string
	minSeverity string
	queue       chan telemetry.Event
	client      *http.Client
	hub         *telemetry.Hub
	dispatched  atomic.Uint64
	dropped     atomic.Uint64
}

// NewDispatcher constructs a secret-hygienic async SIEM alert dispatcher.
func NewDispatcher(cfg config.AlertsConfig, hub *telemetry.Hub) *Dispatcher {
	qSize := cfg.QueueSize
	if qSize <= 0 {
		qSize = 256
	}
	fmtMode := strings.ToLower(strings.TrimSpace(cfg.Format))
	if fmtMode == "" {
		fmtMode = "json"
	}
	minSev := strings.ToLower(strings.TrimSpace(cfg.MinSeverity))
	if minSev == "" {
		minSev = "critical"
	}
	urlStr := strings.TrimSpace(cfg.WebhookURL)
	return &Dispatcher{
		enabled:     cfg.Enabled && urlStr != "",
		webhookURL:  urlStr,
		format:      fmtMode,
		minSeverity: minSev,
		queue:       make(chan telemetry.Event, qSize),
		client:      &http.Client{Timeout: 3 * time.Second},
		hub:         hub,
	}
}

// Start launches the background non-blocking webhook worker until ctx is cancelled.
func (d *Dispatcher) Start(ctx context.Context) {
	if !d.enabled {
		return
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-d.queue:
				d.deliver(ctx, ev)
			}
		}
	}()
}

// Enqueue filters by severity and schedules ev for async SIEM dispatch without ever blocking request goroutines.
func (d *Dispatcher) Enqueue(ev telemetry.Event) {
	if !d.enabled || !d.matchesSeverity(ev.Severity) {
		return
	}
	select {
	case d.queue <- ev:
	default:
		d.dropped.Add(1)
	}
}

// DispatchedCount returns the total number of alerts successfully delivered to the configured SIEM endpoint.
func (d *Dispatcher) DispatchedCount() uint64 {
	return d.dispatched.Load()
}

// SetDialContext overrides the outbound TCP dialer used for SIEM webhook delivery.
func (d *Dispatcher) SetDialContext(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	if dialFn == nil {
		return
	}
	d.client.Transport = &http.Transport{
		DialContext:     dialFn,
		MaxIdleConns:    8,
		IdleConnTimeout: 30 * time.Second,
	}
}

func (d *Dispatcher) matchesSeverity(sev string) bool {
	s := strings.ToLower(strings.TrimSpace(sev))
	if s == "critical" {
		return true
	}
	if d.minSeverity == "warn" && s == "warn" {
		return true
	}
	if d.minSeverity == "info" && (s == "warn" || s == "info") {
		return true
	}
	return false
}

// MaskSyntheticBait masks synthetic decoy credentials (e.g. sk_live_7473********c8e8) so SIEM logs and SOC consoles
// never confuse fake steganographic bait tokens with real production secrets.
func MaskSyntheticBait(tok string) string {
	trimmed := strings.TrimSpace(tok)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) <= 14 {
		return trimmed[:4] + "********"
	}
	return trimmed[:12] + "********" + trimmed[len(trimmed)-4:]
}

// SanitizeEventTarget removes local container filesystem directories from Canary events and truncates excessive wire URIs.
func SanitizeEventTarget(module, rawPath string) string {
	if module == "cobrapreta_canary" {
		clean := strings.ReplaceAll(rawPath, "\\", "/")
		return filepath.Base(clean)
	}
	if len(rawPath) > 180 {
		return rawPath[:180] + "..."
	}
	return rawPath
}

// FormatPayload renders a secret-sanitized Slack/JSON or CEF (Common Event Format) payload for enterprise SIEMs.
func FormatPayload(format string, ev telemetry.Event) (contentType string, body []byte) {
	cleanTarget := SanitizeEventTarget(ev.Module, ev.Path)
	maskedBait := MaskSyntheticBait(ev.StegoSample)
	vector := ev.Vector
	if vector == "" {
		vector = string(ev.Type)
	}

	if strings.EqualFold(format, "cef") {
		sevNum := 7
		if strings.EqualFold(ev.Severity, "critical") {
			sevNum = 9
		}
		cefLine := fmt.Sprintf(
			"CEF:0|CobraPreta-Labs|CobraPreta|5.0|%s|%s|%d|src=%s requestMethod=%s request=%s cs1Label=Fingerprint cs1=%s cn1Label=Score cn1=%d cs2Label=SyntheticDecoyBait cs2=%s msg=%s\n",
			escapeCEFHeader(vector),
			escapeCEFHeader("Active Deception Interception ("+ev.Module+")"),
			sevNum,
			escapeCEFExt(ev.ClientIP),
			escapeCEFExt(ev.Method),
			escapeCEFExt(cleanTarget),
			escapeCEFExt(ev.Fingerprint),
			ev.Score,
			escapeCEFExt(maskedBait),
			escapeCEFExt(ev.Detail),
		)
		return "text/plain; charset=utf-8", []byte(cefLine)
	}

	summary := fmt.Sprintf("[CobraPreta %s] module=%s vector=%s ip=%s target=%s",
		strings.ToUpper(ev.Severity), ev.Module, vector, nonEmpty(ev.ClientIP, "local"), cleanTarget)

	doc := map[string]any{
		"text":                 summary,
		"engine":               "CobraPreta",
		"organization":         "CobraPreta-Labs",
		"severity":             strings.ToUpper(ev.Severity),
		"event_type":           ev.Type,
		"module":               ev.Module,
		"vector":               vector,
		"client_ip":            nonEmpty(ev.ClientIP, "local"),
		"fingerprint":          ev.Fingerprint,
		"method":               ev.Method,
		"target":               cleanTarget,
		"score":                ev.Score,
		"obfuscated":           ev.Obfuscated,
		"time_wasted_ms":       ev.TimeWastedMS,
		"synthetic_bait_token": maskedBait,
		"synthetic_decoy_only": true,
		"detail":               ev.Detail,
		"timestamp_utc":        ev.Timestamp.UTC().Format(time.RFC3339),
	}
	raw, _ := json.Marshal(doc)
	return "application/json; charset=utf-8", append(raw, '\n')
}

func (d *Dispatcher) deliver(parentCtx context.Context, ev telemetry.Event) {
	ct, payload := FormatPayload(d.format, ev)
	ctx, cancel := context.WithTimeout(parentCtx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.webhookURL, bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("User-Agent", "CobraPreta-SIEM/5.0")

	resp, err := d.client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		d.dispatched.Add(1)
		if d.hub != nil {
			d.hub.RecordSIEMAlertDispatched()
		}
	}
}

func escapeCEFHeader(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\n", " ", "\r", " ")
	return r.Replace(s)
}

func escapeCEFExt(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\n", " ", "\r", " ")
	return r.Replace(s)
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
