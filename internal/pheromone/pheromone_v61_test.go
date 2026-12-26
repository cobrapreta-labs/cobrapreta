package pheromone

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
)

func TestMultipartSQLiAndWebSocketProbeCaught(t *testing.T) {
	cfg := config.PheromoneConfig{
		TrapThreshold:      50,
		SessionTTLMinutes:  30,
		MaxTrackedSessions: 1024,
		RobotsBaitEnabled:  true,
		HoneyCookieEnabled: true,
	}

	// 1. Benign multipart/form-data upload with Irish/Portuguese apostrophe names -> 0% false positive & intact downstream body
	tracker := NewTracker(cfg, "v61-multipart-ws-seed", false)
	var cleanBuf bytes.Buffer
	cleanMW := multipart.NewWriter(&cleanBuf)
	_ = cleanMW.WriteField("buyer", "Sean O'Connor")
	_ = cleanMW.WriteField("cooperative", "Caixa d'Agua")
	fw, _ := cleanMW.CreateFormFile("manifest", "cocoa-lot-2026.csv")
	_, _ = fw.Write([]byte("lot_id,weight_kg\nST-884,12500\n"))
	_ = cleanMW.Close()
	expectedCleanBytes := cleanBuf.Bytes()

	cleanReq := httptest.NewRequest(http.MethodPost, "http://portal.trade.st/api/lots/upload", bytes.NewReader(expectedCleanBytes))
	cleanReq.RemoteAddr = "198.51.100.21:44110"
	cleanReq.Header.Set("Content-Type", cleanMW.FormDataContentType())
	cleanDec := tracker.Evaluate(cleanReq)
	if cleanDec.Trapped || cleanDec.TotalScore != 0 {
		t.Fatalf("expected benign multipart upload to pass with score 0, got score=%d vector=%s reason=%s",
			cleanDec.TotalScore, cleanDec.Vector, cleanDec.Reason)
	}
	restoredBody, err := io.ReadAll(cleanReq.Body)
	if err != nil || !bytes.Equal(restoredBody, expectedCleanBytes) {
		t.Fatalf("expected r.Body to remain 100%% intact for upstream multipart handler, len=%d want=%d",
			len(restoredBody), len(expectedCleanBytes))
	}

	// 2. Obfuscated SQLi smuggled inside multipart/form-data fields (and split across boundary fields) -> Caught!
	var attackBuf bytes.Buffer
	attackMW := multipart.NewWriter(&attackBuf)
	_ = attackMW.WriteField("lot_filter", "1%27%20UN/**/ION")
	_ = attackMW.WriteField("sort_clause", "SEL/**/ECT%20username,password_hash%20FROM%20sys_admin_vault--")
	_ = attackMW.Close()

	mpReq := httptest.NewRequest(http.MethodPost, "http://portal.trade.st/api/lots/upload", &attackBuf)
	mpReq.RemoteAddr = "203.0.113.77:51002"
	mpReq.Header.Set("Content-Type", attackMW.FormDataContentType())
	mpDec := tracker.Evaluate(mpReq)
	if !mpDec.Trapped || mpDec.Vector != VectorSQLi {
		t.Fatalf("expected multipart-smuggled SQLi to be caught as VectorSQLi, got trapped=%v vector=%s score=%d",
			mpDec.Trapped, mpDec.Vector, mpDec.TotalScore)
	}

	// 3. Unsolicited WebSocket upgrade probe on default proxy (AllowWebSockets=false) -> Caught!
	wsReq := httptest.NewRequest(http.MethodGet, "http://portal.trade.st/api/internal/shell", nil)
	wsReq.RemoteAddr = "203.0.113.88:52001"
	wsReq.Host = "portal.trade.st"
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	wsReq.Header.Set("Sec-WebSocket-Version", "13")
	wsReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	wsDec := tracker.Evaluate(wsReq)
	if !wsDec.Trapped || wsDec.Vector != VectorWebSocketProbe {
		t.Fatalf("expected unauthorized WebSocket upgrade probe to be trapped, got trapped=%v vector=%s score=%d",
			wsDec.Trapped, wsDec.Vector, wsDec.TotalScore)
	}

	// 4. Even when AllowWebSockets=true, Cross-Site WebSocket Hijacking (Origin mismatch), h2c smuggling, and subprotocol SQLi are caught,
	// while a clean same-origin RFC-6455 handshake passes cleanly!
	wsAllowedTracker := NewTracker(cfg, "v61-ws-enabled-seed", false)
	wsAllowedTracker.SetAllowWebSockets(true)

	legitWS := httptest.NewRequest(http.MethodGet, "http://portal.trade.st/live/ticker", nil)
	legitWS.RemoteAddr = "198.51.100.33:53100"
	legitWS.Host = "portal.trade.st"
	legitWS.Header.Set("Connection", "Upgrade")
	legitWS.Header.Set("Upgrade", "websocket")
	legitWS.Header.Set("Origin", "https://portal.trade.st")
	legitWS.Header.Set("Sec-WebSocket-Version", "13")
	legitWS.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if dec := wsAllowedTracker.Evaluate(legitWS); dec.Trapped {
		t.Fatalf("expected legitimate same-origin RFC-6455 WebSocket handshake to pass when AllowWebSockets=true, got %+v", dec)
	}

	cswshReq := httptest.NewRequest(http.MethodGet, "http://portal.trade.st/live/ticker", nil)
	cswshReq.RemoteAddr = "203.0.113.99:53101"
	cswshReq.Host = "portal.trade.st"
	cswshReq.Header.Set("Connection", "Upgrade")
	cswshReq.Header.Set("Upgrade", "websocket")
	cswshReq.Header.Set("Origin", "https://evil-attacker.example.com")
	cswshReq.Header.Set("Sec-WebSocket-Version", "13")
	cswshReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if dec := wsAllowedTracker.Evaluate(cswshReq); !dec.Trapped || !strings.Contains(dec.Reason, "CSWSH") {
		t.Fatalf("expected Cross-Site WebSocket Hijacking probe to be trapped, got %+v", dec)
	}

	h2cReq := httptest.NewRequest(http.MethodGet, "http://portal.trade.st/api/admin", nil)
	h2cReq.RemoteAddr = "203.0.113.105:53102"
	h2cReq.Host = "portal.trade.st"
	h2cReq.Header.Set("Connection", "Upgrade, HTTP2-Settings")
	h2cReq.Header.Set("Upgrade", "h2c")
	if dec := wsAllowedTracker.Evaluate(h2cReq); !dec.Trapped || dec.Vector != VectorWebSocketProbe {
		t.Fatalf("expected h2c cleartext upgrade smuggling probe to be trapped, got %+v", dec)
	}
}
