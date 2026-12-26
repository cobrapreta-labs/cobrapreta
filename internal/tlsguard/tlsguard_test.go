package tlsguard_test

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
	"github.com/cobrapreta-labs/cobrapreta/internal/tlsguard"
)

func TestEphemeralTLSListenerAndClientHelloSpoofDetection(t *testing.T) {
	cert, err := tlsguard.GenerateEphemeralSelfSignedCert()
	if err != nil {
		t.Fatalf("GenerateEphemeralSelfSignedCert failed: %v", err)
	}

	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	tlsLn := tlsguard.NewTLSListener(baseLn, cert)
	defer tlsLn.Close()

	tracker := pheromone.NewTracker(config.Default().Pheromone, "tls-guard-seed-v5", false)

	srv := &http.Server{
		ConnContext:       tlsguard.ConnContext,
		ReadHeaderTimeout: 3 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dec := tracker.Evaluate(r)
			if dec.Trapped {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("TRAPPED:" + string(dec.Vector)))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("CLEAN_UPSTREAM"))
		}),
	}
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()

	addr := "https://" + baseLn.Addr().String() + "/api/status"

	// 1. Raw TLS bot spoofing Chrome/126 User-Agent WITHOUT browser "h2" ALPN -> caught by ClientHello inspection!
	spoofTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"}, // Missing browser "h2" ALPN!
			CipherSuites:       []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		},
	}
	spoofClient := &http.Client{Transport: spoofTransport, Timeout: 3 * time.Second}
	spoofReq, _ := http.NewRequest(http.MethodGet, addr, nil)
	spoofReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36")

	spoofResp, err := spoofClient.Do(spoofReq)
	if err != nil {
		t.Fatalf("spoof TLS request failed: %v", err)
	}
	spoofBody, _ := io.ReadAll(spoofResp.Body)
	_ = spoofResp.Body.Close()
	if string(spoofBody) != "TRAPPED:browser_tls_spoof" {
		t.Fatalf("expected spoofed Chrome UA without h2 ALPN caught as browser_tls_spoof, got %q", string(spoofBody))
	}

	// 2. Genuine browser-like TLS handshake advertising ALPN ["h2", "http/1.1"] + standard cipher suites & curves passes cleanly
	freshTracker := pheromone.NewTracker(config.Default().Pheromone, "tls-guard-clean-v5", false)
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dec := freshTracker.Evaluate(r)
		if dec.Trapped {
			_, _ = w.Write([]byte("TRAPPED:" + string(dec.Vector)))
			return
		}
		_, _ = w.Write([]byte("CLEAN_UPSTREAM"))
	})

	browserTransport := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	}
	browserClient := &http.Client{Transport: browserTransport, Timeout: 3 * time.Second}
	browserReq, _ := http.NewRequest(http.MethodGet, addr, nil)
	browserReq.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36")
	browserResp, err := browserClient.Do(browserReq)
	if err != nil {
		t.Fatalf("browser TLS request failed: %v", err)
	}
	browserBody, _ := io.ReadAll(browserResp.Body)
	_ = browserResp.Body.Close()
	if string(browserBody) != "CLEAN_UPSTREAM" {
		t.Fatalf("expected browser-grade TLS handshake to pass cleanly, got %q", string(browserBody))
	}
}
