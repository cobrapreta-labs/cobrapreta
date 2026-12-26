package pheromone

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
)

func TestSharedNATSingleBadSessionDoesNotTrapCleanColleague(t *testing.T) {
	tracker := NewTracker(config.Default().Pheromone, "cgnat-protection-seed-v7", false)
	sharedCorporateIP := "198.51.100.200"

	// 1. Misbehaving session #1 behind corporate NAT sends SQLi -> session #1 is trapped immediately!
	badReq := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/lots?id=1'%20OR%201=1--", nil)
	badReq.RemoteAddr = sharedCorporateIP + ":50101"
	badReq.Header.Set("User-Agent", "sqlmap/1.8")
	badDec := tracker.Evaluate(badReq)
	if !badDec.Trapped {
		t.Fatalf("expected offending session behind NAT to be trapped immediately, got %+v", badDec)
	}

	// Follow-up clean URL from THAT SAME bad session remains sticky-trapped!
	badFollowup := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/status", nil)
	badFollowup.RemoteAddr = sharedCorporateIP + ":50102"
	badFollowup.Header.Set("User-Agent", "sqlmap/1.8")
	if dec := tracker.Evaluate(badFollowup); !dec.Trapped {
		t.Fatalf("expected same offending session fingerprint to stay trapped, got %+v", dec)
	}

	// 2. Innocent colleague behind the EXACT SAME shared NAT IP (different browser UA/client-hints) is NOT trapped!
	colleagueReq := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/status?buyer=Sean+O%27Connor", nil)
	colleagueReq.RemoteAddr = sharedCorporateIP + ":50999"
	colleagueReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36")
	colleagueReq.Header.Set("Accept-Language", "pt-ST,pt;q=0.9,en;q=0.8")
	colleagueReq.Header.Set("Sec-Ch-Ua-Platform", "\"Windows\"")
	cleanDec := tracker.Evaluate(colleagueReq)
	if cleanDec.Trapped || cleanDec.TotalScore != 0 {
		t.Fatalf("CGNAT COLLATERAL DAMAGE: innocent colleague on shared IP %s was falsely trapped! dec=%+v", sharedCorporateIP, cleanDec)
	}
}

func TestRandomAgentBurstEscalatesHostTrap(t *testing.T) {
	now := time.Now()
	tracker := NewTracker(config.Default().Pheromone, "random-agent-escalation-seed-v7", false)
	tracker.SetClock(func() time.Time { return now })
	attackerIP := "203.0.113.188"

	// 3 distinct session fingerprints from attackerIP trigger high-severity probes within the 120s window
	for i := 0; i < 3; i++ {
		now = now.Add(2 * time.Second)
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://portal.example.org/api/orders?id=%d'%%20UNION%%20SELECT%%201,2--", i+1), nil)
		req.RemoteAddr = fmt.Sprintf("%s:%d", attackerIP, 41000+i)
		req.Header.Set("User-Agent", fmt.Sprintf("RotatedScannerUA/%d.0", i+1))
		dec := tracker.Evaluate(req)
		if !dec.Trapped {
			t.Fatalf("expected probe %d trapped", i+1)
		}
		if i < 2 && dec.HostEscalated {
			t.Fatalf("host should not escalate before 3rd distinct hostile session (i=%d)", i)
		}
		if i == 2 && !dec.HostEscalated {
			t.Fatal("expected 3rd distinct hostile session within window to escalate host trap")
		}
	}

	// 4th brand-new clean browser User-Agent from attackerIP is now blocked by host-wide sticky escalation
	fourthReq := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/status", nil)
	fourthReq.RemoteAddr = attackerIP + ":41999"
	fourthReq.Header.Set("User-Agent", "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) Safari/604.1")
	if dec := tracker.Evaluate(fourthReq); !dec.Trapped {
		t.Fatalf("expected 4th rotated UA from escalated host %s to be trapped, got %+v", attackerIP, dec)
	}
}

type failingStreamReader struct {
	prefix []byte
	sent   bool
	err    error
}

func (f *failingStreamReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, f.err
}

func TestInterruptedStreamAndExactBodyPreservation(t *testing.T) {
	tracker := NewTracker(config.Default().Pheromone, "stream-integrity-seed-v7", false)

	// 1. Mid-stream network read failure must surface BodyReadError explicitly (never silently ignored).
	brokenReq := httptest.NewRequest(http.MethodPost, "http://portal.example.org/api/orders",
		io.NopCloser(&failingStreamReader{
			prefix: []byte(`{"lot":"ST-2026-01","notes":"partial`),
			err:    io.ErrUnexpectedEOF,
		}))
	brokenReq.RemoteAddr = "198.51.100.44:50001"
	brokenDec := tracker.Evaluate(brokenReq)
	if !errors.Is(brokenDec.BodyReadError, io.ErrUnexpectedEOF) {
		t.Fatalf("expected BodyReadError wrapping io.ErrUnexpectedEOF, got %v", brokenDec.BodyReadError)
	}

	// 2. Truncated <128KB multipart/form-data body missing closing boundary must surface BodyReadError.
	truncatedMP := "--boundary123\r\nContent-Disposition: form-data; name=\"lot\"\r\n\r\nST-2026-99"
	mpBadReq := httptest.NewRequest(http.MethodPost, "http://portal.example.org/api/lots/upload", strings.NewReader(truncatedMP))
	mpBadReq.RemoteAddr = "198.51.100.45:50002"
	mpBadReq.Header.Set("Content-Type", "multipart/form-data; boundary=boundary123")
	mpBadDec := tracker.Evaluate(mpBadReq)
	if mpBadDec.BodyReadError == nil {
		t.Fatal("expected truncated multipart body missing closing boundary to report BodyReadError")
	}

	// 3. Large 256 KB (> 128 KB inspection cap) valid multipart upload preserves 100% exact SHA-256 body bytes for upstream!
	var largeBuf bytes.Buffer
	mw := multipart.NewWriter(&largeBuf)
	_ = mw.WriteField("inspector", "Pedro D'Oliveira")
	fw, _ := mw.CreateFormFile("archive", "harvest-ledger-2026.csv")
	for i := 0; i < 4800; i++ {
		fmt.Fprintf(fw, "ST-2026-%05d,Agua-Ize,12450,7.1,Cleared\n", i)
	}
	_ = mw.Close()
	originalBytes := largeBuf.Bytes()
	if len(originalBytes) <= MaxInspectBodyBytes {
		t.Fatalf("expected large multipart fixture > %d bytes, got %d", MaxInspectBodyBytes, len(originalBytes))
	}
	wantSHA := sha256.Sum256(originalBytes)

	largeReq := httptest.NewRequest(http.MethodPost, "http://portal.example.org/api/lots/upload", bytes.NewReader(originalBytes))
	largeReq.RemoteAddr = "198.51.100.46:50003"
	largeReq.Header.Set("Content-Type", mw.FormDataContentType())
	largeDec := tracker.Evaluate(largeReq)
	if largeDec.BodyReadError != nil || largeDec.Trapped {
		t.Fatalf("expected valid 256KB multipart upload to pass cleanly, got err=%v trapped=%v reason=%s",
			largeDec.BodyReadError, largeDec.Trapped, largeDec.Reason)
	}

	downstreamBytes, rErr := io.ReadAll(largeReq.Body)
	if rErr != nil {
		t.Fatalf("read restored downstream body failed: %v", rErr)
	}
	gotSHA := sha256.Sum256(downstreamBytes)
	if gotSHA != wantSHA {
		t.Fatalf("BODY CORRUPTION: downstream SHA-256 mismatch (len=%d want=%d)", len(downstreamBytes), len(originalBytes))
	}
}

func TestMultiUserSharedNATCorporateMobileAndPrivacySimulation(t *testing.T) {
	// 1. Corporate Branch NAT (198.51.100.210):
	//    20 standardized desktop employees + 1 rogue workstation running nikto/SQLi.
	//    Quantifies collateral impact across diverse Chrome/Edge/Firefox corporate client profiles (< 3 hostile sessions).
	t.Run("CorporateStandardizedBrowsersZeroCollateralUnderEscalationThreshold", func(t *testing.T) {
		tracker := NewTracker(config.Default().Pheromone, "corp-nat-sim-seed-v71", false)
		corpIP := "198.51.100.210"

		// Rogue workstation #1 fires obfuscated SQLi
		rogue1 := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/ledger?id=1%2527%20OR%201=1--", nil)
		rogue1.RemoteAddr = corpIP + ":51001"
		rogue1.Header.Set("User-Agent", "python-requests/2.32.3")
		if dec := tracker.Evaluate(rogue1); !dec.Trapped || dec.HostEscalated {
			t.Fatalf("expected rogue session #1 trapped without host-wide escalation, got %+v", dec)
		}

		// Rogue workstation #2 fires /.env recon (2nd distinct session < default threshold 3)
		rogue2 := httptest.NewRequest(http.MethodGet, "http://portal.example.org/.env", nil)
		rogue2.RemoteAddr = corpIP + ":51002"
		rogue2.Header.Set("User-Agent", "curl/8.7.1")
		if dec := tracker.Evaluate(rogue2); !dec.Trapped || dec.HostEscalated {
			t.Fatalf("expected rogue session #2 trapped without host-wide escalation, got %+v", dec)
		}

		corporatePeers := []struct {
			ua       string
			lang     string
			platform string
		}{
			{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36", "pt-ST,pt;q=0.9,en-US;q=0.8", `"Windows"`},
			{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0", "en-GB,en;q=0.9", `"Windows"`},
			{"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15", "pt-PT,pt;q=0.9", `"macOS"`},
			{"Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0", "fr-FR,fr;q=0.9,en;q=0.7", ""},
		}

		collateral := 0
		for i, peer := range corporatePeers {
			req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://portal.example.org/api/lots?page=%d&buyer=Sean+O%%27Connor", i+1), nil)
			req.RemoteAddr = fmt.Sprintf("%s:%d", corpIP, 52000+i)
			req.Header.Set("User-Agent", peer.ua)
			req.Header.Set("Accept-Language", peer.lang)
			if peer.platform != "" {
				req.Header.Set("Sec-Ch-Ua-Platform", peer.platform)
			}
			if dec := tracker.Evaluate(req); dec.Trapped {
				collateral++
			}
		}
		if collateral != 0 {
			t.Fatalf("expected 0/%d corporate NAT peers impacted below 3-session escalation threshold, got %d", len(corporatePeers), collateral)
		}
	})

	// 2. Mobile Carrier CGNAT (198.51.100.220):
	//    iOS Safari and Android Chrome subscribers sharing one carrier IPv4 alongside an infected mobile app probing /wp-admin.
	t.Run("MobileCGNATPeersIsolatedFromSingleHostileSubscriber", func(t *testing.T) {
		tracker := NewTracker(config.Default().Pheromone, "mobile-cgnat-sim-seed-v71", false)
		cgnatIP := "198.51.100.220"

		infectedApp := httptest.NewRequest(http.MethodGet, "http://portal.example.org/wp-login.php", nil)
		infectedApp.RemoteAddr = cgnatIP + ":39001"
		infectedApp.Header.Set("User-Agent", "Dalvik/2.1.0 (Linux; U; Android 11; BotScanner)")
		if dec := tracker.Evaluate(infectedApp); !dec.Trapped {
			t.Fatal("expected hostile mobile bot session trapped")
		}

		mobileSubscribers := []struct {
			ua     string
			lang   string
			mobile string
		}{
			{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1", "pt-PT,pt;q=0.9", "?1"},
			{"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/126.0.6478.122 Mobile Safari/537.36", "en-US,en;q=0.9", "?1"},
			{"Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1", "fr-FR,fr;q=0.8", "?0"},
		}
		for i, sub := range mobileSubscribers {
			req := httptest.NewRequest(http.MethodGet, "http://portal.example.org/cooperatives/agua-ize", nil)
			req.RemoteAddr = fmt.Sprintf("%s:%d", cgnatIP, 44000+i)
			req.Header.Set("User-Agent", sub.ua)
			req.Header.Set("Accept-Language", sub.lang)
			req.Header.Set("Sec-Ch-Ua-Mobile", sub.mobile)
			if dec := tracker.Evaluate(req); dec.Trapped || dec.ScoreDelta != 0 {
				t.Fatalf("mobile CGNAT subscriber #%d falsely trapped: %+v", i, dec)
			}
		}
	})

	// 3. Privacy Browsers Sharing Identical Masked Headers Behind One Exit/NAT IP (198.51.100.230):
	//    Explicitly characterizes the documented composite-fingerprint boundary: two clients on the exact same IPv4
	//    presenting bit-identical User-Agent, Accept-Language, HTTP protocol, and zero TLS differences share a session key,
	//    which is why global default ProxyMode is conservative "shadow" until operators validate NAT topology.
	t.Run("IdenticalPrivacyMaskedTupleCharacterization", func(t *testing.T) {
		tracker := NewTracker(config.Default().Pheromone, "privacy-tuple-sim-seed-v71", false)
		sharedExitIP := "198.51.100.230"
		uniformTorUA := "Mozilla/5.0 (Windows NT 10.0; rv:115.0) Gecko/20100101 Firefox/115.0"

		attacker := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/items?id=1'%20UNION%20SELECT%201,2--", nil)
		attacker.RemoteAddr = sharedExitIP + ":60001"
		attacker.Header.Set("User-Agent", uniformTorUA)
		attacker.Header.Set("Accept-Language", "en-US,en;q=0.5")
		d1 := tracker.Evaluate(attacker)
		if !d1.Trapped {
			t.Fatal("expected attacker behind shared privacy exit to be trapped")
		}

		// Identical tuple on same IP maps to same session fingerprint, whereas a distinct browser profile on same IP remains clean.
		identicalPeer := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/status", nil)
		identicalPeer.RemoteAddr = sharedExitIP + ":60002"
		identicalPeer.Header.Set("User-Agent", uniformTorUA)
		identicalPeer.Header.Set("Accept-Language", "en-US,en;q=0.5")
		dSameTuple := tracker.Evaluate(identicalPeer)
		if !dSameTuple.Trapped || dSameTuple.Fingerprint != d1.Fingerprint {
			t.Fatalf("expected bit-identical IP+UA+Header tuple to share composite fingerprint %s, got %+v", d1.Fingerprint, dSameTuple)
		}

		distinctPeerSameExit := httptest.NewRequest(http.MethodGet, "http://portal.example.org/api/status", nil)
		distinctPeerSameExit.RemoteAddr = sharedExitIP + ":60003"
		distinctPeerSameExit.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15")
		distinctPeerSameExit.Header.Set("Accept-Language", "pt-ST,pt;q=0.9")
		if dDistinct := tracker.Evaluate(distinctPeerSameExit); dDistinct.Trapped {
			t.Fatalf("distinct browser profile on same exit IP must NOT be trapped before 3-session host escalation: %+v", dDistinct)
		}
	})
}
