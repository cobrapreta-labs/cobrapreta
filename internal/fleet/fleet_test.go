package fleet

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

func TestFleetMeshHMACGossipPreImmunizationAndReplayProtection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sharedSecret := "fleet-hmac-256-test-shared-secret-key"

	// Peer Node B setup
	pheroB := pheromone.NewTracker(config.Default().Pheromone, "node-b-seed", false)
	hubB := telemetry.NewHub(32, telemetry.BrainProceduralNative)
	nodeB := NewNode(config.FleetConfig{
		Enabled:         true,
		NodeID:          "node-b",
		SharedSecret:    sharedSecret,
		MinShareScore:   85,
		ReplayWindowSec: 60,
	}, pheroB, hubB)

	srvB := httptest.NewServer(http.HandlerFunc(nodeB.HandleGossip))
	defer srvB.Close()

	// Origin Node A setup pointing at Peer Node B
	pheroA := pheromone.NewTracker(config.Default().Pheromone, "node-a-seed", false)
	hubA := telemetry.NewHub(32, telemetry.BrainProceduralNative)
	nodeA := NewNode(config.FleetConfig{
		Enabled:         true,
		NodeID:          "node-a",
		SharedSecret:    sharedSecret,
		Peers:           []string{srvB.URL},
		MinShareScore:   85,
		ReplayWindowSec: 60,
	}, pheroA, hubA)
	nodeA.Start(ctx)

	// 1. Node A detects a high-confidence ARTEX attacker at 203.0.113.199 and broadcasts across the Fleet Mesh
	if ok := nodeA.BroadcastTrap("203.0.113.199", 95, "ai_agent_cadence", "Autonomous agent trapped on node-a", false); !ok {
		t.Fatal("expected Node A BroadcastTrap to enqueue gossip packet")
	}

	// Wait briefly for async HTTP fan-out to reach srvB
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hubB.Snapshot().FleetSharedBlocks > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if hubB.Snapshot().FleetSharedBlocks == 0 {
		t.Fatal("expected Node B to receive and record shared Fleet Mesh block")
	}

	// 2. Verify Node B is PRE-IMMUNIZED: the attacker's VERY FIRST completely clean request to Node B is already trapped!
	firstHitOnB := httptest.NewRequest(http.MethodGet, "http://node-b.invalid/api/status", nil)
	firstHitOnB.RemoteAddr = "203.0.113.199:54000"
	firstHitOnB.Header.Set("User-Agent", "CleanLookingBrowser/5.0")
	decB := pheroB.Evaluate(firstHitOnB)
	if !decB.Trapped || !decB.FromFleetMesh {
		t.Fatalf("expected 203.0.113.199 pre-immunized on Node B before first probe, got %+v", decB)
	}

	// 3. Verify invalid HMAC signature is rejected with 401 Unauthorized
	body := []byte(`{"node_id":"node-c","client_ip":"203.0.113.201","score":90,"vector":"sqli"}`)
	tsNow := strconv.FormatInt(time.Now().Unix(), 10)
	badReq, _ := http.NewRequest(http.MethodPost, srvB.URL+GossipEndpoint, bytes.NewReader(body))
	badReq.Header.Set(HeaderTimestamp, tsNow)
	badReq.Header.Set(HeaderNonce, "nonce-bad-sig")
	badReq.Header.Set(HeaderSignature, "deadbeef")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil || badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on forged HMAC, got resp=%v err=%v", badResp, err)
	}
	_ = badResp.Body.Close()

	// 4. Verify stale timestamp outside 60s window is rejected with 401 Unauthorized
	staleTS := strconv.FormatInt(time.Now().Add(-5*time.Minute).Unix(), 10)
	staleSig := SignPayload([]byte(sharedSecret), staleTS, "nonce-stale", body)
	staleReq, _ := http.NewRequest(http.MethodPost, srvB.URL+GossipEndpoint, bytes.NewReader(body))
	staleReq.Header.Set(HeaderTimestamp, staleTS)
	staleReq.Header.Set(HeaderNonce, "nonce-stale")
	staleReq.Header.Set(HeaderSignature, staleSig)
	staleResp, err := http.DefaultClient.Do(staleReq)
	if err != nil || staleResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on stale timestamp, got resp=%v err=%v", staleResp, err)
	}
	_ = staleResp.Body.Close()

	// 5. Verify exact replay of a valid signed packet + nonce is rejected with 409 Conflict!
	validSig := SignPayload([]byte(sharedSecret), tsNow, "nonce-replay-test", body)
	sendReplay := func() int {
		r, _ := http.NewRequest(http.MethodPost, srvB.URL+GossipEndpoint, bytes.NewReader(body))
		r.Header.Set(HeaderTimestamp, tsNow)
		r.Header.Set(HeaderNonce, "nonce-replay-test")
		r.Header.Set(HeaderSignature, validSig)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatalf("gossip request failed: %v", err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code1 := sendReplay(); code1 != http.StatusOK {
		t.Fatalf("expected first delivery 200 OK, got %d", code1)
	}
	if code2 := sendReplay(); code2 != http.StatusConflict {
		t.Fatalf("expected replayed nonce rejected with 409 Conflict, got %d", code2)
	}
}
