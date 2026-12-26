package fleet

import (
	"bytes"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

const (
	GossipEndpoint    = "/api/fleet/gossip"
	HeaderTimestamp   = "X-Fleet-Timestamp"
	HeaderNonce       = "X-Fleet-Nonce"
	HeaderSignature   = "X-Fleet-Signature"
	HeaderOriginNode  = "X-Fleet-Node"
	maxNonceCacheSize = 4096
	outboxCapacity    = 256
)

// BlockImporter is implemented by pheromone.Tracker to pre-immunize local Host Reputation tables.
type BlockImporter interface {
	ImportFleetBlock(clientIP string, score int, vector, reason string) bool
	ActiveTrappedCount() int64
}

// GossipPacket carries an HMAC-authenticated hostile host reputation record across the Fleet Mesh.
type GossipPacket struct {
	NodeID         string `json:"node_id"`
	ClientIP       string `json:"client_ip"`
	Score          int    `json:"score"`
	Vector         string `json:"vector"`
	Reason         string `json:"reason"`
	ObservedAtUnix int64  `json:"observed_at_unix"`
}

type nonceEntry struct {
	key string
	ts  int64
}

// Node manages HMAC-SHA256 authenticated peer-to-peer threat intelligence gossip with replay-attack protection.
type Node struct {
	enabled      bool
	nodeID       string
	secret       []byte
	peers        []string
	minScore     int
	replayWindow time.Duration
	importer     BlockImporter
	hub          *telemetry.Hub
	client       *http.Client
	nowFunc      func() time.Time

	nonceMu    sync.Mutex
	nonceLRU   *list.List
	seenNonces map[string]*list.Element

	outbox chan GossipPacket
}

// NewNode constructs a Collective Pheromone Fleet Mesh node supporting 50+ peer instances with bounded memory.
func NewNode(cfg config.FleetConfig, importer BlockImporter, hub *telemetry.Hub) *Node {
	minScore := cfg.MinShareScore
	if minScore <= 0 {
		minScore = 85
	}
	winSec := cfg.ReplayWindowSec
	if winSec <= 0 {
		winSec = 60
	}
	nodeID := strings.TrimSpace(cfg.NodeID)
	if nodeID == "" {
		nodeID = "node_local"
	}

	cleanPeers := make([]string, 0, len(cfg.Peers))
	for _, p := range cfg.Peers {
		trimmed := strings.TrimRight(strings.TrimSpace(p), "/")
		if trimmed != "" {
			cleanPeers = append(cleanPeers, trimmed)
		}
	}

	secret := []byte(strings.TrimSpace(cfg.SharedSecret))
	enabled := cfg.Enabled && len(secret) > 0

	if hub != nil {
		if enabled {
			hub.SetFleetStatus("Mesh Synced", len(cleanPeers))
		} else {
			hub.SetFleetStatus("Standalone", 0)
		}
	}

	return &Node{
		enabled:      enabled,
		nodeID:       nodeID,
		secret:       secret,
		peers:        cleanPeers,
		minScore:     minScore,
		replayWindow: time.Duration(winSec) * time.Second,
		importer:     importer,
		hub:          hub,
		client:       &http.Client{Timeout: 1500 * time.Millisecond},
		nowFunc:      time.Now,
		nonceLRU:     list.New(),
		seenNonces:   make(map[string]*list.Element),
		outbox:       make(chan GossipPacket, outboxCapacity),
	}
}

// Enabled reports whether HMAC-authenticated Fleet Mesh gossip is active.
func (n *Node) Enabled() bool {
	return n.enabled
}

// SetDialContext overrides the outbound TCP dialer used for peer gossip delivery.
func (n *Node) SetDialContext(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	if dialFn == nil {
		return
	}
	n.client.Transport = &http.Transport{
		DialContext:     dialFn,
		MaxIdleConns:    16,
		IdleConnTimeout: 30 * time.Second,
	}
}

// Start launches async gossip worker goroutines that fan out local traps to configured peers without blocking proxy traffic.
func (n *Node) Start(ctx context.Context) {
	if !n.enabled || len(n.peers) == 0 {
		return
	}
	for w := 0; w < 2; w++ {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case pkt := <-n.outbox:
					n.fanOutPacket(ctx, pkt)
				}
			}
		}()
	}
}

// BroadcastTrap queues a locally confirmed high-severity hostile IP (`score >= MinShareScore`) for peer pre-immunization.
func (n *Node) BroadcastTrap(clientIP string, score int, vector, reason string, fromFleet bool) bool {
	if !n.enabled || fromFleet || score < n.minScore || strings.TrimSpace(clientIP) == "" {
		return false
	}
	pkt := GossipPacket{
		NodeID:         n.nodeID,
		ClientIP:       strings.TrimSpace(clientIP),
		Score:          score,
		Vector:         vector,
		Reason:         reason,
		ObservedAtUnix: n.nowFunc().Unix(),
	}
	select {
	case n.outbox <- pkt:
		return true
	default:
		return false
	}
}

// SignPayload computes the hex HMAC-SHA256 signature over `timestamp + "." + nonce + "." + body`.
func SignPayload(secret []byte, tsStr, nonce string, rawBody []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write([]byte(nonce))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil))
}

// HandleGossip authenticates incoming peer gossip via constant-time HMAC-SHA256 + timestamp + nonce replay checks.
func (n *Node) HandleGossip(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"ok":false,"error":"method_not_allowed"}` + "\n"))
		return
	}
	if !n.enabled || len(n.secret) == 0 {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"ok":false,"error":"fleet_mesh_disabled"}` + "\n"))
		return
	}

	tsStr := strings.TrimSpace(r.Header.Get(HeaderTimestamp))
	nonce := strings.TrimSpace(r.Header.Get(HeaderNonce))
	sig := strings.TrimSpace(r.Header.Get(HeaderSignature))
	if tsStr == "" || nonce == "" || len(nonce) > 96 || sig == "" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":"missing_fleet_hmac_headers"}` + "\n"))
		return
	}

	tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_timestamp"}` + "\n"))
		return
	}

	now := n.nowFunc()
	drift := now.Sub(time.Unix(tsUnix, 0))
	if drift < 0 {
		drift = -drift
	}
	if drift > n.replayWindow {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":"timestamp_outside_replay_window"}` + "\n"))
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 8192))
	if err != nil || len(rawBody) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_gossip_body"}` + "\n"))
		return
	}

	expectedSig := SignPayload(n.secret, tsStr, nonce, rawBody)
	if !hmac.Equal([]byte(strings.ToLower(sig)), []byte(expectedSig)) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_hmac_signature"}` + "\n"))
		return
	}

	if !n.recordNonceIfFresh(tsStr+":"+nonce, tsUnix) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"ok":false,"error":"replay_detected"}` + "\n"))
		return
	}

	var pkt GossipPacket
	if err := json.Unmarshal(rawBody, &pkt); err != nil || strings.TrimSpace(pkt.ClientIP) == "" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"malformed_gossip_packet"}` + "\n"))
		return
	}

	if pkt.NodeID == n.nodeID {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"self_ignored":true}` + "\n"))
		return
	}

	added := false
	if n.importer != nil {
		added = n.importer.ImportFleetBlock(pkt.ClientIP, pkt.Score, pkt.Vector, pkt.Reason)
	}
	if n.hub != nil {
		n.hub.RecordFleetSharedBlock()
		if n.importer != nil {
			n.hub.SetActiveTrapped(n.importer.ActiveTrappedCount())
		}
		if added {
			n.hub.Publish(telemetry.Event{
				Type:     telemetry.EventPheromoneTag,
				Module:   "pheromone",
				Severity: "warn",
				ClientIP: pkt.ClientIP,
				Method:   "MESH",
				Path:     "/fleet/pre-immunize",
				Vector:   "fleet_mesh_preblock",
				Detail:   "Pre-immunized host IP via HMAC Fleet Mesh peer " + pkt.NodeID,
				Score:    pkt.Score,
			})
		}
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true,"immunized":true}` + "\n"))
}

func (n *Node) recordNonceIfFresh(key string, tsUnix int64) bool {
	n.nonceMu.Lock()
	defer n.nonceMu.Unlock()

	if _, exists := n.seenNonces[key]; exists {
		return false
	}
	if len(n.seenNonces) >= maxNonceCacheSize {
		if tail := n.nonceLRU.Back(); tail != nil {
			old := tail.Value.(nonceEntry)
			n.nonceLRU.Remove(tail)
			delete(n.seenNonces, old.key)
		}
	}
	el := n.nonceLRU.PushFront(nonceEntry{key: key, ts: tsUnix})
	n.seenNonces[key] = el
	return true
}

func (n *Node) fanOutPacket(ctx context.Context, pkt GossipPacket) {
	rawBody, err := json.Marshal(pkt)
	if err != nil {
		return
	}
	var nonceBytes [12]byte
	_, _ = rand.Read(nonceBytes[:])
	nonce := hex.EncodeToString(nonceBytes[:])
	tsStr := strconv.FormatInt(n.nowFunc().Unix(), 10)
	sig := SignPayload(n.secret, tsStr, nonce, rawBody)

	var wg sync.WaitGroup
	sem := make(chan struct{}, 12)
	for _, peerBase := range n.peers {
		peerURL := peerBase
		if !strings.HasSuffix(peerURL, GossipEndpoint) {
			peerURL += GossipEndpoint
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(endpoint string) {
			defer wg.Done()
			defer func() { <-sem }()

			reqCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(HeaderTimestamp, tsStr)
			req.Header.Set(HeaderNonce, nonce)
			req.Header.Set(HeaderSignature, sig)
			req.Header.Set(HeaderOriginNode, n.nodeID)

			resp, err := n.client.Do(req)
			if err == nil && resp != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK && n.hub != nil {
					n.hub.RecordFleetSharedBlock()
				}
			}
		}(peerURL)
	}
	wg.Wait()
}
