package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const MaxSSESubscribers = 32

var ErrTooManySubscribers = errors.New("telemetry SSE subscriber limit reached")

// EventType identifies the category of security or deception telemetry event.
type EventType string

const (
	EventBenignPass      EventType = "benign_pass"
	EventPheromoneTag    EventType = "pheromone_tag"
	EventRatelPoWIssued  EventType = "ratel_pow_issued"
	EventRatelPoWSolved  EventType = "ratel_pow_solved"
	EventFunnelWebTarpit EventType = "funnelweb_tarpit"
	EventCobraVenomDump  EventType = "cobrapreta_venom"
	EventCanaryTripwire  EventType = "canary_tripwire"
	EventOctopusIllusion EventType = "octopus_illusion"
)

const (
	BrainGeminiFreeTier   = "Gemini Free Tier"
	BrainOllamaLocal      = "Ollama Local"
	BrainProceduralNative = "Procedural Native"
)

// Event represents a single real-time security observation streamed to the Telemetry Studio.
type Event struct {
	ID               uint64    `json:"id"`
	Timestamp        time.Time `json:"timestamp"`
	Type             EventType `json:"type"`
	Module           string    `json:"module"`
	Severity         string    `json:"severity"`
	ShadowMode       bool      `json:"shadow_mode,omitempty"`
	Fingerprint      string    `json:"fingerprint"`
	ClientIP         string    `json:"client_ip"`
	Method           string    `json:"method"`
	Path             string    `json:"path"`
	Vector           string    `json:"vector"`
	Detail           string    `json:"detail"`
	RawPayload       string    `json:"raw_payload,omitempty"`
	CanonicalPayload string    `json:"canonical_payload,omitempty"`
	Obfuscated       bool      `json:"obfuscated,omitempty"`
	Transforms       []string  `json:"transforms,omitempty"`
	Persona          string    `json:"persona,omitempty"`
	Score            int       `json:"score,omitempty"`
	HashesFed        int       `json:"hashes_fed,omitempty"`
	PoWBits          int       `json:"pow_bits,omitempty"`
	StegoSample      string    `json:"stego_sample,omitempty"`
	StegoKind        string    `json:"stego_kind,omitempty"`
	StegoVerified    bool      `json:"stego_verified,omitempty"`
	TimeWastedMS     int64     `json:"time_wasted_ms"`
	BrainTier        string    `json:"brain_tier,omitempty"`
}

// TrappedPeer summarizes an active trapped attacker fingerprint orbiting inside the FunnelWeb vortex.
type TrappedPeer struct {
	Fingerprint  string    `json:"fingerprint"`
	ClientIP     string    `json:"client_ip"`
	Vector       string    `json:"vector"`
	TimeWastedMS int64     `json:"time_wasted_ms"`
	Hits         int       `json:"hits"`
	LastSeen     time.Time `json:"last_seen"`
}

// EgressStatus summarizes the active outbound network posture in /api/snapshot (CP-002, CP-011).
type EgressStatus struct {
	UpstreamOrigin string `json:"upstream_origin"`
	ExternalAI     bool   `json:"external_ai"`
	LocalOllama    bool   `json:"local_ollama"`
	FleetGossip    bool   `json:"fleet_gossip"`
	AlertWebhooks  bool   `json:"alert_webhooks"`
}

// Snapshot represents an atomic point-in-time view of all CobraPreta metrics, active vortex peers, and recent events.
type Snapshot struct {
	UptimeSeconds            int64         `json:"uptime_seconds"`
	ProxyMode                string        `json:"proxy_mode,omitempty"`
	TotalRequests            uint64        `json:"total_requests"`
	CleanUpstreamPasses      uint64        `json:"clean_upstream_passes"`
	CleanClassified          uint64        `json:"clean_classified"`
	UpstreamForwarded        uint64        `json:"upstream_forwarded"`
	UpstreamHeadersReceived  uint64        `json:"upstream_headers_received"`
	UpstreamCompleted        uint64        `json:"upstream_completed"`
	ClientAborted            uint64        `json:"client_aborted"`
	UpstreamErrors           uint64        `json:"upstream_errors"`
	LocalDeceptionServed     uint64        `json:"local_deception_served"`
	EgressPolicy             EgressStatus  `json:"egress_policy"`
	ActiveSSESubscribers     int           `json:"active_sse_subscribers"`
	ActiveTrappedAttackers   int64         `json:"active_trapped_attackers"`
	TotalTrappedSessions     uint64        `json:"total_trapped_sessions"`
	AttackerTimeWastedMS     int64         `json:"attacker_time_wasted_ms"`
	PoWChallengesIssued      uint64        `json:"pow_challenges_issued"`
	PoWChallengesSolved      uint64        `json:"pow_challenges_solved"`
	PoWEstimatedHashesForced uint64        `json:"pow_estimated_hashes_forced"`
	DecoyArgon2HashesFed     uint64        `json:"decoy_argon2_hashes_fed"`
	LabyrinthNodesServed     uint64        `json:"labyrinth_nodes_served"`
	OctopusIllusionsServed   uint64        `json:"octopus_illusions_served"`
	CanaryAlerts             uint64        `json:"canary_alerts"`
	LockdownActive           bool          `json:"lockdown_active"`
	AIBrainMode              string        `json:"ai_brain_mode"`
	GeminiCalls              uint64        `json:"gemini_calls"`
	OllamaCalls              uint64        `json:"ollama_calls"`
	ProceduralCalls          uint64        `json:"procedural_calls"`
	CacheHits                uint64        `json:"cache_hits"`
	FleetStatus              string        `json:"fleet_status"`
	FleetPeers               int           `json:"fleet_peers"`
	FleetSharedBlocks        uint64        `json:"fleet_shared_blocks"`
	SIEMAlertsDispatched     uint64        `json:"siem_alerts_dispatched"`
	AntibodiesActive         uint64        `json:"antibodies_active"`
	MutationsQuarantined     uint64        `json:"mutations_quarantined"`
	PoisonAttemptsBlocked    uint64        `json:"poison_attempts_blocked"`
	TopPersona               string        `json:"top_persona"`
	GeminiConfigured         bool          `json:"gemini_configured"`
	OllamaConfigured         bool          `json:"ollama_configured"`
	TrappedPeers             []TrappedPeer `json:"trapped_peers"`
	RecentEvents             []Event       `json:"recent_events"`
}

type sseEnvelope struct {
	Kind     string    `json:"kind"`
	Event    *Event    `json:"event,omitempty"`
	Snapshot *Snapshot `json:"snapshot"`
}

type sseSubscriber struct {
	id      uint64
	ch      chan []byte
	dropped atomic.Uint64
}

// Hub is a thread-safe telemetry event bus, metric store, and Server-Sent Events broadcaster.
type Hub struct {
	startedAt time.Time

	eventSeq             atomic.Uint64
	totalRequests        atomic.Uint64
	cleanUpstreamPasses  atomic.Uint64
	cleanClassified         atomic.Uint64
	upstreamForwarded       atomic.Uint64
	upstreamHeadersReceived atomic.Uint64
	upstreamCompleted       atomic.Uint64
	clientAborted           atomic.Uint64
	upstreamErrors          atomic.Uint64
	localDeceptionServed    atomic.Uint64
	activeTrapped        atomic.Int64
	totalTrapped         atomic.Uint64
	timeWastedMS         atomic.Int64
	powIssued            atomic.Uint64
	powSolved            atomic.Uint64
	powHashesForced      atomic.Uint64
	decoyHashesFed       atomic.Uint64
	labyrinthNodes       atomic.Uint64
	octopusIllusions     atomic.Uint64
	canaryAlerts         atomic.Uint64
	lockdownActive       atomic.Bool
	geminiCalls          atomic.Uint64
	ollamaCalls          atomic.Uint64
	proceduralCalls      atomic.Uint64
	cacheHits            atomic.Uint64
	fleetSharedBlocks    atomic.Uint64
	siemDispatched       atomic.Uint64

	mu               sync.RWMutex
	proxyMode        string
	egressPolicy     EgressStatus
	brainMode        string
	fleetStatus      string
	fleetPeers       int
	geminiConfigured bool
	ollamaConfigured bool
	topPersona       string
	immuneProvider   func() (active, quarantined, poisonBlocked uint64)
	personaProvider  func() string
	alertHook        func(Event)
	maxEvents        int
	events           []Event
	peers            map[string]*TrappedPeer

	subMu          sync.RWMutex
	maxSubscribers int
	subscribers    map[uint64]*sseSubscriber
	nextSubID      uint64
}

// NewHub creates a telemetry Hub keeping up to maxEvents in memory for instant Studio hydration.
func NewHub(maxEvents int, initialBrainMode string) *Hub {
	if maxEvents <= 0 {
		maxEvents = 200
	}
	if initialBrainMode == "" {
		initialBrainMode = BrainProceduralNative
	}
	return &Hub{
		startedAt:      time.Now(),
		brainMode:      initialBrainMode,
		fleetStatus:    "Standalone",
		topPersona:     "python_werkzeug_debug",
		maxEvents:      maxEvents,
		events:         make([]Event, 0, maxEvents),
		peers:          make(map[string]*TrappedPeer),
		maxSubscribers: MaxSSESubscribers,
		subscribers:    make(map[uint64]*sseSubscriber),
	}
}

func (h *Hub) RecordRequest() {
	h.totalRequests.Add(1)
}

func (h *Hub) RecordCleanClassified() {
	h.cleanClassified.Add(1)
}

func (h *Hub) RecordUpstreamForwarded() {
	h.upstreamForwarded.Add(1)
}

func (h *Hub) RecordUpstreamHeadersReceived() {
	h.upstreamHeadersReceived.Add(1)
}

func (h *Hub) RecordUpstreamCompleted() {
	h.upstreamCompleted.Add(1)
	h.cleanUpstreamPasses.Add(1)
	h.broadcastPulse("benign_pass")
}

func (h *Hub) RecordClientAborted() {
	h.clientAborted.Add(1)
}

func (h *Hub) RecordUpstreamError() {
	h.upstreamErrors.Add(1)
}

func (h *Hub) SetProxyMode(mode string) {
	h.mu.Lock()
	h.proxyMode = mode
	h.mu.Unlock()
}

func (h *Hub) SetEgressPolicy(ep EgressStatus) {
	h.mu.Lock()
	h.egressPolicy = ep
	h.mu.Unlock()
}

func (h *Hub) EnsureUpstreamOrigin(origin string) {
	h.mu.Lock()
	if h.egressPolicy.UpstreamOrigin == "" {
		h.egressPolicy.UpstreamOrigin = origin
	}
	h.mu.Unlock()
}

func (h *Hub) RecordLocalDeceptionServed() {
	h.localDeceptionServed.Add(1)
}

func (h *Hub) RecordUpstreamPass() {
	h.cleanClassified.Add(1)
	h.cleanUpstreamPasses.Add(1)
	h.broadcastPulse("benign_pass")
}

func (h *Hub) SetActiveTrapped(n int64) {
	h.activeTrapped.Store(n)
}

func (h *Hub) RecordTrappedSession() {
	h.totalTrapped.Add(1)
}

func (h *Hub) AddTimeWasted(d time.Duration) {
	ms := d.Milliseconds()
	if ms > 0 {
		h.timeWastedMS.Add(ms)
	}
}

func (h *Hub) RecordPoWIssued(difficultyBits int) {
	h.powIssued.Add(1)
	if difficultyBits > 0 && difficultyBits <= 30 {
		h.powHashesForced.Add(uint64(1) << uint(difficultyBits))
	} else {
		h.powHashesForced.Add(1)
	}
}

func (h *Hub) RecordPoWSolved() {
	h.powSolved.Add(1)
}

func (h *Hub) AddDecoyHashes(count uint64) {
	h.decoyHashesFed.Add(count)
}

func (h *Hub) RecordLabyrinthNode() {
	h.labyrinthNodes.Add(1)
}

func (h *Hub) RecordOctopusIllusion(tier string, cached bool) {
	h.octopusIllusions.Add(1)
	if cached {
		h.cacheHits.Add(1)
		return
	}
	switch tier {
	case BrainGeminiFreeTier:
		h.geminiCalls.Add(1)
	case BrainOllamaLocal:
		h.ollamaCalls.Add(1)
	default:
		h.proceduralCalls.Add(1)
	}
}

func (h *Hub) SetBrainMode(mode string) {
	h.mu.Lock()
	h.brainMode = mode
	h.mu.Unlock()
}

func (h *Hub) BrainMode() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.brainMode
}

func (h *Hub) RecordCanaryAlert(engageLockdown bool) {
	h.canaryAlerts.Add(1)
	if engageLockdown {
		h.lockdownActive.Store(true)
	}
}

func (h *Hub) IsLockdown() bool {
	return h.lockdownActive.Load()
}

// SetFleetStatus updates the live Collective Pheromone Fleet Mesh indicator exposed in /api/snapshot.
func (h *Hub) SetFleetStatus(status string, peerCount int) {
	h.mu.Lock()
	if status == "" {
		status = "Standalone"
	}
	h.fleetStatus = status
	h.fleetPeers = peerCount
	h.mu.Unlock()
}

// RecordFleetSharedBlock increments the counter of hostile IPs shared or pre-immunized across the Fleet Mesh.
func (h *Hub) RecordFleetSharedBlock() {
	h.fleetSharedBlocks.Add(1)
}

// RecordSIEMAlertDispatched increments the counter of outbound SIEM / SOC webhook notifications delivered.
func (h *Hub) RecordSIEMAlertDispatched() {
	h.siemDispatched.Add(1)
}

// SetAlertHook registers an optional non-blocking SIEM alert sink invoked on every published event.
func (h *Hub) SetAlertHook(fn func(Event)) {
	h.mu.Lock()
	h.alertHook = fn
	h.mu.Unlock()
}

// ConfigureBrainTiers records whether optional Tier-1 Gemini and Tier-2 Ollama endpoints are configured.
func (h *Hub) ConfigureBrainTiers(geminiReady, ollamaReady bool) {
	h.mu.Lock()
	h.geminiConfigured = geminiReady
	h.ollamaConfigured = ollamaReady
	h.mu.Unlock()
}

// SetAdaptiveProviders wires live callbacks for Adaptive Immune Memory counters and Octopus Bandit top persona.
func (h *Hub) SetAdaptiveProviders(immuneFn func() (active, quarantined, poisonBlocked uint64), personaFn func() string) {
	h.mu.Lock()
	h.immuneProvider = immuneFn
	h.personaProvider = personaFn
	h.mu.Unlock()
}

// Publish appends an event to the ring buffer, updates active vortex peers, and broadcasts non-blockingly over SSE.
func (h *Hub) Publish(ev Event) Event {
	ev.ID = h.eventSeq.Add(1)
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.TimeWastedMS > 0 {
		h.timeWastedMS.Add(ev.TimeWastedMS)
	}

	h.mu.Lock()
	if len(h.events) >= h.maxEvents {
		copy(h.events, h.events[1:])
		h.events[len(h.events)-1] = ev
	} else {
		h.events = append(h.events, ev)
	}

	if ev.Fingerprint != "" && (ev.Type == EventPheromoneTag || ev.Type == EventCobraVenomDump || ev.Type == EventFunnelWebTarpit || ev.Type == EventOctopusIllusion) {
		p, exists := h.peers[ev.Fingerprint]
		if !exists {
			if len(h.peers) >= 48 {
				h.evictOldestPeerLocked()
			}
			p = &TrappedPeer{
				Fingerprint: ev.Fingerprint,
				ClientIP:    ev.ClientIP,
			}
			h.peers[ev.Fingerprint] = p
		}
		p.Hits++
		p.TimeWastedMS += ev.TimeWastedMS
		p.LastSeen = ev.Timestamp
		if ev.Vector != "" {
			p.Vector = ev.Vector
		}
	}

	snap := h.snapshotLocked(false)
	hook := h.alertHook
	h.mu.Unlock()

	if hook != nil {
		hook(ev)
	}

	h.subMu.RLock()
	hasSubs := len(h.subscribers) > 0
	h.subMu.RUnlock()
	if !hasSubs {
		return ev
	}

	payload, err := json.Marshal(sseEnvelope{
		Kind:     "event",
		Event:    &ev,
		Snapshot: &snap,
	})
	if err != nil {
		return ev
	}

	h.broadcastPayload(payload)
	return ev
}

// broadcastPayload delivers payload non-blockingly under subMu.RLock so Unsubscribe (holding subMu.Lock)
// can never close a channel concurrently with an active sender.
func (h *Hub) broadcastPayload(payload []byte) {
	h.subMu.RLock()
	for _, sub := range h.subscribers {
		select {
		case sub.ch <- payload:
		default:
			sub.dropped.Add(1)
		}
	}
	h.subMu.RUnlock()
}

// broadcastPulse notifies active Studio instances of a clean upstream pass without allocating when idle.
func (h *Hub) broadcastPulse(kind string) {
	h.subMu.RLock()
	hasSubs := len(h.subscribers) > 0
	h.subMu.RUnlock()
	if !hasSubs {
		return
	}

	h.mu.RLock()
	snap := h.snapshotLocked(false)
	h.mu.RUnlock()

	payload, err := json.Marshal(sseEnvelope{
		Kind:     kind,
		Snapshot: &snap,
	})
	if err != nil {
		return
	}
	h.broadcastPayload(payload)
}

func (h *Hub) evictOldestPeerLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, p := range h.peers {
		if first || p.LastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = p.LastSeen
			first = false
		}
	}
	if !first {
		delete(h.peers, oldestKey)
	}
}

// Snapshot returns the full metrics state, active trapped peers, and recent event history.
func (h *Hub) Snapshot() Snapshot {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.snapshotLocked(true)
}

func (h *Hub) snapshotLocked(includeEvents bool) Snapshot {
	var recent []Event
	if includeEvents {
		recent = make([]Event, len(h.events))
		copy(recent, h.events)
	}

	peers := make([]TrappedPeer, 0, len(h.peers))
	for _, p := range h.peers {
		peers = append(peers, *p)
	}
	sort.Slice(peers, func(i, j int) bool {
		return peers[i].LastSeen.After(peers[j].LastSeen)
	})
	if len(peers) > 16 {
		peers = peers[:16]
	}

	var abActive, abQuarantined, abPoison uint64
	if h.immuneProvider != nil {
		abActive, abQuarantined, abPoison = h.immuneProvider()
	}
	topP := h.topPersona
	if h.personaProvider != nil {
		if p := h.personaProvider(); p != "" {
			topP = p
		}
	}

	h.subMu.RLock()
	subCount := len(h.subscribers)
	h.subMu.RUnlock()

	return Snapshot{
		UptimeSeconds:            int64(time.Since(h.startedAt).Seconds()),
		ProxyMode:                h.proxyMode,
		TotalRequests:            h.totalRequests.Load(),
		CleanUpstreamPasses:      h.cleanUpstreamPasses.Load(),
		CleanClassified:          h.cleanClassified.Load(),
		UpstreamForwarded:        h.upstreamForwarded.Load(),
		UpstreamHeadersReceived:  h.upstreamHeadersReceived.Load(),
		UpstreamCompleted:        h.upstreamCompleted.Load(),
		ClientAborted:            h.clientAborted.Load(),
		UpstreamErrors:           h.upstreamErrors.Load(),
		LocalDeceptionServed:     h.localDeceptionServed.Load(),
		EgressPolicy:             h.egressPolicy,
		ActiveSSESubscribers:     subCount,
		ActiveTrappedAttackers:   h.activeTrapped.Load(),
		TotalTrappedSessions:     h.totalTrapped.Load(),
		AttackerTimeWastedMS:     h.timeWastedMS.Load(),
		PoWChallengesIssued:      h.powIssued.Load(),
		PoWChallengesSolved:      h.powSolved.Load(),
		PoWEstimatedHashesForced: h.powHashesForced.Load(),
		DecoyArgon2HashesFed:     h.decoyHashesFed.Load(),
		LabyrinthNodesServed:     h.labyrinthNodes.Load(),
		OctopusIllusionsServed:   h.octopusIllusions.Load(),
		CanaryAlerts:             h.canaryAlerts.Load(),
		LockdownActive:           h.lockdownActive.Load(),
		AIBrainMode:              h.brainMode,
		GeminiCalls:              h.geminiCalls.Load(),
		OllamaCalls:              h.ollamaCalls.Load(),
		ProceduralCalls:          h.proceduralCalls.Load(),
		CacheHits:                h.cacheHits.Load(),
		FleetStatus:              h.fleetStatus,
		FleetPeers:               h.fleetPeers,
		FleetSharedBlocks:        h.fleetSharedBlocks.Load(),
		SIEMAlertsDispatched:     h.siemDispatched.Load(),
		AntibodiesActive:         abActive,
		MutationsQuarantined:     abQuarantined,
		PoisonAttemptsBlocked:    abPoison,
		TopPersona:               topP,
		GeminiConfigured:         h.geminiConfigured,
		OllamaConfigured:         h.ollamaConfigured,
		TrappedPeers:             peers,
		RecentEvents:             recent,
	}
}

// ActiveSubscriberCount returns the current number of active SSE subscribers.
func (h *Hub) ActiveSubscriberCount() int {
	h.subMu.RLock()
	n := len(h.subscribers)
	h.subMu.RUnlock()
	return n
}

// SubscribeStream registers a bounded SSE stream (capped at MaxSSESubscribers = 32) and returns an explicit idempotent unsubscribe callback.
func (h *Hub) SubscribeStream(ctx context.Context) (<-chan []byte, func(), error) {
	h.mu.RLock()
	initSnap := h.snapshotLocked(true)
	h.mu.RUnlock()

	initPayload, initErr := json.Marshal(sseEnvelope{Kind: "init", Snapshot: &initSnap})

	h.subMu.Lock()
	if len(h.subscribers) >= h.maxSubscribers {
		h.subMu.Unlock()
		return nil, func() {}, ErrTooManySubscribers
	}
	id := h.nextSubID
	h.nextSubID++
	sub := &sseSubscriber{
		id: id,
		ch: make(chan []byte, 48),
	}
	if initErr == nil {
		sub.ch <- initPayload
	}
	h.subscribers[id] = sub
	h.subMu.Unlock()

	var once sync.Once
	done := make(chan struct{})
	unsubscribe := func() {
		once.Do(func() {
			close(done)
			h.subMu.Lock()
			if existing, ok := h.subscribers[id]; ok {
				delete(h.subscribers, id)
				close(existing.ch)
			}
			h.subMu.Unlock()
		})
	}

	go func() {
		select {
		case <-ctx.Done():
			unsubscribe()
		case <-done:
		}
	}()

	return sub.ch, unsubscribe, nil
}

// Subscribe registers a live SSE stream channel that closes safely under subMu.Lock when ctx is cancelled.
func (h *Hub) Subscribe(ctx context.Context) <-chan []byte {
	ch, _, err := h.SubscribeStream(ctx)
	if err != nil {
		closed := make(chan []byte)
		close(closed)
		return closed
	}
	return ch
}
