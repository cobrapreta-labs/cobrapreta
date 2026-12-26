package immune

import (
	"container/list"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
)

const (
	MaxActiveAntibodies = 2048
	MaxAuditEntries     = 256
	MinLearnHostScore   = 85
	MinAntibodyLen      = 6
	MaxAntibodyLen      = 48

	ModeObserve = "observe"
	ModeEnforce = "enforce"
)

// ErrStateTampered is returned when an immune state file (and any .bak fallback) fails HMAC-SHA256 verification.
var ErrStateTampered = errors.New("immune state HMAC-SHA256 verification failed: tampered file or mismatched instance seed")

// PersistedBanditWeight stores empirical mimic persona time-sink weights inside the HMAC-signed state file.
type PersistedBanditWeight struct {
	Plays        uint64 `json:"plays"`
	TotalStallMS uint64 `json:"total_stall_ms"`
}

// AuditEntry records a governance lifecycle decision (quarantined, promoted, observed_match, enforced_match, expired, revoked, poison_blocked).
type AuditEntry struct {
	Timestamp  time.Time `json:"timestamp"`
	AntibodyID string    `json:"antibody_id,omitempty"`
	Signature  string    `json:"signature"`
	Action     string    `json:"action"`
	Source     string    `json:"source,omitempty"`
	Mode       string    `json:"mode"`
	Reason     string    `json:"reason,omitempty"`
}

// AntibodyInfo describes an active self-learned antibody for administrative inspection or rollback.
type AntibodyInfo struct {
	ID        string    `json:"id"`
	Signature string    `json:"signature"`
	Vector    string    `json:"vector"`
	Hits      uint64    `json:"hits"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type persistedAntibody struct {
	ID        string    `json:"id"`
	Signature string    `json:"signature"`
	Vector    string    `json:"vector"`
	Hits      uint64    `json:"hits"`
	CreatedAt time.Time `json:"created_at,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

type persistedPayload struct {
	Mode          string                           `json:"mode,omitempty"`
	Antibodies    []persistedAntibody              `json:"antibodies"`
	Revoked       []string                         `json:"revoked,omitempty"`
	BanditWeights map[string]PersistedBanditWeight `json:"bandit_weights,omitempty"`
}

type signedStateEnvelope struct {
	Version    int             `json:"version"`
	SavedAtUTC string          `json:"saved_at_utc"`
	Payload    json.RawMessage `json:"payload"`
	HMACSHA256 string          `json:"hmac_sha256"`
}

// Stats reports the live state of the Poison-Resistant Adaptive Immune Memory.
type Stats struct {
	Mode                  string `json:"mode"`
	AntibodiesActive      uint64 `json:"antibodies_active"`
	MutationsQuarantined  uint64 `json:"mutations_quarantined"`
	PoisonAttemptsBlocked uint64 `json:"poison_attempts_blocked"`
	AntibodyHits          uint64 `json:"antibody_hits"`
	ObservedHits          uint64 `json:"observed_hits"`
	AntibodiesExpired     uint64 `json:"antibodies_expired"`
	AntibodiesRevoked     uint64 `json:"antibodies_revoked"`
	TamperRejected        uint64 `json:"tamper_rejected"`
	BackupRecoveries      uint64 `json:"backup_recoveries"`
	PersistenceErrors     uint64 `json:"persistence_errors"`
}

type antibodyEntry struct {
	id         string
	signature  string
	vector     string
	hits       uint64
	anchorTri  uint32
	createdAt  time.Time
	expiresAt  time.Time
}

type quarantineState struct {
	sources   map[string]struct{}
	totalObs  int
	firstSeen time.Time
}

var exploitPunctLUT = func() [256]bool {
	var lut [256]bool
	const syntaxChars = `'$(){}[];|<>` + "`" + `\!*%^~:@`
	for i := 0; i < len(syntaxChars); i++ {
		lut[syntaxChars[i]] = true
	}
	return lut
}()

// Memory implements CobraPreta's Poison-Resistant Self-Learning Adaptive Immune System with:
//   - 3-byte trigram anchor index + O(1) punctuation LUT pre-filter (CP-004),
//   - Safe Observe-First default governance, multi-source diversity, TTL expiry, audit log & RevokeAntibody rollback (CP-006),
//   - Crash-safe transactional fsync + read-back verified .tmp -> .bak persistence (CP-003),
//   - 336-sample GoldenHumanCorpus anti-poisoning guard.
type Memory struct {
	goldenCanonical []string
	goldenCompact   []string

	activeAtomic     atomic.Uint64
	quarantinedCount atomic.Uint64
	poisonBlocked    atomic.Uint64
	antibodyHits     atomic.Uint64
	observedHits     atomic.Uint64
	expiredCount     atomic.Uint64
	revokedCount     atomic.Uint64
	tamperRejected   atomic.Uint64
	backupRecoveries atomic.Uint64
	persistErrors    atomic.Uint64

	mu                 sync.RWMutex
	mode               string
	ttl                time.Duration
	minDistinctSources int
	nowFunc            func() time.Time
	lru                *list.List
	antibodies         map[string]*list.Element
	byID               map[string]*list.Element
	anchorIndex        map[uint32][]*antibodyEntry
	quarantine         map[string]*quarantineState
	revoked            map[string]struct{}
	auditLog           []AuditEntry
}

// NewMemory initializes the Adaptive Immune Engine in safe "observe" mode with a 24h TTL, 2-source promotion threshold,
// and pre-normalized 336-sample GoldenHumanCorpus.
func NewMemory() *Memory {
	gCanon := make([]string, 0, len(GoldenHumanCorpus))
	gCompact := make([]string, 0, len(GoldenHumanCorpus))
	for _, sample := range GoldenHumanCorpus {
		res := pheromone.Canonicalize(sample)
		gCanon = append(gCanon, res.Canonical)
		if res.CompactShadow != "" {
			gCompact = append(gCompact, res.CompactShadow)
		}
	}
	return &Memory{
		goldenCanonical:    gCanon,
		goldenCompact:      gCompact,
		mode:               ModeObserve,
		ttl:                24 * time.Hour,
		minDistinctSources: 2,
		nowFunc:            time.Now,
		lru:                list.New(),
		antibodies:         make(map[string]*list.Element),
		byID:               make(map[string]*list.Element),
		anchorIndex:        make(map[uint32][]*antibodyEntry),
		quarantine:         make(map[string]*quarantineState),
		revoked:            make(map[string]struct{}),
		auditLog:           make([]AuditEntry, 0, 64),
	}
}

// SetMode configures "observe" (default audit-only mode) or "enforce" (live antibody blocking).
func (m *Memory) SetMode(mode string) {
	m.mu.Lock()
	if strings.EqualFold(strings.TrimSpace(mode), ModeEnforce) {
		m.mode = ModeEnforce
	} else {
		m.mode = ModeObserve
	}
	m.mu.Unlock()
}

// Mode returns the current governance mode ("observe" or "enforce").
func (m *Memory) Mode() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mode
}

// SetTTL sets the automatic expiration duration for active antibodies (default 24h).
func (m *Memory) SetTTL(d time.Duration) {
	if d <= 0 {
		d = 24 * time.Hour
	}
	m.mu.Lock()
	m.ttl = d
	m.mu.Unlock()
}

// SetMinDistinctSources configures how many distinct hostile sources/sessions must exhibit a candidate motif before promotion (default 2).
func (m *Memory) SetMinDistinctSources(n int) {
	if n < 1 {
		n = 1
	}
	m.mu.Lock()
	m.minDistinctSources = n
	m.mu.Unlock()
}

// SetClock overrides the internal time source for deterministic TTL expiration unit tests.
func (m *Memory) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	m.mu.Lock()
	m.nowFunc = fn
	m.mu.Unlock()
}

// ActiveCount returns the exact live number of non-expired active antibodies currently indexed.
func (m *Memory) ActiveCount() int {
	m.mu.Lock()
	m.pruneExpiredLocked(m.nowFunc())
	n := len(m.antibodies)
	m.activeAtomic.Store(uint64(n))
	m.mu.Unlock()
	return n
}

// SnapshotStats returns atomic counters and live antibody count (pruning any expired TTL entries).
func (m *Memory) SnapshotStats() Stats {
	m.mu.Lock()
	m.pruneExpiredLocked(m.nowFunc())
	active := uint64(len(m.antibodies))
	mode := m.mode
	m.activeAtomic.Store(active)
	m.mu.Unlock()

	return Stats{
		Mode:                  mode,
		AntibodiesActive:      active,
		MutationsQuarantined:  m.quarantinedCount.Load(),
		PoisonAttemptsBlocked: m.poisonBlocked.Load(),
		AntibodyHits:          m.antibodyHits.Load(),
		ObservedHits:          m.observedHits.Load(),
		AntibodiesExpired:     m.expiredCount.Load(),
		AntibodiesRevoked:     m.revokedCount.Load(),
		TamperRejected:        m.tamperRejected.Load(),
		BackupRecoveries:      m.backupRecoveries.Load(),
		PersistenceErrors:     m.persistErrors.Load(),
	}
}

// AuditHistory returns a chronological copy of recent governance decisions.
func (m *Memory) AuditHistory() []AuditEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AuditEntry, len(m.auditLog))
	copy(out, m.auditLog)
	return out
}

// ActiveAntibodies returns metadata for all currently active non-expired antibodies.
func (m *Memory) ActiveAntibodies() []AntibodyInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked(m.nowFunc())
	out := make([]AntibodyInfo, 0, len(m.antibodies))
	for el := m.lru.Front(); el != nil; el = el.Next() {
		e := el.Value.(*antibodyEntry)
		out = append(out, AntibodyInfo{
			ID:        e.id,
			Signature: e.signature,
			Vector:    e.vector,
			Hits:      e.hits,
			CreatedAt: e.createdAt,
			ExpiresAt: e.expiresAt,
		})
	}
	return out
}

// RevokeAntibody immediately deactivates an antibody by its ID (e.g. "ab_a1b2c3d4") or exact signature,
// removes it from the trigram index, records an audit event, and blocks re-activation.
func (m *Memory) RevokeAntibody(idOrSignature string) bool {
	target := strings.TrimSpace(idOrSignature)
	if target == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	el, ok := m.byID[target]
	if !ok {
		el, ok = m.antibodies[target]
	}
	if !ok {
		return false
	}

	entry := el.Value.(*antibodyEntry)
	m.removeEntryLocked(el)
	m.revoked[entry.signature] = struct{}{}
	delete(m.quarantine, entry.signature)
	m.revokedCount.Add(1)
	m.recordAuditLocked(entry.id, entry.signature, "revoked", "local_admin", "manual administrative rollback")
	return true
}

// EvaluateInput uses the punctuation LUT + 3-byte trigram anchor index to test input in sub-microsecond time.
// Returns (matched, shouldEnforce, antibodyID, signature).
func (m *Memory) EvaluateInput(canonicalInput, compactShadow string) (bool, bool, string, string) {
	if len(canonicalInput) < MinAntibodyLen || m.activeAtomic.Load() == 0 {
		return false, false, "", ""
	}
	// Fast lock-free LUT pre-filter: every antibody contains >= 1 exploit punctuation byte.
	if !hasExploitPunctFast(canonicalInput) && !hasExploitPunctFast(compactShadow) {
		return false, false, "", ""
	}

	m.mu.RLock()
	if len(m.antibodies) == 0 {
		m.mu.RUnlock()
		return false, false, "", ""
	}
	now := m.nowFunc()
	mode := m.mode

	hitEntry := m.matchIndexedLocked(canonicalInput, now)
	if hitEntry == nil && compactShadow != "" && compactShadow != canonicalInput {
		hitEntry = m.matchIndexedLocked(compactShadow, now)
	}
	var hitID, hitSig string
	if hitEntry != nil {
		hitID = hitEntry.id
		hitSig = hitEntry.signature
	}
	m.mu.RUnlock()

	if hitSig == "" {
		return false, false, "", ""
	}

	if mode == ModeEnforce {
		m.antibodyHits.Add(1)
		return true, true, hitID, hitSig
	}
	m.observedHits.Add(1)
	return true, false, hitID, hitSig
}

// Match implements pheromone.AntibodyMatcher: returns true ONLY when an active antibody matches AND mode == "enforce".
// In default "observe" mode, matches increment ObservedHits without diverting live traffic.
func (m *Memory) Match(canonicalInput, compactShadow string) (matched bool, signature string) {
	hit, enforce, _, sig := m.EvaluateInput(canonicalInput, compactShadow)
	if hit && enforce {
		return true, sig
	}
	return false, ""
}

func (m *Memory) matchIndexedLocked(haystack string, now time.Time) *antibodyEntry {
	n := len(haystack)
	if n < 3 {
		return nil
	}
	// Slide 3-byte window; probe map ONLY on trigrams containing exploit punctuation
	var lastTri uint32 = 0xFFFFFFFF
	for i := 0; i <= n-3; i++ {
		b0, b1, b2 := haystack[i], haystack[i+1], haystack[i+2]
		if !exploitPunctLUT[b0] && !exploitPunctLUT[b1] && !exploitPunctLUT[b2] {
			continue
		}
		tri := packTrigram(b0, b1, b2)
		if tri == lastTri {
			continue
		}
		lastTri = tri
		bucket, ok := m.anchorIndex[tri]
		if !ok {
			continue
		}
		for _, cand := range bucket {
			if !cand.expiresAt.IsZero() && now.After(cand.expiresAt) {
				continue
			}
			if strings.Contains(haystack, cand.signature) {
				return cand
			}
		}
	}
	return nil
}

// ObserveHostileMutation delegates to ObserveHostileMutationFromSource using a unique observation token when sourceID is omitted.
func (m *Memory) ObserveHostileMutation(hostScore int, rawPayload, canonicalPayload, vectorHint string) (learned int, rejected int) {
	return m.ObserveHostileMutationFromSource("", hostScore, rawPayload, canonicalPayload, vectorHint)
}

// ObserveHostileMutationFromSource evaluates mutated payloads from confirmed hostile hosts (hostScore >= 85)
// against the 336-sample GoldenHumanCorpus and promotes motifs once multi-source diversity criteria are satisfied.
func (m *Memory) ObserveHostileMutationFromSource(sourceID string, hostScore int, rawPayload, canonicalPayload, vectorHint string) (learned int, rejected int) {
	if hostScore < MinLearnHostScore {
		return 0, 0
	}
	source := strings.TrimSpace(canonicalPayload)
	if source == "" {
		source = pheromone.Canonicalize(rawPayload).Canonical
	}
	if len(source) < MinAntibodyLen {
		return 0, 0
	}

	candidates := extractCandidateMotifs(source)
	if len(candidates) == 0 {
		return 0, 0
	}

	for _, cand := range candidates {
		if m.collidesWithGoldenHumanCorpus(cand) {
			m.poisonBlocked.Add(1)
			rejected++
			m.mu.Lock()
			m.recordAuditLocked("", cand, "poison_blocked", sourceID, "collided with GoldenHumanCorpus")
			m.mu.Unlock()
			continue
		}

		m.mu.Lock()
		now := m.nowFunc()
		m.pruneExpiredLocked(now)

		if _, isRevoked := m.revoked[cand]; isRevoked {
			m.mu.Unlock()
			continue
		}
		if el, exists := m.antibodies[cand]; exists {
			m.lru.MoveToFront(el)
			el.Value.(*antibodyEntry).expiresAt = now.Add(m.ttl)
			m.mu.Unlock()
			continue
		}

		qs, exists := m.quarantine[cand]
		if !exists {
			if len(m.quarantine) >= MaxActiveAntibodies*2 {
				for k := range m.quarantine {
					delete(m.quarantine, k)
					break
				}
			}
			qs = &quarantineState{
				sources:   make(map[string]struct{}, 4),
				firstSeen: now,
			}
			m.quarantine[cand] = qs
			m.quarantinedCount.Add(1)
			m.recordAuditLocked("", cand, "quarantined", sourceID, "entered experimental quarantine")
		}
		qs.totalObs++
		srcKey := strings.TrimSpace(sourceID)
		if srcKey == "" {
			srcKey = fmt.Sprintf("anon_%d", qs.totalObs)
		}
		if len(qs.sources) < 16 {
			qs.sources[srcKey] = struct{}{}
		}

		distinctSources := len(qs.sources)
		readyToPromote := distinctSources >= m.minDistinctSources && (hasHighEntropyExploitSyntax(cand) || qs.totalObs >= 2)
		if readyToPromote {
			entry := m.insertAntibodyLocked(cand, vectorHint, 0, now, now.Add(m.ttl))
			delete(m.quarantine, cand)
			m.recordAuditLocked(entry.id, cand, "promoted", srcKey, fmt.Sprintf("promoted after %d distinct source(s)", distinctSources))
			learned++
		}
		m.mu.Unlock()
	}

	return learned, rejected
}

func (m *Memory) insertAntibodyLocked(sig, vector string, hits uint64, createdAt, expiresAt time.Time) *antibodyEntry {
	if len(m.antibodies) >= MaxActiveAntibodies {
		if tail := m.lru.Back(); tail != nil {
			m.removeEntryLocked(tail)
		}
	}
	id := deriveAntibodyID(sig)
	tri := selectAnchorTrigram(sig)
	entry := &antibodyEntry{
		id:        id,
		signature: sig,
		vector:    vector,
		hits:      hits,
		anchorTri: tri,
		createdAt: createdAt,
		expiresAt: expiresAt,
	}
	el := m.lru.PushFront(entry)
	m.antibodies[sig] = el
	m.byID[id] = el
	m.anchorIndex[tri] = append(m.anchorIndex[tri], entry)
	m.activeAtomic.Store(uint64(len(m.antibodies)))
	return entry
}

func (m *Memory) removeEntryLocked(el *list.Element) {
	if el == nil {
		return
	}
	entry := el.Value.(*antibodyEntry)
	m.lru.Remove(el)
	delete(m.antibodies, entry.signature)
	delete(m.byID, entry.id)

	bucket := m.anchorIndex[entry.anchorTri]
	for i, item := range bucket {
		if item == entry {
			bucket[i] = bucket[len(bucket)-1]
			bucket[len(bucket)-1] = nil
			bucket = bucket[:len(bucket)-1]
			break
		}
	}
	if len(bucket) == 0 {
		delete(m.anchorIndex, entry.anchorTri)
	} else {
		m.anchorIndex[entry.anchorTri] = bucket
	}
	m.activeAtomic.Store(uint64(len(m.antibodies)))
}

func (m *Memory) pruneExpiredLocked(now time.Time) {
	for el := m.lru.Back(); el != nil; {
		prev := el.Prev()
		entry := el.Value.(*antibodyEntry)
		if !entry.expiresAt.IsZero() && now.After(entry.expiresAt) {
			m.removeEntryLocked(el)
			m.expiredCount.Add(1)
			m.recordAuditLocked(entry.id, entry.signature, "expired", "ttl_gc", "24h TTL expired")
		}
		el = prev
	}
}

func (m *Memory) recordAuditLocked(id, sig, action, src, reason string) {
	ev := AuditEntry{
		Timestamp:  m.nowFunc().UTC(),
		AntibodyID: id,
		Signature:  sig,
		Action:     action,
		Source:     src,
		Mode:       m.mode,
		Reason:     reason,
	}
	if len(m.auditLog) >= MaxAuditEntries {
		copy(m.auditLog, m.auditLog[1:])
		m.auditLog[len(m.auditLog)-1] = ev
	} else {
		m.auditLog = append(m.auditLog, ev)
	}
}

func deriveAntibodyID(sig string) string {
	sum := sha256.Sum256([]byte("cobrapreta-ab:" + sig))
	return "ab_" + hex.EncodeToString(sum[:4])
}

func packTrigram(b0, b1, b2 byte) uint32 {
	return (uint32(b0) << 16) | (uint32(b1) << 8) | uint32(b2)
}

func selectAnchorTrigram(sig string) uint32 {
	// Prefer a 3-byte window containing >= 2 exploit punctuation bytes (maximum selectivity), else >= 1 punctuation byte.
	bestTri := packTrigram(sig[0], sig[1], sig[2])
	bestScore := -1
	for i := 0; i <= len(sig)-3; i++ {
		score := 0
		if exploitPunctLUT[sig[i]] {
			score += 2
		}
		if exploitPunctLUT[sig[i+1]] {
			score += 2
		}
		if exploitPunctLUT[sig[i+2]] {
			score += 2
		}
		if score > bestScore {
			bestScore = score
			bestTri = packTrigram(sig[i], sig[i+1], sig[i+2])
		}
	}
	return bestTri
}

func hasExploitPunctFast(s string) bool {
	for i := 0; i < len(s); i++ {
		if exploitPunctLUT[s[i]] {
			return true
		}
	}
	return false
}

func computeStateHMAC(secretSeed string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte("immune-state-v1:"+secretSeed))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func verifyAndDecodeEnvelope(raw []byte, secretSeed string) (persistedPayload, error) {
	var env signedStateEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || len(env.Payload) == 0 || env.HMACSHA256 == "" {
		return persistedPayload{}, ErrStateTampered
	}
	expectedMAC := computeStateHMAC(secretSeed, env.Payload)
	if !hmac.Equal([]byte(strings.ToLower(strings.TrimSpace(env.HMACSHA256))), []byte(expectedMAC)) {
		return persistedPayload{}, ErrStateTampered
	}
	var decoded persistedPayload
	if err := json.Unmarshal(env.Payload, &decoded); err != nil {
		return persistedPayload{}, ErrStateTampered
	}
	return decoded, nil
}

func writeSyncedFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, wErr := f.Write(data); wErr != nil {
		_ = f.Close()
		return wErr
	}
	if sErr := f.Sync(); sErr != nil {
		_ = f.Close()
		return sErr
	}
	return f.Close()
}

// SaveToDisk executes a crash-safe transactional write (CP-003):
//  1. Writes signed JSON to <path>.tmp and calls f.Sync() + f.Close().
//  2. Reads back <path>.tmp and verifies its HMAC-SHA256 signature before touching <path>.
//  3. Rotates any existing HMAC-valid <path> to <path>.bak (synced) to preserve last-known-good state.
//  4. Atomically replaces <path> via os.Rename without ever unlinking <path> beforehand.
func (m *Memory) SaveToDisk(path, secretSeed string, bandit map[string]PersistedBanditWeight) error {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil
	}
	if strings.TrimSpace(secretSeed) == "" {
		return errors.New("secretSeed is required for HMAC-signed immune persistence")
	}

	m.mu.Lock()
	now := m.nowFunc()
	m.pruneExpiredLocked(now)
	items := make([]persistedAntibody, 0, len(m.antibodies))
	for el := m.lru.Back(); el != nil; el = el.Prev() {
		entry := el.Value.(*antibodyEntry)
		items = append(items, persistedAntibody{
			ID:        entry.id,
			Signature: entry.signature,
			Vector:    entry.vector,
			Hits:      entry.hits,
			CreatedAt: entry.createdAt,
			ExpiresAt: entry.expiresAt,
		})
	}
	revokedList := make([]string, 0, len(m.revoked))
	for r := range m.revoked {
		revokedList = append(revokedList, r)
	}
	mode := m.mode
	m.mu.Unlock()

	payloadBytes, err := json.Marshal(persistedPayload{
		Mode:          mode,
		Antibodies:    items,
		Revoked:       revokedList,
		BanditWeights: bandit,
	})
	if err != nil {
		return fmt.Errorf("marshal immune payload: %w", err)
	}

	env := signedStateEnvelope{
		Version:    2,
		SavedAtUTC: now.UTC().Format(time.RFC3339),
		Payload:    payloadBytes,
		HMACSHA256: computeStateHMAC(secretSeed, payloadBytes),
	}
	rawOut, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshal signed immune envelope: %w", err)
	}

	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		m.persistErrors.Add(1)
		return fmt.Errorf("create immune state dir: %w", err)
	}

	tmpPath := fmt.Sprintf("%s.tmp.%d", cleanPath, os.Getpid())
	if err := writeSyncedFile(tmpPath, rawOut); err != nil {
		_ = os.Remove(tmpPath)
		m.persistErrors.Add(1)
		return fmt.Errorf("write synced immune temp state: %w", err)
	}

	// Step 2: Mandatory read-back HMAC verification on <path>.tmp BEFORE touching live state
	verifyBack, rErr := os.ReadFile(tmpPath)
	if rErr != nil {
		_ = os.Remove(tmpPath)
		m.persistErrors.Add(1)
		return fmt.Errorf("read-back verify temp state: %w", rErr)
	}
	if _, vErr := verifyAndDecodeEnvelope(verifyBack, secretSeed); vErr != nil {
		_ = os.Remove(tmpPath)
		m.persistErrors.Add(1)
		return fmt.Errorf("temp state failed HMAC read-back verification: %w", vErr)
	}

	// Step 3: Preserve existing valid <path> as synced <path>.bak before atomic replacement.
	// Never discard backup write failures when a valid prior state exists (CP-003).
	prevBytes, prevErr := os.ReadFile(cleanPath)
	if prevErr != nil && !errors.Is(prevErr, os.ErrNotExist) {
		_ = os.Remove(tmpPath)
		m.persistErrors.Add(1)
		log.Printf("[cobrapreta/immune] persistence aborted: failed reading existing state %s: %v", cleanPath, prevErr)
		return fmt.Errorf("read existing immune state before backup: %w", prevErr)
	}
	if prevErr == nil {
		if _, prevValidErr := verifyAndDecodeEnvelope(prevBytes, secretSeed); prevValidErr == nil {
			if bakErr := writeSyncedFile(cleanPath+".bak", prevBytes); bakErr != nil {
				_ = os.Remove(tmpPath)
				m.persistErrors.Add(1)
				log.Printf("[cobrapreta/immune] persistence aborted: failed syncing backup %s.bak: %v", cleanPath, bakErr)
				return fmt.Errorf("write synced immune backup %s.bak: %w", cleanPath, bakErr)
			}
		}
	}

	// Step 4: Atomic rename (never unlink cleanPath beforehand)
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		_ = os.Remove(tmpPath)
		m.persistErrors.Add(1)
		return fmt.Errorf("atomic rename immune state: %w", err)
	}
	return nil
}

// LoadFromDisk verifies the HMAC-SHA256 signature of <path>, automatically recovering from <path>.bak
// if <path> is missing or corrupted after an unclean power loss.
func (m *Memory) LoadFromDisk(path, secretSeed string) (map[string]PersistedBanditWeight, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil, nil
	}
	if strings.TrimSpace(secretSeed) == "" {
		return nil, errors.New("secretSeed is required to verify HMAC-signed immune state")
	}

	bakPath := cleanPath + ".bak"
	var decoded persistedPayload
	primaryMissing := false

	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read immune state: %w", err)
		}
		primaryMissing = true
	} else {
		var vErr error
		decoded, vErr = verifyAndDecodeEnvelope(raw, secretSeed)
		if vErr != nil {
			m.tamperRejected.Add(1)
			// Attempt automatic recovery from verified <path>.bak
			bakRaw, bakReadErr := os.ReadFile(bakPath)
			if bakReadErr != nil {
				return nil, ErrStateTampered
			}
			bakDecoded, bakVerifyErr := verifyAndDecodeEnvelope(bakRaw, secretSeed)
			if bakVerifyErr != nil {
				m.tamperRejected.Add(1)
				return nil, ErrStateTampered
			}
			decoded = bakDecoded
			m.backupRecoveries.Add(1)
		}
	}

	if primaryMissing {
		bakRaw, bakReadErr := os.ReadFile(bakPath)
		if bakReadErr != nil {
			if errors.Is(bakReadErr, os.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("read backup immune state: %w", bakReadErr)
		}
		bakDecoded, bakVerifyErr := verifyAndDecodeEnvelope(bakRaw, secretSeed)
		if bakVerifyErr != nil {
			m.tamperRejected.Add(1)
			return nil, ErrStateTampered
		}
		decoded = bakDecoded
		m.backupRecoveries.Add(1)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFunc()
	for _, rev := range decoded.Revoked {
		if rev != "" {
			m.revoked[rev] = struct{}{}
		}
	}
	for _, ab := range decoded.Antibodies {
		sig := strings.TrimSpace(ab.Signature)
		if sig == "" || len(sig) > MaxAntibodyLen || m.collidesWithGoldenHumanCorpus(sig) {
			m.poisonBlocked.Add(1)
			continue
		}
		if _, isRev := m.revoked[sig]; isRev {
			continue
		}
		exp := ab.ExpiresAt
		if exp.IsZero() {
			exp = now.Add(m.ttl)
		}
		if now.After(exp) {
			m.expiredCount.Add(1)
			continue
		}
		created := ab.CreatedAt
		if created.IsZero() {
			created = now
		}
		if existing, ok := m.antibodies[sig]; ok {
			m.lru.MoveToFront(existing)
			continue
		}
		m.insertAntibodyLocked(sig, ab.Vector, ab.Hits, created, exp)
	}
	return decoded.BanditWeights, nil
}

func (m *Memory) collidesWithGoldenHumanCorpus(candidate string) bool {
	if len(candidate) < MinAntibodyLen || isPureAlphaOrDigits(candidate) {
		return true
	}
	compactCand := strings.ReplaceAll(candidate, " ", "")
	for _, human := range m.goldenCanonical {
		if strings.Contains(human, candidate) {
			return true
		}
	}
	if len(compactCand) >= MinAntibodyLen {
		for _, hComp := range m.goldenCompact {
			if strings.Contains(hComp, compactCand) {
				return true
			}
		}
	}
	return false
}

// extractCandidateMotifs tokenizes canonicalized hostile input into bounded structural n-grams containing exploit operators.
func extractCandidateMotifs(canonical string) []string {
	focus := canonical
	if qIdx := strings.IndexByte(focus, '?'); qIdx >= 0 && qIdx+1 < len(focus) {
		focus = focus[qIdx+1:]
	}

	seen := make(map[string]struct{}, 8)
	out := make([]string, 0, 8)

	addCandidate := func(tok string) {
		cleaned := strings.TrimSpace(tok)
		if idx := strings.IndexByte(cleaned, '='); idx > 0 && isSimpleIdentifier(cleaned[:idx]) && idx+1 < len(cleaned) {
			valOnly := strings.TrimSpace(cleaned[idx+1:])
			if len(valOnly) >= MinAntibodyLen {
				cleaned = valOnly
			}
		}
		if len(cleaned) > MaxAntibodyLen {
			cleaned = cleaned[:MaxAntibodyLen]
		}
		if len(cleaned) < MinAntibodyLen || !hasExploitPunctFast(cleaned) {
			return
		}
		if _, exists := seen[cleaned]; !exists {
			seen[cleaned] = struct{}{}
			out = append(out, cleaned)
		}
	}

	// Split query segments on '&' first so bigrams never synthesize artificial spaces across distinct query parameters.
	segments := strings.Split(focus, "&")
	for _, seg := range segments {
		if len(out) >= 8 {
			break
		}
		segTokens := strings.Fields(seg)
		for i := 0; i < len(segTokens) && len(out) < 8; i++ {
			addCandidate(segTokens[i])
			if i+1 < len(segTokens) {
				bigram := segTokens[i] + " " + segTokens[i+1]
				if len(bigram) <= MaxAntibodyLen {
					addCandidate(bigram)
				}
			}
		}
	}
	return out
}

func hasHighEntropyExploitSyntax(s string) bool {
	count := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '$', '{', '}', '(', ')', ';', '|', '`', '\'', '<', '>', '\\', '!':
			count++
		}
	}
	return count >= 2
}

func isPureAlphaOrDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLet := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDig := c >= '0' && c <= '9'
		if !isLet && !isDig && c != '-' && c != '_' && c != '.' && c != '/' {
			return false
		}
	}
	return true
}

func isSimpleIdentifier(s string) bool {
	if len(s) == 0 || len(s) > 24 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}
