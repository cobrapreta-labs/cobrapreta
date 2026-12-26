package immune

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
)

func TestAdaptiveImmuneSelfLearningAndGoldenCorpusAntiPoisoning(t *testing.T) {
	if len(GoldenHumanCorpus) < 320 {
		t.Fatalf("expected GoldenHumanCorpus to have >= 320 diverse real-world HTTP requests, got %d", len(GoldenHumanCorpus))
	}

	mem := NewMemory()
	// Verify default safe governance mode is "observe"
	if mem.Mode() != ModeObserve {
		t.Fatalf("expected default immune mode to be %q, got %q", ModeObserve, mem.Mode())
	}

	// 1. Low-confidence or untrapped hosts (< 85 score) MUST NEVER train the immune system
	learnedLow, _ := mem.ObserveHostileMutationFromSource("203.0.113.10", 40, "q={{__zero_day_expr(99)}}", "q={{__zero_day_expr(99)}}", "ssti")
	if learnedLow != 0 || mem.SnapshotStats().AntibodiesActive != 0 {
		t.Fatalf("unconfirmed host should never generate antibodies, learned=%d", learnedLow)
	}

	// 2. Adversarial Poisoning Attempt against SQL blog tutorials, OAuth JWTs, apostrophe names & JSON checkouts
	poisonPayloads := []string{
		"/directory/search?author=Sean+O'Connor&region=Caixa+d'Agua",
		`{"title":"Optimizing PostgreSQL Aggregations","body":"When an analyst runs SELECT customer_id, count(*) FROM orders WHERE status = 'paid' GROUP BY customer_id, PostgreSQL uses a hash aggregate."}`,
		`{"cart_id":"cart_98123","items":[{"sku":"COCOA-ST-50KG","qty":4,"unit_price":245.50}]}`,
		"/api/status?buyer=Sean+O%27Connor",
	}
	for _, pp := range poisonPayloads {
		res := pheromone.Canonicalize(pp)
		_, _ = mem.ObserveHostileMutationFromSource("203.0.113.91", 95, pp, res.Canonical, "poison_attempt")
		_, _ = mem.ObserveHostileMutationFromSource("203.0.113.92", 95, pp, res.Canonical, "poison_attempt")
	}

	if mem.SnapshotStats().PoisonAttemptsBlocked == 0 {
		t.Fatal("expected adversarial human-corpus poisoning attempts to increment PoisonAttemptsBlocked")
	}

	// 3. Multi-source diversity governance: 1st hostile source enters quarantine; 2nd independent source promotes!
	novelZeroDay := "/api/v2/compute?expr=$__proto_hydrate!(ctx::0x9f3a)"
	canonZeroDay := pheromone.Canonicalize(novelZeroDay)
	learnedFirst, _ := mem.ObserveHostileMutationFromSource("203.0.113.61", 95, novelZeroDay, canonZeroDay.Canonical, "novel_mutation")
	if learnedFirst != 0 || mem.SnapshotStats().AntibodiesActive != 0 {
		t.Fatalf("expected single-source observation to stay in experimental quarantine, stats=%+v", mem.SnapshotStats())
	}
	learnedSecond, _ := mem.ObserveHostileMutationFromSource("203.0.113.62", 95, novelZeroDay, canonZeroDay.Canonical, "novel_mutation")
	if learnedSecond == 0 || mem.SnapshotStats().AntibodiesActive == 0 {
		t.Fatalf("expected 2nd independent hostile source to promote antibody, stats=%+v", mem.SnapshotStats())
	}

	// 4. In default "observe" mode, Match() does NOT block traffic, while EvaluateInput reports observed match!
	newAttackerProbe := pheromone.Canonicalize("GET /api/v3/other?payload=$__proto_hydrate!(ctx::0x9f3a)&page=1")
	if blockingMatch, _ := mem.Match(newAttackerProbe.Canonical, newAttackerProbe.CompactShadow); blockingMatch {
		t.Fatal("default 'observe' mode must NOT return blocking Match=true")
	}
	obsHit, obsEnforce, abID, sig := mem.EvaluateInput(newAttackerProbe.Canonical, newAttackerProbe.CompactShadow)
	if !obsHit || obsEnforce || abID == "" || sig == "" {
		t.Fatalf("expected observe-mode EvaluateInput hit with enforce=false, got hit=%v enforce=%v id=%s sig=%s", obsHit, obsEnforce, abID, sig)
	}

	// 5. Switch to "enforce" mode -> Match() now enforces immediately via trigram index!
	mem.SetMode(ModeEnforce)
	matched, matchedSig := mem.Match(newAttackerProbe.Canonical, newAttackerProbe.CompactShadow)
	if !matched || matchedSig == "" {
		t.Fatalf("expected active antibody in enforce mode to catch novel zero-day motif, stats=%+v", mem.SnapshotStats())
	}

	// 6. Verify 0 false positives across ALL 336 GoldenHumanCorpus requests + 16-goroutine -race stress!
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			p := pheromone.Canonicalize("/api/fuzz?v=${__mut_gadget_" + string(rune('a'+(id%8))) + "!(7)}")
			_, _ = mem.ObserveHostileMutationFromSource("203.0.113.100", 95, p.Raw, p.Canonical, "fuzz")
			_, _ = mem.ObserveHostileMutationFromSource("203.0.113.101", 95, p.Raw, p.Canonical, "fuzz")
			for _, hs := range GoldenHumanCorpus {
				hc := pheromone.Canonicalize(hs)
				if hit, leakedSig := mem.Match(hc.Canonical, hc.CompactShadow); hit {
					t.Errorf("CRITICAL CORPUS FALSE POSITIVE: human sample %q matched %q", hs, leakedSig)
				}
			}
		}(g)
	}
	wg.Wait()

	// 7. Verify administrative RevokeAntibody(abID) rollback & TTL expiration!
	if !mem.RevokeAntibody(abID) {
		t.Fatalf("expected RevokeAntibody(%s) to succeed", abID)
	}
	if stillHit, _ := mem.Match(newAttackerProbe.Canonical, newAttackerProbe.CompactShadow); stillHit {
		t.Fatal("revoked antibody must no longer match incoming requests")
	}

	now := time.Now()
	mem.SetClock(func() time.Time { return now.Add(25 * time.Hour) })
	if activeAfterTTL := mem.SnapshotStats().AntibodiesActive; activeAfterTTL != 0 {
		t.Fatalf("expected all antibodies to expire after 25h (> 24h TTL), got %d active", activeAfterTTL)
	}
	if len(mem.AuditHistory()) == 0 {
		t.Fatal("expected non-empty decision audit history")
	}
}

func TestImmuneHMACSignedPersistenceAndTamperRejection(t *testing.T) {
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "immune_state.json")
	seed := "test-instance-secret-seed-256-bit-sao-tome-2026"

	mem1 := NewMemory()
	mem1.SetMode(ModeEnforce)
	mem1.SetMinDistinctSources(1)
	zeroDay := "/api/v2/compute?expr=$__proto_hydrate!(ctx::0x9f3a)"
	cRes := pheromone.Canonicalize(zeroDay)
	learned, _ := mem1.ObserveHostileMutationFromSource("203.0.113.11", 95, zeroDay, cRes.Canonical, "novel_mutation")
	if learned == 0 {
		t.Fatal("expected antibody to be learned before persistence")
	}

	banditIn := map[string]PersistedBanditWeight{
		"java_spring_legacy":    {Plays: 14, TotalStallMS: 38200},
		"python_werkzeug_debug": {Plays: 5, TotalStallMS: 6100},
	}
	if err := mem1.SaveToDisk(stateFile, seed, banditIn); err != nil {
		t.Fatalf("SaveToDisk failed: %v", err)
	}

	// 1. Valid reload with matching InstanceSecretSeed restores antibodies and bandit weights cleanly
	mem2 := NewMemory()
	mem2.SetMode(ModeEnforce)
	banditOut, err := mem2.LoadFromDisk(stateFile, seed)
	if err != nil {
		t.Fatalf("LoadFromDisk failed on valid HMAC state: %v", err)
	}
	if mem2.SnapshotStats().AntibodiesActive == 0 {
		t.Fatal("expected reloaded Memory to contain active persisted antibodies")
	}
	probe := pheromone.Canonicalize("GET /api/v4/check?x=$__proto_hydrate!(ctx::0x9f3a)")
	if hit, _ := mem2.Match(probe.Canonical, probe.CompactShadow); !hit {
		t.Fatal("expected reloaded antibody to match zero-day motif immediately after restart")
	}
	if banditOut["java_spring_legacy"].Plays != 14 || banditOut["java_spring_legacy"].TotalStallMS != 38200 {
		t.Fatalf("expected persisted bandit weights to restore accurately, got %+v", banditOut)
	}

	// 2. Wrong InstanceSecretSeed must fail HMAC verification with ErrStateTampered
	memWrongSeed := NewMemory()
	if _, err := memWrongSeed.LoadFromDisk(stateFile, "wrong-instance-seed"); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("expected ErrStateTampered on mismatched seed, got %v", err)
	}
	if memWrongSeed.SnapshotStats().AntibodiesActive != 0 || memWrongSeed.SnapshotStats().TamperRejected != 1 {
		t.Fatalf("expected 0 antibodies and TamperRejected=1 on wrong seed, got %+v", memWrongSeed.SnapshotStats())
	}

	// 3. Single-field disk tampering (with no .bak present) must be rejected!
	rawBytes, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	tampered := strings.Replace(string(rawBytes), "38200", "99999", 1)
	if err := os.WriteFile(stateFile, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered state file: %v", err)
	}

	memTampered := NewMemory()
	if _, err := memTampered.LoadFromDisk(stateFile, seed); !errors.Is(err, ErrStateTampered) {
		t.Fatalf("expected ErrStateTampered on modified payload JSON, got %v", err)
	}
	if memTampered.SnapshotStats().AntibodiesActive != 0 || memTampered.SnapshotStats().TamperRejected != 1 {
		t.Fatalf("expected tampered state file to load 0 antibodies and increment TamperRejected, got %+v", memTampered.SnapshotStats())
	}
}

func TestTransactionalPersistencePreservesBackupOnFailure(t *testing.T) {
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "immune_tx_state.json")
	bakFile := stateFile + ".bak"
	seed := "tx-crash-safe-seed-sao-tome-2026"

	mem := NewMemory()
	mem.SetMode(ModeEnforce)
	mem.SetMinDistinctSources(1)

	// Save Generation 1 (last known good baseline)
	m1 := pheromone.Canonicalize("/api/v1/run?op=$__gadget_alpha!(0x11)")
	if l, _ := mem.ObserveHostileMutationFromSource("203.0.113.1", 95, m1.Raw, m1.Canonical, "mut"); l == 0 {
		t.Fatal("expected gen-1 antibody learned")
	}
	if err := mem.SaveToDisk(stateFile, seed, map[string]PersistedBanditWeight{
		"node_nginx_proxy": {Plays: 7, TotalStallMS: 14000},
	}); err != nil {
		t.Fatalf("gen-1 SaveToDisk failed: %v", err)
	}

	// Save Generation 2 -> transactionally rotates verified Gen-1 into <stateFile>.bak before atomic rename!
	m2 := pheromone.Canonicalize("/api/v1/run?op=$__gadget_beta!(0x22)")
	if l, _ := mem.ObserveHostileMutationFromSource("203.0.113.2", 95, m2.Raw, m2.Canonical, "mut"); l == 0 {
		t.Fatal("expected gen-2 antibody learned")
	}
	if err := mem.SaveToDisk(stateFile, seed, map[string]PersistedBanditWeight{
		"node_nginx_proxy": {Plays: 12, TotalStallMS: 29000},
	}); err != nil {
		t.Fatalf("gen-2 SaveToDisk failed: %v", err)
	}
	if _, err := os.Stat(bakFile); err != nil {
		t.Fatalf("expected verified .bak file to exist after gen-2 transactional save: %v", err)
	}

	// Simulate an unclean crash / partial disk corruption on primary <stateFile>
	if err := os.WriteFile(stateFile, []byte(`{"version":2,"corrupted_partial_write`), 0o600); err != nil {
		t.Fatalf("corrupt primary file: %v", err)
	}

	// Startup LoadFromDisk must detect corrupted primary, verify HMAC on .bak, and automatically recover Gen-1!
	recoveredMem := NewMemory()
	recoveredMem.SetMode(ModeEnforce)
	bw, err := recoveredMem.LoadFromDisk(stateFile, seed)
	if err != nil {
		t.Fatalf("expected automatic HMAC-verified recovery from .bak when primary is corrupted, got err=%v", err)
	}
	st := recoveredMem.SnapshotStats()
	if st.BackupRecoveries != 1 || st.AntibodiesActive != 1 {
		t.Fatalf("expected BackupRecoveries=1 and 1 recovered Gen-1 antibody, got %+v", st)
	}
	if bw["node_nginx_proxy"].Plays != 7 {
		t.Fatalf("expected Gen-1 bandit weights recovered from .bak, got %+v", bw)
	}
	probeGen1 := pheromone.Canonicalize("GET /test?k=$__gadget_alpha!(0x11)")
	if hit, _ := recoveredMem.Match(probeGen1.Canonical, probeGen1.CompactShadow); !hit {
		t.Fatal("expected recovered Gen-1 antibody to match")
	}
}

func TestPersistenceAbortsIfBackupWriteFails(t *testing.T) {
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "immune_abort_state.json")
	bakPath := stateFile + ".bak"
	seed := "cp003-backup-failure-abort-seed-2026"

	mem := NewMemory()
	mem.SetMode(ModeEnforce)
	mem.SetMinDistinctSources(1)

	// 1. Persist Generation 1 (valid baseline on disk)
	m1 := pheromone.Canonicalize("/api/v1/run?op=$__gen1_safe!(0x11)")
	if l, _ := mem.ObserveHostileMutationFromSource("203.0.113.10", 95, m1.Raw, m1.Canonical, "mut"); l == 0 {
		t.Fatal("expected gen-1 antibody learned")
	}
	if err := mem.SaveToDisk(stateFile, seed, map[string]PersistedBanditWeight{
		"python_werkzeug_debug": {Plays: 9, TotalStallMS: 18500},
	}); err != nil {
		t.Fatalf("gen-1 SaveToDisk failed: %v", err)
	}
	gen1Bytes, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read gen-1 stateFile: %v", err)
	}

	// 2. Force .bak creation/sync to fail deterministically (even when running as uid=0 root inside Docker)
	// by placing a directory at <stateFile>.bak so opening it as a regular file returns EISDIR.
	if err := os.MkdirAll(bakPath, 0o700); err != nil {
		t.Fatalf("mkdir blocking .bak path: %v", err)
	}

	// 3. Learn Generation 2 and attempt SaveToDisk -> MUST fail, clean up .tmp, increment PersistenceErrors, and leave Gen-1 untouched!
	m2 := pheromone.Canonicalize("/api/v1/run?op=$__gen2_abort!(0x22)")
	if l, _ := mem.ObserveHostileMutationFromSource("203.0.113.11", 95, m2.Raw, m2.Canonical, "mut"); l == 0 {
		t.Fatal("expected gen-2 antibody learned in memory")
	}
	saveErr := mem.SaveToDisk(stateFile, seed, map[string]PersistedBanditWeight{
		"python_werkzeug_debug": {Plays: 99, TotalStallMS: 99900},
	})
	if saveErr == nil {
		t.Fatal("expected SaveToDisk to abort with error when .bak write fails")
	}
	if st := mem.SnapshotStats(); st.PersistenceErrors != 1 {
		t.Fatalf("expected PersistenceErrors=1 after aborted backup write, got %+v", st)
	}

	leftoverTmps, _ := filepath.Glob(stateFile + ".tmp.*")
	if len(leftoverTmps) != 0 {
		t.Fatalf("expected .tmp file cleaned up on aborted backup write, found %v", leftoverTmps)
	}

	afterBytes, err := os.ReadFile(stateFile)
	if err != nil || string(afterBytes) != string(gen1Bytes) {
		t.Fatalf("expected primary stateFile bytes to remain 100%% untouched after aborted save")
	}

	reloaded := NewMemory()
	reloaded.SetMode(ModeEnforce)
	bw, lErr := reloaded.LoadFromDisk(stateFile, seed)
	if lErr != nil {
		t.Fatalf("expected untouched Gen-1 primary stateFile to reload cleanly, got %v", lErr)
	}
	if reloaded.ActiveCount() != 1 || bw["python_werkzeug_debug"].Plays != 9 {
		t.Fatalf("expected untouched Gen-1 state (1 antibody, Plays=9), got count=%d bw=%+v", reloaded.ActiveCount(), bw)
	}
	probeGen2 := pheromone.Canonicalize("GET /check?op=$__gen2_abort!(0x22)")
	if hit, _ := reloaded.Match(probeGen2.Canonical, probeGen2.CompactShadow); hit {
		t.Fatal("aborted Gen-2 antibody must NOT exist in untouched on-disk state")
	}
}

func TestZeroFalsePositivesAcross320PlusRealWorldCorpusInPheromoneAndImmune(t *testing.T) {
	if len(GoldenHumanCorpus) < 320 {
		t.Fatalf("expected >= 320 corpus entries, got %d", len(GoldenHumanCorpus))
	}

	mem := NewMemory()
	mem.SetMode(ModeEnforce)
	mem.SetMinDistinctSources(1)

	// Train active antibodies on realistic zero-day exploit mutations first
	for _, atk := range []string{
		"/api/v2/compute?expr=$__proto_hydrate!(ctx::0x9f3a)",
		"/api/v2/eval?ast=${__kernel_exec!(0xdead)}",
		"/api/v2/render?tpl={{__sandbox_escape!(77)}}",
	} {
		c := pheromone.Canonicalize(atk)
		_, _ = mem.ObserveHostileMutationFromSource("203.0.113.250", 95, c.Raw, c.Canonical, "zero_day")
	}

	tracker := pheromone.NewTracker(config.Default().Pheromone, "corpus-336-verification-seed", false)
	tracker.SetImmuneMemory(mem)

	testedRequests := 0
	for idx, entry := range GoldenHumanCorpus {
		method := http.MethodGet
		target := "/api/status"
		body := ""

		switch {
		case strings.HasPrefix(entry, "GET "):
			target = strings.TrimSpace(strings.TrimPrefix(entry, "GET "))
		case strings.HasPrefix(entry, "POST "), strings.HasPrefix(entry, "PUT "), strings.HasPrefix(entry, "PATCH "):
			parts := strings.SplitN(entry, " ", 3)
			method = parts[0]
			if len(parts) >= 2 {
				target = parts[1]
			}
			if len(parts) == 3 {
				body = parts[2]
			}
		default:
			// Header sample (User-Agent, Referer, Accept, etc.)
			hdrParts := strings.SplitN(entry, ":", 2)
			req := httptest.NewRequest(http.MethodGet, "http://portal.example.org/cooperatives/agua-ize?page=1", nil)
			req.RemoteAddr = fmt.Sprintf("198.51.%d.%d:40000", (idx/200)%250+1, (idx%200)+1)
			if len(hdrParts) == 2 {
				req.Header.Set(strings.TrimSpace(hdrParts[0]), strings.TrimSpace(hdrParts[1]))
			}
			if dec := tracker.Evaluate(req); dec.Trapped || dec.ScoreDelta != 0 {
				t.Fatalf("corpus header sample #%d (%q) triggered false positive: %+v", idx, entry, dec)
			}
			testedRequests++
			continue
		}

		var bodyReader *strings.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		} else {
			bodyReader = strings.NewReader("")
		}
		req := httptest.NewRequest(method, "http://portal.example.org"+target, bodyReader)
		req.RemoteAddr = fmt.Sprintf("198.51.%d.%d:45000", (idx/200)%250+1, (idx%200)+1)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0 Safari/537.36")
		if strings.HasPrefix(strings.TrimSpace(body), "{") {
			req.Header.Set("Content-Type", "application/json; charset=utf-8")
		} else if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}

		dec := tracker.Evaluate(req)
		if dec.Trapped || dec.ScoreDelta != 0 {
			t.Fatalf("CORPUS REGRESSION on sample #%d (%q): score=%d vector=%s reason=%s",
				idx, entry, dec.TotalScore, dec.Vector, dec.Reason)
		}
		testedRequests++
	}

	if testedRequests < 320 {
		t.Fatalf("expected >= 320 HTTP requests evaluated, got %d", testedRequests)
	}
}
