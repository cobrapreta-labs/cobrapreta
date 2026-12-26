package funnelweb

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
)

func TestFractalLabyrinthDeterminismAndStealthArtifacts(t *testing.T) {
	lab := NewLabyrinth(config.FunnelWebConfig{
		MaxConcurrentTarpits:     8,
		MaxPerFingerprintTarpits: 2,
		ChunkDelayMS:             15,
		JitterMS:                 5,
		MaxStreamChunks:          4,
		LinksPerNode:             5,
	}, "funnelweb-deterministic-seed")

	nodeA := lab.GenerateNode("/vault_prod_2026/")
	nodeB := lab.GenerateNode("/vault_prod_2026/")
	if nodeA.ETag != nodeB.ETag || !bytes.Equal(nodeA.Body, nodeB.Body) {
		t.Fatal("expected deterministic fractal directory output across revisits")
	}

	nodeC := lab.GenerateNode("/vault_prod_2026/k8s_secrets_backup_1a2b/")
	if bytes.Equal(nodeA.Body, nodeC.Body) {
		t.Fatal("expected child fractal directory to differ from parent")
	}

	artA := lab.GenerateNode("/vault_prod_2026/prod_vault_dump_a1b2c3.sql.gz")
	artB := lab.GenerateNode("/vault_prod_2026/prod_vault_dump_a1b2c3.sql.gz")
	if !artA.IsArtifact || !bytes.Equal(artA.Body, artB.Body) {
		t.Fatal("expected deterministic archive stream")
	}
	for _, banned := range []string{"cp-stp", "canary", "cobrapreta", "decoy"} {
		if strings.Contains(strings.ToLower(string(artA.Body)), banned) {
			t.Fatalf("Kerckhoffs violation in archive artifact: found %q", banned)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.invalid/vault_prod_2026/", nil)
	rec := httptest.NewRecorder()
	elapsed, isArt := lab.ServeForClient(rec, req, "fp_single")
	if isArt || elapsed < 25*time.Millisecond || !bytes.Equal(rec.Body.Bytes(), nodeA.Body) {
		t.Fatalf("unexpected tarpit stream result: isArt=%v elapsed=%v", isArt, elapsed)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	recCancel := httptest.NewRecorder()
	if abortElapsed := lab.StreamTarpitForClient(ctx, recCancel, http.StatusOK, nodeA.Body, "fp_abort", "/abort"); abortElapsed > 50*time.Millisecond {
		t.Fatalf("expected immediate exit on cancelled context, took %v", abortElapsed)
	}
}

func TestPerFingerprintConcurrentTarpitCap(t *testing.T) {
	lab := NewLabyrinth(config.FunnelWebConfig{
		MaxConcurrentTarpits:     16,
		MaxPerFingerprintTarpits: 2,
		ChunkDelayMS:             35,
		JitterMS:                 0,
		MaxStreamChunks:          4,
		LinksPerNode:             4,
	}, "cap-test-seed")

	var slowCount atomic.Int32
	var fastOverflowCount atomic.Int32

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "http://example.invalid/vault_prod_2026/", nil)
			rec := httptest.NewRecorder()
			d, _ := lab.ServeForClient(rec, req, "fp_flooder")
			if d >= 60*time.Millisecond {
				slowCount.Add(1)
			} else {
				fastOverflowCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if slowCount.Load() > 4 || fastOverflowCount.Load() == 0 {
		t.Fatalf("expected per-fingerprint tarpit cap (2) to shed excess flood connections fast: slow=%d fast=%d", slowCount.Load(), fastOverflowCount.Load())
	}
	if left := lab.ActiveTarpitsFor("fp_flooder"); left != 0 {
		t.Fatalf("expected 0 active slots after completion, got %d", left)
	}
}
