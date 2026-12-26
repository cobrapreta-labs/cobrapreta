package funnelweb

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
)

var enterpriseDirSegments = []string{
	"vault_prod_2026",
	"k8s_secrets_backup",
	"db_replica_eu",
	"internal_sso_keys",
	"terraform_state_archive",
	"pci_settlement_exports",
	"iam_rotation_snapshots",
	"hsm_escrow_shards",
	"pg_wal_archive_primary",
	"redis_cluster_rdb",
	"corp_ldap_ldif",
	"treasury_ledger_cold",
	"oauth_signing_certs",
	"envoy_mtls_bundles",
	"consul_kv_snapshots",
	"airflow_conn_secrets",
}

var artifactPrefixes = []string{
	"prod_vault_dump",
	"k8s_cluster_secrets",
	"sso_master_keypair",
	"pg_primary_replica",
	"ledger_audit_export",
	"env_production_snapshot",
}

var artifactExtensions = []string{
	".sql.gz",
	".bak",
	".yaml.bak",
	".sql",
}

// NodeResponse holds a deterministically synthesized labyrinth directory or decoy file stream.
type NodeResponse struct {
	ContentType string
	ETag        string
	IsArtifact  bool
	Body        []byte
}

// Labyrinth implements the Funnel-Web Spider infinite deterministic fractal directory tree and progressive contention micro-tarpit.
type Labyrinth struct {
	secret          []byte
	sem             chan struct{}
	maxPerClient    int
	clientMu        sync.Mutex
	clientActive    map[string]int
	chunkDelay      time.Duration
	jitterMS        int
	maxStreamChunks int
	linksPerNode    int
}

// NewLabyrinth builds a thread-safe Fractal Labyrinth with strict global and per-fingerprint concurrency caps on active tarpits.
func NewLabyrinth(cfg config.FunnelWebConfig, secretSeed string) *Labyrinth {
	maxConc := cfg.MaxConcurrentTarpits
	if maxConc <= 0 {
		maxConc = 64
	}
	maxPerFP := cfg.MaxPerFingerprintTarpits
	if maxPerFP <= 0 {
		maxPerFP = 4
	}
	delayMS := cfg.ChunkDelayMS
	if delayMS < 0 {
		delayMS = 0
	}
	jitter := cfg.JitterMS
	if jitter < 0 {
		jitter = 0
	}
	chunks := cfg.MaxStreamChunks
	if chunks <= 0 {
		chunks = 10
	}
	links := cfg.LinksPerNode
	if links <= 0 {
		links = 6
	}
	return &Labyrinth{
		secret:          []byte("funnelweb:" + secretSeed),
		sem:             make(chan struct{}, maxConc),
		maxPerClient:    maxPerFP,
		clientActive:    make(map[string]int),
		chunkDelay:      time.Duration(delayMS) * time.Millisecond,
		jitterMS:        jitter,
		maxStreamChunks: chunks,
		linksPerNode:    links,
	}
}

// ShouldTrapPath reports whether a URL path targets backup archives, dynamic honey-trap directories, or recursive crawls.
func ShouldTrapPath(urlPath string) bool {
	lp := strings.ToLower(urlPath)
	for _, ext := range []string{".sql.gz", ".tar.gz", ".bak", ".sql", ".dump", ".zip"} {
		if strings.HasSuffix(lp, ext) {
			return true
		}
	}
	for _, kw := range []string{
		"/backup", "/db_backup", "/vault_", "/k8s_", "/db_replica",
		"/internal_sso", "/terraform_state", "/pci_", "/iam_rotation",
		"/hsm_escrow", "/pg_wal", "/archive", "/dumps",
		"/vault-snapshot-", "/sso-admin-", "/etcd-backup-", "/ledger-exports-",
	} {
		if strings.Contains(lp, kw) {
			return true
		}
	}
	return strings.HasSuffix(lp, "/") && lp != "/"
}

// GenerateNode synthesizes a deterministic HTML directory listing or backup stream from HMAC-SHA256(path) with zero static wire markers.
func (l *Labyrinth) GenerateNode(rawPath string) NodeResponse {
	clean := normalizePath(rawPath)
	seed := l.deriveBytes(clean, 0)
	etag := `"` + hex.EncodeToString(seed[:10]) + `"`

	if isArtifactPath(clean) {
		return l.generateArtifact(clean, seed, etag)
	}
	return l.generateDirectory(clean, seed, etag)
}

// Serve renders the fractal node for r.URL.Path and streams it through the bounded Micro-Tarpit writer.
func (l *Labyrinth) Serve(w http.ResponseWriter, r *http.Request) (elapsed time.Duration, isArtifact bool) {
	return l.ServeForClientHit(w, r, "", 1)
}

// ServeForClient renders the fractal node enforcing both global and per-fingerprint tarpit caps.
func (l *Labyrinth) ServeForClient(w http.ResponseWriter, r *http.Request, fingerprint string) (elapsed time.Duration, isArtifact bool) {
	return l.ServeForClientHit(w, r, fingerprint, 2)
}

// ServeForClientHit renders the fractal node with progressive contention jitter scaled by session hitCount.
func (l *Labyrinth) ServeForClientHit(w http.ResponseWriter, r *http.Request, fingerprint string, hitCount int) (elapsed time.Duration, isArtifact bool) {
	node := l.GenerateNode(r.URL.Path)
	w.Header().Set("Content-Type", node.ContentType)
	w.Header().Set("ETag", node.ETag)
	w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")
	if node.IsArtifact {
		baseName := path.Base(r.URL.Path)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, baseName))
	}
	elapsed = l.StreamTarpitProgressive(r.Context(), w, http.StatusOK, node.Body, fingerprint, hitCount, r.URL.Path)
	return elapsed, node.IsArtifact
}

// StreamWithMicroTarpit drips payload chunks slowly while bounding server goroutines.
func (l *Labyrinth) StreamWithMicroTarpit(ctx context.Context, w http.ResponseWriter, statusCode int, payload []byte, jitterKey string) time.Duration {
	return l.StreamTarpitProgressive(ctx, w, statusCode, payload, "", 1, jitterKey)
}

// StreamTarpitForClient drips payload chunks while capping both global and per-fingerprint concurrent tarpit timers.
func (l *Labyrinth) StreamTarpitForClient(ctx context.Context, w http.ResponseWriter, statusCode int, payload []byte, fingerprint, jitterKey string) time.Duration {
	return l.StreamTarpitProgressive(ctx, w, statusCode, payload, fingerprint, 2, jitterKey)
}

// StreamTarpitProgressive mimics organic database/upstream contention (~390ms -> ~1180ms -> ~2840ms + cryptographic jitter)
// so timing histograms never reveal a uniform fixed tarpit sleep.
func (l *Labyrinth) StreamTarpitProgressive(ctx context.Context, w http.ResponseWriter, statusCode int, payload []byte, fingerprint string, hitCount int, jitterKey string) time.Duration {
	start := time.Now()
	w.WriteHeader(statusCode)

	if len(payload) == 0 {
		return time.Since(start)
	}

	if !l.tryAcquireSlot(fingerprint) {
		_, _ = w.Write(payload)
		return time.Since(start)
	}
	defer l.releaseSlot(fingerprint)

	if l.chunkDelay <= 0 || l.maxStreamChunks <= 1 {
		_, _ = w.Write(payload)
		return time.Since(start)
	}

	flusher, canFlush := w.(http.Flusher)
	chunks := l.maxStreamChunks
	if len(payload) < chunks {
		chunks = len(payload)
	}

	totalBudget := l.computeProgressiveBudget(hitCount)
	perWaitBase := totalBudget / time.Duration(maxInt(1, chunks-1))

	var randBytes [16]byte
	_, _ = rand.Read(randBytes[:])

	chunkSize := (len(payload) + chunks - 1) / chunks
	offset := 0
	step := 0

	for offset < len(payload) {
		// Non-uniform chunk sizing (+/- 20%) so packet sizes look organic on the wire
		variance := int(randBytes[step%len(randBytes)]%5) - 2
		thisChunk := chunkSize + (chunkSize*variance)/12
		if thisChunk < 8 {
			thisChunk = chunkSize
		}
		end := offset + thisChunk
		if end > len(payload) || step == chunks-1 {
			end = len(payload)
		}

		if _, err := w.Write(payload[offset:end]); err != nil {
			return time.Since(start)
		}
		if canFlush {
			flusher.Flush()
		}
		offset = end
		step++
		if offset >= len(payload) {
			break
		}

		// Cryptographic per-chunk jitter (55% .. 145% of perWaitBase)
		rb := int(randBytes[(step*3)%len(randBytes)])
		factorPermille := 550 + (rb * 900 / 255)
		delay := (perWaitBase * time.Duration(factorPermille)) / 1000
		if delay < 2*time.Millisecond {
			delay = 2 * time.Millisecond
		}

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return time.Since(start)
		case <-timer.C:
		}
	}

	return time.Since(start)
}

func (l *Labyrinth) computeProgressiveBudget(hitCount int) time.Duration {
	// Keep explicit low-latency unit-test configs (< 40ms chunkDelay) fast while applying progressive contention in production.
	if l.chunkDelay < 40*time.Millisecond {
		return l.chunkDelay * time.Duration(maxInt(1, l.maxStreamChunks-1))
	}

	var b [2]byte
	_, _ = rand.Read(b[:])
	u := int(binary.BigEndian.Uint16(b[:]))

	switch {
	case hitCount <= 1:
		// First contact: ~390ms (+/- 115ms) organic slow query feel
		return time.Duration(275+(u%230)) * time.Millisecond
	case hitCount == 2:
		// Second probe: ~1180ms (+/- 260ms) pool contention feel
		return time.Duration(920+(u%520)) * time.Millisecond
	default:
		// Persistent scanner (3+ hits): ~2840ms (+/- 460ms) deep contention sink
		return time.Duration(2380+(u%920)) * time.Millisecond
	}
}

// ActiveTarpitsFor reports the current number of active slow-drip streams held for fingerprint.
func (l *Labyrinth) ActiveTarpitsFor(fingerprint string) int {
	l.clientMu.Lock()
	defer l.clientMu.Unlock()
	return l.clientActive[fingerprint]
}

func (l *Labyrinth) tryAcquireSlot(fingerprint string) bool {
	if fingerprint != "" {
		l.clientMu.Lock()
		if l.clientActive[fingerprint] >= l.maxPerClient {
			l.clientMu.Unlock()
			return false
		}
		l.clientActive[fingerprint]++
		l.clientMu.Unlock()
	}

	select {
	case l.sem <- struct{}{}:
		return true
	default:
		if fingerprint != "" {
			l.clientMu.Lock()
			l.clientActive[fingerprint]--
			if l.clientActive[fingerprint] <= 0 {
				delete(l.clientActive, fingerprint)
			}
			l.clientMu.Unlock()
		}
		return false
	}
}

func (l *Labyrinth) releaseSlot(fingerprint string) {
	<-l.sem
	if fingerprint != "" {
		l.clientMu.Lock()
		l.clientActive[fingerprint]--
		if l.clientActive[fingerprint] <= 0 {
			delete(l.clientActive, fingerprint)
		}
		l.clientMu.Unlock()
	}
}

func (l *Labyrinth) generateDirectory(cleanPath string, seed []byte, etag string) NodeResponse {
	basePrefix := cleanPath
	if !strings.HasSuffix(basePrefix, "/") {
		basePrefix += "/"
	}

	var buf bytes.Buffer
	escapedTitle := html.EscapeString(basePrefix)
	buf.WriteString("<!DOCTYPE html>\n<html>\n<head><meta charset=\"utf-8\"><title>Index of ")
	buf.WriteString(escapedTitle)
	buf.WriteString("</title></head>\n<body bgcolor=\"white\">\n<h1>Index of ")
	buf.WriteString(escapedTitle)
	buf.WriteString("</h1><hr><pre><a href=\"../\">../</a>\n")

	usedNames := make(map[string]struct{}, l.linksPerNode+4)
	for i := 0; i < l.linksPerNode; i++ {
		subSeed := l.deriveBytes(cleanPath, uint32(i+1))
		segIdx := int(binary.BigEndian.Uint16(subSeed[0:2])) % len(enterpriseDirSegments)
		suffix := hex.EncodeToString(subSeed[2:4])
		dirName := fmt.Sprintf("%s_%s/", enterpriseDirSegments[segIdx], suffix)
		if _, exists := usedNames[dirName]; exists {
			continue
		}
		usedNames[dirName] = struct{}{}

		ts := deterministicTimestamp(subSeed[4:8])
		href := basePrefix + dirName
		fmt.Fprintf(&buf, "<a href=%q>%-42s</a> %s                   -\n", href, dirName, ts)
	}

	for j := 0; j < 3; j++ {
		fSeed := l.deriveBytes(cleanPath+":file", uint32(j+1))
		pIdx := int(fSeed[0]) % len(artifactPrefixes)
		eIdx := int(fSeed[1]) % len(artifactExtensions)
		tag := hex.EncodeToString(fSeed[2:5])
		fileName := fmt.Sprintf("%s_%s%s", artifactPrefixes[pIdx], tag, artifactExtensions[eIdx])

		ts := deterministicTimestamp(fSeed[5:9])
		fakeSize := 18432 + (int(binary.BigEndian.Uint16(fSeed[9:11])) * 37)
		href := basePrefix + fileName
		fmt.Fprintf(&buf, "<a href=%q>%-42s</a> %s            %8d\n", href, fileName, ts, fakeSize)
	}

	buf.WriteString("</pre><hr><address>nginx/1.18.0 (Ubuntu) Server Port 443</address></body>\n</html>\n")

	return NodeResponse{
		ContentType: "text/html; charset=utf-8",
		ETag:        etag,
		IsArtifact:  false,
		Body:        buf.Bytes(),
	}
}

func (l *Labyrinth) generateArtifact(cleanPath string, seed []byte, etag string) NodeResponse {
	digestTag := hex.EncodeToString(seed[:12])
	encBlockA := hex.EncodeToString(l.deriveBytes(cleanPath+":blockA", 1))
	encBlockB := hex.EncodeToString(l.deriveBytes(cleanPath+":blockB", 2))
	encBlockC := hex.EncodeToString(l.deriveBytes(cleanPath+":blockC", 3))

	var buf bytes.Buffer
	lp := strings.ToLower(cleanPath)
	if strings.Contains(lp, ".yaml") {
		fmt.Fprintf(&buf, "# Cluster Secret Export\n# Revision-SHA: %s\napiVersion: v1\nkind: Secret\nmetadata:\n  name: vault-unseal-ring\n  namespace: kube-system\ntype: Opaque\ndata:\n  seal_key_primary: %s\n  seal_key_replica: %s\n  rotation_checksum: %s\n",
			digestTag, encBlockA, encBlockB, encBlockC)
	} else {
		shardUUID := fmt.Sprintf("%s-%s-4%s-a%s-%s", digestTag[0:8], digestTag[8:12], encBlockA[0:3], encBlockA[3:6], encBlockB[0:12])
		fmt.Fprintf(&buf, "-- PostgreSQL Cluster Archive Dump\n-- Checksum-SHA256: %s%s\nSET statement_timeout = 0;\nSET client_encoding = 'UTF8';\n\nCREATE TABLE IF NOT EXISTS sys_escrow_shards (\n    shard_id VARCHAR(36) PRIMARY KEY,\n    key_material TEXT NOT NULL,\n    rotated_at TIMESTAMP NOT NULL\n);\n\nINSERT INTO sys_escrow_shards VALUES\n  ('%s', 'ENCv2:%s%s', '2026-11-19 03:14:07'),\n  ('019344a2-7c11-7000-812a-9941bc0021f4', 'ENCv2:%s', '2026-11-19 03:14:08');\n",
			digestTag, encBlockA[:40], shardUUID, encBlockA, encBlockB, encBlockC)
	}

	contentType := "application/octet-stream"
	if strings.HasSuffix(lp, ".sql") || strings.HasSuffix(lp, ".yaml.bak") {
		contentType = "text/plain; charset=utf-8"
	}

	return NodeResponse{
		ContentType: contentType,
		ETag:        etag,
		IsArtifact:  true,
		Body:        buf.Bytes(),
	}
}

func (l *Labyrinth) deriveBytes(key string, index uint32) []byte {
	var idxBuf [4]byte
	binary.BigEndian.PutUint32(idxBuf[:], index)
	mac := hmac.New(sha256.New, l.secret)
	mac.Write([]byte(key))
	mac.Write([]byte{0})
	mac.Write(idxBuf[:])
	return mac.Sum(nil)
}

func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	trailingSlash := strings.HasSuffix(p, "/")
	cleaned := path.Clean("/" + p)
	if trailingSlash && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned
}

func isArtifactPath(cleanPath string) bool {
	if strings.HasSuffix(cleanPath, "/") {
		return false
	}
	lp := strings.ToLower(cleanPath)
	for _, ext := range []string{".sql.gz", ".tar.gz", ".bak", ".sql", ".dump", ".zip"} {
		if strings.HasSuffix(lp, ext) {
			return true
		}
	}
	return false
}

func deterministicTimestamp(b []byte) string {
	months := []string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov"}
	day := 1 + (int(b[0]) % 28)
	mon := months[int(b[1])%len(months)]
	hour := int(b[2]) % 24
	min := int(b[3]) % 60
	return fmt.Sprintf("%02d-%s-2026 %02d:%02d", day, mon, hour, min)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
