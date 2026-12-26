package pheromone

import (
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/tlsguard"
)

const (
	MaxInspectBodyBytes     = 131072 // 128 KB anti-padding inspection ceiling
	LeadingBodyWindowBytes  = 65536  // 64 KB leading window
	TrailingBodyWindowBytes = 32768  // 32 KB trailing window
	HardMaxSessionsCap      = 65536
	HostPromotionScore      = 70
)

var polymorphicCookiePool = []string{
	"_sess_id",
	"XSRF-TOKEN",
	"_cf_bm_v2",
	"sid_check",
}

var dynamicBaitPrefixes = []string{
	"vault-snapshot",
	"sso-admin",
	"etcd-backup",
	"ledger-exports",
}

// Vector classifies the primary hostile reconnaissance or exploitation pattern detected.
type Vector string

const (
	VectorNone               Vector = ""
	VectorSQLi               Vector = "sqli"
	VectorNoSQLi             Vector = "nosqli"
	VectorSSTI               Vector = "ssti"
	VectorCmdInjection       Vector = "cmd_injection"
	VectorSSRF               Vector = "ssrf"
	VectorXXE                Vector = "xxe"
	VectorPathTraversal      Vector = "path_traversal"
	VectorRecon              Vector = "sensitive_recon"
	VectorRCEorXSS           Vector = "xss_rce"
	VectorScannerUA          Vector = "scanner_ua"
	VectorInteractiveProbe   Vector = "interactive_probe"
	VectorHoneyTrap          Vector = "honey_trap"
	VectorAIAgentCadence     Vector = "ai_agent_cadence"
	VectorCausalHoneyChain   Vector = "causal_honey_chain"
	VectorDNSSinkhole        Vector = "dns_rebinding_or_subdomain_sinkhole"
	VectorOOBDNSProbe        Vector = "oob_dns_probe"
	VectorBrowserTLSSpoof    Vector = "browser_tls_spoof"
	VectorFleetMeshPreBlock  Vector = "fleet_mesh_preblock"
	VectorAdaptiveImmune     Vector = "adaptive_immune_antibody"
	VectorWebSocketProbe     Vector = "websocket_upgrade_probe"
)

// Decision is the result of evaluating an incoming HTTP request against Dual-Key Pheromone memory.
type Decision struct {
	Fingerprint      string
	ClientIP         string
	ScoreDelta       int
	TotalScore       int
	HitCount         int
	Trapped          bool
	NewlyTrapped     bool
	HostEscalated    bool
	FromFleetMesh    bool
	Vector           Vector
	RequestVector    Vector
	Reason           string
	RawPayload       string
	CanonicalPayload string
	Obfuscated       bool
	Transforms       []string
	CausalToken      string
	CausalKind       string
	BodyReadError    error
	BodyReadTimeout  bool
}

type sessionState struct {
	key             string
	score           int
	hitCount        int
	trapped         bool
	fromFleet       bool
	primaryVector   Vector
	reason          string
	lastSeen        time.Time
	cadence         cadenceTracker
	hostileSessions map[string]time.Time
}

type signatureRule struct {
	pattern     string
	matchShadow bool
	vector      Vector
	score       int
	reason      string
}

var scannerAgents = []string{
	"sqlmap", "ffuf", "gobuster", "dirbuster", "feroxbuster",
	"nikto", "nuclei", "hydra", "masscan", "zgrab", "nmap",
	"wfuzz", "acunetix", "nessus", "dirsearch", "wpscan", "jaeles", "dalfox",
}

var sqliRules = []signatureRule{
	{"union all select", false, VectorSQLi, 90, "SQL UNION ALL SELECT injection probe"},
	{"union select", false, VectorSQLi, 90, "SQL UNION SELECT injection probe"},
	{"unionselect", true, VectorSQLi, 90, "Obfuscated SQL UNION SELECT probe"},
	{"' or 1=1", false, VectorSQLi, 85, "SQL tautology authentication bypass"},
	{"\" or 1=1", false, VectorSQLi, 85, "SQL double-quote tautology probe"},
	{"' or '1'='1", false, VectorSQLi, 85, "SQL string tautology bypass"},
	{"'or1=1", true, VectorSQLi, 85, "Compact SQL tautology bypass"},
	{"'or'1'='1", true, VectorSQLi, 85, "Compact SQL string tautology bypass"},
	{"\"or\"1\"=\"1", true, VectorSQLi, 85, "Compact SQL double-quote tautology"},
	{"or(1=1)", true, VectorSQLi, 85, "Parenthesized SQL tautology probe"},
	{"or 1=1--", false, VectorSQLi, 85, "SQL commented tautology probe"},
	{"or 1=1#", false, VectorSQLi, 85, "MySQL hash-commented tautology probe"},
	{"' or true--", false, VectorSQLi, 80, "SQL boolean tautology probe"},
	{"information_schema", true, VectorSQLi, 90, "SQL catalog enumeration"},
	{"pg_sleep(", true, VectorSQLi, 90, "PostgreSQL time-based blind SQLi"},
	{"sleep(", false, VectorSQLi, 75, "Time-based blind SQLi probe"},
	{"benchmark(", true, VectorSQLi, 85, "MySQL benchmark blind SQLi"},
	{"waitfor delay", false, VectorSQLi, 85, "MSSQL waitfor delay SQLi"},
	{"extractvalue(", true, VectorSQLi, 85, "XML error-based SQLi"},
	{"updatexml(", true, VectorSQLi, 85, "XML error-based SQLi"},
	{"xp_cmdshell", true, VectorSQLi, 95, "MSSQL command execution probe"},
	{"sqlite_master", true, VectorSQLi, 85, "SQLite schema enumeration"},
	{"into outfile", false, VectorSQLi, 90, "SQL file write probe"},
	{"load_file(", true, VectorSQLi, 90, "SQL file disclosure probe"},
}

var noSQLiRules = []signatureRule{
	{`"$ne":`, true, VectorNoSQLi, 85, "NoSQL $ne operator authentication bypass"},
	{`"$gt":`, true, VectorNoSQLi, 80, "NoSQL $gt operator injection"},
	{`"$gte":`, true, VectorNoSQLi, 80, "NoSQL $gte operator injection"},
	{`"$regex":`, true, VectorNoSQLi, 80, "NoSQL $regex extraction probe"},
	{`"$where":`, true, VectorNoSQLi, 90, "NoSQL server-side JavaScript $where injection"},
	{"[$ne]=", true, VectorNoSQLi, 85, "Query-param NoSQL [$ne] bypass"},
	{"[$gt]=", true, VectorNoSQLi, 80, "Query-param NoSQL [$gt] injection"},
	{"[$regex]=", true, VectorNoSQLi, 80, "Query-param NoSQL [$regex] probe"},
}

var sstiRules = []signatureRule{
	{"{{7*7}}", true, VectorSSTI, 90, "Server-Side Template Injection arithmetic probe"},
	{"{{7*'7'}}", true, VectorSSTI, 90, "Jinja2/Twig SSTI probe"},
	{"{{config", true, VectorSSTI, 85, "Template engine config disclosure probe"},
	{"{{self.", true, VectorSSTI, 85, "Template engine self-reference probe"},
	{"__globals__", true, VectorSSTI, 95, "Python SSTI sandbox escape probe"},
	{"__subclasses__", true, VectorSSTI, 95, "Python MRO SSTI sandbox escape probe"},
	{"${jndi:", true, VectorSSTI, 100, "JNDI remote lookup injection probe"},
	{"${7*7}", true, VectorSSTI, 85, "Expression Language evaluation probe"},
	{"<%= 7*7 %>", false, VectorSSTI, 85, "ERB/EJS template injection probe"},
}

var cmdInjectionRules = []signatureRule{
	{";cat /etc/", false, VectorCmdInjection, 95, "Chained POSIX file read command injection"},
	{"|cat /etc/", false, VectorCmdInjection, 95, "Piped POSIX file read command injection"},
	{";cat ", false, VectorCmdInjection, 85, "Semicolon command chaining probe"},
	{"|whoami", true, VectorCmdInjection, 90, "Piped whoami command execution probe"},
	{";whoami", true, VectorCmdInjection, 90, "Chained whoami command execution probe"},
	{"&&whoami", true, VectorCmdInjection, 90, "Logical-AND command execution probe"},
	{"|id;", true, VectorCmdInjection, 85, "Piped POSIX id command probe"},
	{"$(whoami)", true, VectorCmdInjection, 95, "Subshell command substitution probe"},
	{"`whoami`", true, VectorCmdInjection, 95, "Backtick command substitution probe"},
	{"`id`", true, VectorCmdInjection, 90, "Backtick id execution probe"},
	{"/bin/sh", false, VectorCmdInjection, 90, "POSIX /bin/sh shell invocation"},
	{"/bin/bash", false, VectorCmdInjection, 90, "GNU /bin/bash shell invocation"},
	{"cmd.exe", false, VectorCmdInjection, 90, "Windows cmd.exe shell invocation"},
	{"powershell.exe", false, VectorCmdInjection, 90, "PowerShell invocation probe"},
}

var ssrfRules = []signatureRule{
	{"169.254.169.254", true, VectorSSRF, 95, "Cloud IMDSv1/v2 metadata SSRF probe"},
	{"metadata.google.internal", true, VectorSSRF, 95, "GCP metadata SSRF probe"},
	{"100.100.100.200", true, VectorSSRF, 90, "Cloud instance metadata SSRF probe"},
	{"fd00:ec2::254", true, VectorSSRF, 95, "IPv6 EC2 metadata SSRF probe"},
	{"gopher://", true, VectorSSRF, 95, "Gopher protocol smuggling SSRF probe"},
	{"dict://", true, VectorSSRF, 85, "Dict protocol SSRF probe"},
	{"file:///etc/", true, VectorSSRF, 95, "Local file:// URI SSRF disclosure"},
}

var xxeRules = []signatureRule{
	{"<!entity", true, VectorXXE, 90, "XML External Entity declaration probe"},
	{"system \"file://", false, VectorXXE, 95, "XXE local file SYSTEM entity probe"},
	{"system 'file://", false, VectorXXE, 95, "XXE local file SYSTEM entity probe"},
	{"expect://", true, VectorXXE, 95, "PHP expect:// RCE wrapper probe"},
}

var traversalRules = []signatureRule{
	{"../", false, VectorPathTraversal, 85, "Directory traversal sequence"},
	{"..\\", false, VectorPathTraversal, 85, "Backslash directory traversal sequence"},
	{"/etc/passwd", false, VectorPathTraversal, 95, "POSIX passwd file disclosure probe"},
	{"/etc/shadow", false, VectorPathTraversal, 95, "POSIX shadow file disclosure probe"},
	{"win.ini", false, VectorPathTraversal, 85, "Windows win.ini traversal probe"},
	{"/proc/self/environ", false, VectorPathTraversal, 95, "Linux /proc/self/environ disclosure probe"},
	{"/proc/self/cmdline", false, VectorPathTraversal, 90, "Linux /proc/self/cmdline probe"},
}

var reconPathRules = []signatureRule{
	{"/.env", false, VectorRecon, 75, "Dotenv secret file recon"},
	{"/.git", false, VectorRecon, 75, "Git repository metadata exposure scan"},
	{"/wp-admin", false, VectorRecon, 70, "WordPress admin recon"},
	{"/wp-login.php", false, VectorRecon, 70, "WordPress login brute-force recon"},
	{"/xmlrpc.php", false, VectorRecon, 70, "WordPress XML-RPC probe"},
	{"/phpmyadmin", false, VectorRecon, 75, "phpMyAdmin console scan"},
	{"/adminer", false, VectorRecon, 75, "Adminer database manager scan"},
	{"/db_backup", false, VectorRecon, 70, "Database backup enumeration"},
	{"/dump.sql", false, VectorRecon, 75, "SQL dump file recon"},
	{"/actuator", false, VectorRecon, 70, "Spring Boot Actuator recon"},
	{"/server-status", false, VectorRecon, 70, "Apache server-status probe"},
	{"/.aws/", false, VectorRecon, 85, "Cloud credential directory probe"},
	{"/.ssh/", false, VectorRecon, 85, "SSH private key directory probe"},
	{"config.php.bak", false, VectorRecon, 75, "PHP backup file recon"},
}

var rceXSSRules = []signatureRule{
	{"<script", true, VectorRCEorXSS, 75, "Script tag XSS payload"},
	{"javascript:", true, VectorRCEorXSS, 70, "JavaScript URI XSS payload"},
	{"onerror=", true, VectorRCEorXSS, 75, "DOM event handler XSS payload"},
	{"onload=", true, VectorRCEorXSS, 70, "DOM onload XSS payload"},
	{"<svg/onload", true, VectorRCEorXSS, 80, "SVG onload XSS vector"},
}

var interactiveProbeRules = []signatureRule{
	{"__schema", true, VectorInteractiveProbe, 70, "GraphQL schema introspection probe"},
	{"/__debug", false, VectorInteractiveProbe, 70, "Debug console probe"},
	{"/_debug", false, VectorInteractiveProbe, 70, "Internal debug endpoint probe"},
	{"/api/v1/internal", false, VectorInteractiveProbe, 70, "Internal API enumeration"},
	{"/console/exec", false, VectorInteractiveProbe, 80, "Remote admin console probe"},
}

var precomputedCompactPatterns = make(map[string]string, 32)

func init() {
	initCompact := func(rules []signatureRule) {
		for i := range rules {
			if rules[i].matchShadow && strings.IndexByte(rules[i].pattern, ' ') >= 0 {
				precomputedCompactPatterns[rules[i].pattern] = strings.ReplaceAll(rules[i].pattern, " ", "")
			}
		}
	}
	initCompact(sqliRules)
	initCompact(noSQLiRules)
	initCompact(sstiRules)
	initCompact(cmdInjectionRules)
	initCompact(ssrfRules)
	initCompact(xxeRules)
	initCompact(traversalRules)
	initCompact(reconPathRules)
	initCompact(rceXSSRules)
	initCompact(interactiveProbeRules)
}

// AntibodyMatcher is implemented by immune.Memory to evaluate self-learned zero-day antibodies without circular imports.
type AntibodyMatcher interface {
	Match(canonicalInput, compactShadow string) (matched bool, signature string)
	ObserveHostileMutation(hostScore int, rawPayload, canonicalPayload, vectorHint string) (learned int, rejected int)
}

// SourceAwareAntibodyMatcher extends AntibodyMatcher with per-source diversity tracking.
type SourceAwareAntibodyMatcher interface {
	AntibodyMatcher
	ObserveHostileMutationFromSource(sourceID string, hostScore int, rawPayload, canonicalPayload, vectorHint string) (learned int, rejected int)
}

// Tracker maintains Dual-Key Pheromone Memory (Composite Session LRU + CGNAT-safe Host/Subnet Escalation LRU),
// defeating User-Agent rotation (sqlmap --random-agent) while protecting co-located NAT users and bounding tables to <= 65,536 entries.
type Tracker struct {
	secret                    []byte
	stegoSecret               []byte
	threshold                 int
	ttl                       time.Duration
	maxTrackedSessions        int
	hostEscalationMinSessions int
	hostEscalationWindow      time.Duration
	trustAllXFF               bool
	trustedProxies            []netip.Prefix
	allowedHosts              []string
	allowWebSockets           bool
	robotsBaitEnabled         bool
	honeyCookieEnabled        bool
	honeyCookieName           string
	dynamicBaitPaths          []string
	nowFunc                   func() time.Time
	immune                    AntibodyMatcher

	mu       sync.Mutex
	sessLRU  *list.List
	sessions map[string]*list.Element
	hostLRU  *list.List
	hosts    map[string]*list.Element
}

// NewTracker constructs a Dual-Key Pheromone session and host reputation tracker bounded to <= 65,536 entries per table.
func NewTracker(cfg config.PheromoneConfig, secretSeed string, trustAllXFF bool, trustedProxies ...string) *Tracker {
	threshold := cfg.TrapThreshold
	if threshold <= 0 {
		threshold = 50
	}
	ttlMin := cfg.SessionTTLMinutes
	if ttlMin <= 0 {
		ttlMin = 60
	}
	maxSess := cfg.MaxTrackedSessions
	if maxSess <= 0 || maxSess > HardMaxSessionsCap {
		maxSess = HardMaxSessionsCap
	}
	prefixes, _ := config.ParseTrustedProxies(trustedProxies)

	robotsBait := cfg.RobotsBaitEnabled
	honeyCookie := cfg.HoneyCookieEnabled
	if cfg.TrapThreshold == 0 && cfg.SessionTTLMinutes == 0 && !robotsBait && !honeyCookie {
		robotsBait = true
		honeyCookie = true
	}
	escMin := cfg.HostEscalationDistinctSessions
	if escMin <= 0 {
		escMin = 3
	}
	escWinSec := cfg.HostEscalationWindowSeconds
	if escWinSec <= 0 {
		escWinSec = 120
	}

	sec := []byte(secretSeed)
	return &Tracker{
		secret:                    sec,
		stegoSecret:               []byte("stego-venom:" + secretSeed),
		threshold:                 threshold,
		ttl:                       time.Duration(ttlMin) * time.Minute,
		maxTrackedSessions:        maxSess,
		hostEscalationMinSessions: escMin,
		hostEscalationWindow:      time.Duration(escWinSec) * time.Second,
		trustAllXFF:               trustAllXFF,
		trustedProxies:     prefixes,
		robotsBaitEnabled:  robotsBait,
		honeyCookieEnabled: honeyCookie,
		honeyCookieName:    deriveCookieName(sec),
		dynamicBaitPaths:   deriveBaitPaths(sec),
		nowFunc:            time.Now,
		sessLRU:            list.New(),
		sessions:           make(map[string]*list.Element),
		hostLRU:            list.New(),
		hosts:              make(map[string]*list.Element),
	}
}

// SetAllowedHosts configures the DNS Rebinding and Host header whitelist enforced before upstream forwarding.
func (t *Tracker) SetAllowedHosts(hosts []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cp := make([]string, len(hosts))
	copy(cp, hosts)
	t.allowedHosts = cp
}

// SetAllowWebSockets controls whether legitimate same-origin RFC-6455 WebSocket handshakes are permitted to reach upstream.
func (t *Tracker) SetAllowWebSockets(allow bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.allowWebSockets = allow
}

// SetImmuneMemory attaches the Poison-Resistant Adaptive Immune Engine for live antibody matching and mutation learning.
func (t *Tracker) SetImmuneMemory(im AntibodyMatcher) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.immune = im
}

// SetClock overrides the internal clock (used for deterministic sub-millisecond LLM cadence unit tests).
func (t *Tracker) SetClock(fn func() time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if fn != nil {
		t.nowFunc = fn
	}
}

// ImportFleetBlock pre-immunizes this node against a hostile IP/subnet confirmed by a peer in the Collective Fleet Mesh.
func (t *Tracker) ImportFleetBlock(clientIP string, score int, vectorStr, reason string) bool {
	trimmed := strings.TrimSpace(clientIP)
	if trimmed == "" {
		return false
	}
	hostKey := normalizeHostScope(trimmed)
	if score < HostPromotionScore {
		score = 85
	}
	vec := Vector(vectorStr)
	if vec == VectorNone {
		vec = VectorFleetMeshPreBlock
	}
	if reason == "" {
		reason = "Pre-immunized via Collective Pheromone Fleet Mesh"
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowFunc()
	hs := upsertLRULocked(t.hostLRU, t.hosts, hostKey, t.maxTrackedSessions)
	already := hs.trapped
	hs.trapped = true
	hs.fromFleet = true
	hs.lastSeen = now
	if score > hs.score {
		hs.score = score
	}
	if hs.primaryVector == VectorNone {
		hs.primaryVector = vec
		hs.reason = reason
	}
	return !already
}

func deriveCookieName(secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("polymorphic-honey-cookie-name"))
	sum := mac.Sum(nil)
	return polymorphicCookiePool[int(sum[0])%len(polymorphicCookiePool)]
}

func deriveBaitPaths(secret []byte) []string {
	paths := make([]string, 0, len(dynamicBaitPrefixes))
	for i, pfx := range dynamicBaitPrefixes {
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(fmt.Sprintf("robots-bait:%d:%s", i, pfx)))
		tag := hex.EncodeToString(mac.Sum(nil)[:2])
		paths = append(paths, fmt.Sprintf("/%s-%s", pfx, tag))
	}
	return paths
}

// HoneyCookieName returns this instance's seed-derived realistic framework cookie name.
func (t *Tracker) HoneyCookieName() string {
	return t.honeyCookieName
}

// BaitPaths returns this instance's seed-derived dynamic robots.txt trap routes.
func (t *Tracker) BaitPaths() []string {
	out := make([]string, len(t.dynamicBaitPaths))
	copy(out, t.dynamicBaitPaths)
	return out
}

// TrackedSessionCount returns the current number of entries in the bounded Composite Session LRU table.
func (t *Tracker) TrackedSessionCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.sessions)
}

// TrackedHostCount returns the current number of entries in the bounded Host/Subnet Reputation LRU table.
func (t *Tracker) TrackedHostCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.hosts)
}

// Fingerprint builds a deterministic composite client identifier from spoof-checked IP, User-Agent, TLS ClientHello traits, and invariant client-hint profile.
func (t *Tracker) Fingerprint(r *http.Request) (fingerprint string, clientIP string) {
	clientIP = t.extractClientIP(r)
	ua := strings.TrimSpace(r.UserAgent())

	// Pre-sorted ASCII order of "key=value" entries ('-' ASCII 45 precedes '=' ASCII 61) avoids per-request slice + sort allocations.
	var invariantSorted = [4]string{"accept-language", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-ch-ua"}

	var tlsSig string
	if prof, ok := tlsguard.FromContext(r.Context()); ok {
		tlsSig = fmt.Sprintf("c=%d,cv=%d,h2=%t,g=%t", prof.CipherCnt, prof.CurveCnt, prof.HasH2ALPN, prof.HasGREASE)
	}

	mac := hmac.New(sha256.New, t.secret)
	mac.Write([]byte(clientIP))
	mac.Write([]byte("|"))
	mac.Write([]byte(ua))
	mac.Write([]byte("|"))
	mac.Write([]byte(r.Proto))
	mac.Write([]byte("|"))
	mac.Write([]byte(tlsSig))
	mac.Write([]byte("|"))

	wroteHeader := false
	for _, hk := range invariantSorted {
		if val := strings.TrimSpace(r.Header.Get(hk)); val != "" {
			if wroteHeader {
				mac.Write([]byte(";"))
			}
			mac.Write([]byte(hk))
			mac.Write([]byte("="))
			mac.Write([]byte(val))
			wroteHeader = true
		}
	}
	sum := mac.Sum(nil)

	return "fp_" + hex.EncodeToString(sum[:8]), clientIP
}

// normalizeHostScope maps IPv4 addresses to /32 and IPv6 addresses to /64 for host-level sticky reputation.
func normalizeHostScope(clientIP string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(clientIP))
	if err != nil {
		return clientIP
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

// IssueHoneyCookie sets an opaque framework-shaped HMAC canary cookie bound to the host reputation scope.
func (t *Tracker) IssueHoneyCookie(w http.ResponseWriter, fingerprint string) string {
	val := t.HoneyCookieValue(fingerprint)
	if !t.honeyCookieEnabled {
		return val
	}
	http.SetCookie(w, &http.Cookie{
		Name:     t.honeyCookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return val
}

// HoneyCookieValue computes an opaque seed-bound token containing zero static product markers.
func (t *Tracker) HoneyCookieValue(fingerprint string) string {
	nonceMac := hmac.New(sha256.New, t.secret)
	nonceMac.Write([]byte("cookie-nonce:" + fingerprint))
	opaqueID := hex.EncodeToString(nonceMac.Sum(nil)[:8])

	sigMac := hmac.New(sha256.New, t.secret)
	sigMac.Write([]byte("cookie-sig:" + opaqueID + ":" + fingerprint))
	sig := hex.EncodeToString(sigMac.Sum(nil)[:12])
	return opaqueID + "." + sig
}

// VerifyHoneyCookie returns true if cookieValue is valid for fingerprint (or well-formed signed token from this instance).
func (t *Tracker) VerifyHoneyCookie(cookieValue, fingerprint string) bool {
	if hmac.Equal([]byte(cookieValue), []byte(t.HoneyCookieValue(fingerprint))) {
		return true
	}
	return false
}

// RobotsBaitEnabled reports whether zero-click dynamic robots.txt bait routes are active.
func (t *Tracker) RobotsBaitEnabled() bool {
	return t.robotsBaitEnabled
}

	// Evaluate inspects the HTTP request across 128 KB body windows, AI cadence, stego causal replay, DNS/OOB, TLS guard, and Adaptive Immune antibodies.
func (t *Tracker) Evaluate(r *http.Request) Decision {
	fp, clientIP := t.Fingerprint(r)
	hostKey := normalizeHostScope(clientIP)
	insp := t.inspectRequest(r, fp)
	if insp.bodyReadErr != nil {
		return Decision{
			Fingerprint:     fp,
			ClientIP:        clientIP,
			BodyReadError:   insp.bodyReadErr,
			BodyReadTimeout: insp.bodyReadTimeout,
		}
	}

	var learnImmune AntibodyMatcher
	var learnScore int
	var learnSource, learnRaw, learnCanon, learnVec string
	defer func() {
		if learnImmune != nil {
			if sa, ok := learnImmune.(SourceAwareAntibodyMatcher); ok {
				sa.ObserveHostileMutationFromSource(learnSource, learnScore, learnRaw, learnCanon, learnVec)
			} else {
				learnImmune.ObserveHostileMutation(learnScore, learnRaw, learnCanon, learnVec)
			}
		}
	}()

	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowFunc()

	evictExpiredTailLocked(t.sessLRU, t.sessions, t.ttl, now)
	evictExpiredTailLocked(t.hostLRU, t.hosts, t.ttl, now)

	// Lookup or track host-level reputation & autonomous AI cadence across rotated User-Agents
	var hostSess *sessionState
	if hEl, ok := t.hosts[hostKey]; ok {
		hs := hEl.Value.(*sessionState)
		if now.Sub(hs.lastSeen) > t.ttl {
			t.hostLRU.Remove(hEl)
			delete(t.hosts, hostKey)
		} else {
			t.hostLRU.MoveToFront(hEl)
			hostSess = hs
		}
	}

	// Always track session in bounded 65,536-entry LRU so Burst-Pause LLM cadence across otherwise clean probes is caught
	sess := upsertLRULocked(t.sessLRU, t.sessions, fp, t.maxTrackedSessions)
	if !sess.lastSeen.IsZero() && now.Sub(sess.lastSeen) > t.ttl {
		*sess = sessionState{key: fp}
	}

	if cadTriggered, cadReason := sess.cadence.observe(now, r.Method, r.URL.RequestURI()); cadTriggered {
		insp.score += 75
		if insp.vector == VectorNone {
			insp.vector = VectorAIAgentCadence
			insp.reason = cadReason
			insp.rawEvidence = r.Method + " " + r.URL.RequestURI()
			insp.canonicalEvidence = strings.ToLower(insp.rawEvidence)
		}
	}

	if insp.score == 0 && !sess.trapped && sess.score == 0 && (hostSess == nil || !hostSess.trapped) {
		sess.lastSeen = now
		return Decision{
			Fingerprint: fp,
			ClientIP:    clientIP,
			Trapped:     false,
		}
	}

	wasTrapped := sess.trapped || (hostSess != nil && hostSess.trapped)
	fromFleet := sess.fromFleet || (hostSess != nil && hostSess.fromFleet)
	sess.lastSeen = now
	sess.score += insp.score
	if insp.vector != VectorNone {
		sess.primaryVector = insp.vector
		sess.reason = insp.reason
	}

	// Inherit host reputation trap when an attacker rotates User-Agent / headers or arrives pre-blocked by Fleet Mesh.
	if hostSess != nil && hostSess.trapped {
		sess.trapped = true
		if sess.score < hostSess.score {
			sess.score = hostSess.score
		}
		if sess.primaryVector == VectorNone {
			sess.primaryVector = hostSess.primaryVector
			sess.reason = hostSess.reason
		}
	}

	if sess.score >= t.threshold {
		sess.trapped = true
	}

	// Shared-IP / CGNAT Protection (CP-005):
	// Offending composite session fingerprint is trapped immediately above, while host/subnet-wide sticky trapping
	// escalates ONLY when >= hostEscalationMinSessions (default 3) distinct session fingerprints from that host
	// trigger high-confidence hostile probes within hostEscalationWindow (catching sqlmap --random-agent while sparing NAT colleagues).
	hostEscalated := false
	if sess.trapped && (sess.score >= HostPromotionScore || insp.score >= HostPromotionScore || insp.vector == VectorHoneyTrap || insp.vector == VectorCausalHoneyChain || insp.vector == VectorDNSSinkhole) {
		if hostSess == nil {
			hostSess = upsertLRULocked(t.hostLRU, t.hosts, hostKey, t.maxTrackedSessions)
		}
		if hostSess.hostileSessions == nil {
			hostSess.hostileSessions = make(map[string]time.Time, 4)
		}
		for sfp, seenAt := range hostSess.hostileSessions {
			if now.Sub(seenAt) > t.hostEscalationWindow {
				delete(hostSess.hostileSessions, sfp)
			}
		}
		if len(hostSess.hostileSessions) < 16 {
			hostSess.hostileSessions[fp] = now
		}
		hostSess.lastSeen = now
		if sess.score > hostSess.score {
			hostSess.score = sess.score
		}
		if insp.vector != VectorNone {
			hostSess.primaryVector = insp.vector
			hostSess.reason = insp.reason
		} else if hostSess.primaryVector == VectorNone {
			hostSess.primaryVector = sess.primaryVector
			hostSess.reason = sess.reason
		}
		if len(hostSess.hostileSessions) >= t.hostEscalationMinSessions {
			hostSess.trapped = true
			hostEscalated = true
		}
	}

	hitCount := 0
	if sess.trapped {
		sess.hitCount++
		hitCount = sess.hitCount
		if hostSess != nil && hostSess.trapped {
			hostSess.hitCount++
			if hostSess.hitCount > hitCount {
				hitCount = hostSess.hitCount
			}
		}
	}

	activeVec := insp.vector
	if activeVec == VectorNone {
		activeVec = sess.primaryVector
	}
	activeReason := insp.reason
	if activeReason == "" {
		activeReason = sess.reason
	}
	finalScore := sess.score
	immuneRef := t.immune

	// Feed subsequent mutations from already-confirmed high-confidence hostile hosts (score >= 85) synchronously after unlock (zero unbounded goroutines)
	if wasTrapped && finalScore >= 85 && immuneRef != nil {
		learnImmune = immuneRef
		learnSource = fp
		learnScore = finalScore
		learnRaw = insp.rawEvidence
		if learnRaw == "" {
			learnRaw = r.URL.RequestURI()
		}
		learnCanon = insp.canonicalEvidence
		learnVec = string(activeVec)
	}

	return Decision{
		Fingerprint:      fp,
		ClientIP:         clientIP,
		ScoreDelta:       insp.score,
		TotalScore:       sess.score,
		HitCount:         hitCount,
		Trapped:          sess.trapped,
		NewlyTrapped:     !wasTrapped && sess.trapped,
		HostEscalated:    hostEscalated || (hostSess != nil && hostSess.trapped),
		FromFleetMesh:    fromFleet && insp.score == 0,
		Vector:           activeVec,
		RequestVector:    insp.vector,
		Reason:           activeReason,
		RawPayload:       insp.rawEvidence,
		CanonicalPayload: insp.canonicalEvidence,
		Obfuscated:       insp.obfuscated,
		Transforms:       insp.transforms,
		CausalToken:      insp.causalToken,
		CausalKind:       insp.causalKind,
	}
}

// ActiveTrappedCount returns the number of currently active trapped attacker sessions/hosts.
func (t *Tracker) ActiveTrappedCount() int64 {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	evictExpiredTailLocked(t.sessLRU, t.sessions, t.ttl, now)
	evictExpiredTailLocked(t.hostLRU, t.hosts, t.ttl, now)

	var sessCount int64
	for _, el := range t.sessions {
		s := el.Value.(*sessionState)
		if s.trapped && now.Sub(s.lastSeen) <= t.ttl {
			sessCount++
		}
	}
	var hostCount int64
	for _, el := range t.hosts {
		s := el.Value.(*sessionState)
		if s.trapped && now.Sub(s.lastSeen) <= t.ttl {
			hostCount++
		}
	}
	if hostCount > sessCount {
		return hostCount
	}
	return sessCount
}

func upsertLRULocked(ll *list.List, table map[string]*list.Element, key string, capLimit int) *sessionState {
	if existing, ok := table[key]; ok {
		ll.MoveToFront(existing)
		return existing.Value.(*sessionState)
	}
	if len(table) >= capLimit {
		if tail := ll.Back(); tail != nil {
			old := tail.Value.(*sessionState)
			ll.Remove(tail)
			delete(table, old.key)
		}
	}
	st := &sessionState{key: key}
	el := ll.PushFront(st)
	table[key] = el
	return st
}

func evictExpiredTailLocked(ll *list.List, table map[string]*list.Element, ttl time.Duration, now time.Time) {
	for steps := 0; steps < 8; steps++ {
		tail := ll.Back()
		if tail == nil {
			return
		}
		s := tail.Value.(*sessionState)
		if now.Sub(s.lastSeen) <= ttl {
			return
		}
		ll.Remove(tail)
		delete(table, s.key)
	}
}

type inspectionOutcome struct {
	score             int
	vector            Vector
	reason            string
	rawEvidence       string
	canonicalEvidence string
	obfuscated        bool
	transforms        []string
	causalToken       string
	causalKind        string
	bodyReadErr       error
	bodyReadTimeout   bool
}

func (o *inspectionOutcome) cloneStrings() {
	o.rawEvidence = strings.Clone(o.rawEvidence)
	o.canonicalEvidence = strings.Clone(o.canonicalEvidence)
	o.reason = strings.Clone(o.reason)
	o.causalToken = strings.Clone(o.causalToken)
	o.causalKind = strings.Clone(o.causalKind)
	if len(o.transforms) > 0 {
		cloned := make([]string, len(o.transforms))
		for i, tr := range o.transforms {
			cloned[i] = strings.Clone(tr)
		}
		o.transforms = cloned
	}
}

func (t *Tracker) inspectRequest(r *http.Request, fingerprint string) (out inspectionOutcome) {

	recordEvidence := func(res CanonicalResult) {
		if out.rawEvidence == "" || (res.Obfuscated && !out.obfuscated) {
			out.rawEvidence = truncateForensic(res.Raw, 280)
			out.canonicalEvidence = truncateForensic(res.Canonical, 280)
			out.obfuscated = res.Obfuscated
			out.transforms = res.Transforms
		}
	}

	// 1. Polymorphic Honey-Cookie Tamper Trap: instant score 100 on modified canary cookie.
	if t.honeyCookieEnabled {
		if hc, err := r.Cookie(t.honeyCookieName); err == nil && hc.Value != "" {
			if !t.VerifyHoneyCookie(hc.Value, fingerprint) {
				cRes := Canonicalize(hc.Value)
				out.score += 100
				out.vector = VectorHoneyTrap
				out.reason = "Tampered polymorphic session canary cookie (" + t.honeyCookieName + ")"
				recordEvidence(cRes)
			}
		}
	}

	// 2. Canonicalize URI path & query string.
	rawURI := r.URL.RequestURI()
	uriRes := Canonicalize(rawURI)
	cleanPath, hadPathTraversal, pathRes := CanonicalizePath(r.URL.Path)

	// 3. Dynamic per-instance robots.txt disallowed bait routes -> instant score 100.
	if t.robotsBaitEnabled {
		for _, bait := range t.dynamicBaitPaths {
			if cleanPath == bait || strings.HasPrefix(cleanPath, bait+"/") {
				out.score += 100
				out.vector = VectorHoneyTrap
				out.reason = "Touched disallowed dynamic robots.txt trap route: " + bait
				recordEvidence(uriRes)
				break
			}
		}
	}

	if hadPathTraversal {
		out.score += 85
		if out.vector == VectorNone {
			out.vector = VectorPathTraversal
			out.reason = "Obfuscated directory traversal in request path"
		}
		recordEvidence(pathRes)
	}

	// 4. Inspect User-Agent.
	rawUA := r.UserAgent()
	uaRes := Canonicalize(rawUA)
	for _, agent := range scannerAgents {
		if strings.Contains(uaRes.Canonical, agent) {
			out.score += 85
			if out.vector == VectorNone {
				out.vector = VectorScannerUA
				out.reason = "Aggressive automated scanner User-Agent: " + agent
				recordEvidence(uaRes)
			}
			break
		}
	}

	// 5. Inspect decoded cookies and suspect headers (zero allocation when all suspect fields are empty).
	var hdrBuilder strings.Builder
	appendHeaderField := func(v string) {
		if v == "" {
			return
		}
		if hdrBuilder.Len() > 0 {
			hdrBuilder.WriteByte(' ')
		}
		hdrBuilder.WriteString(v)
	}
	appendHeaderField(r.Header.Get("Referer"))
	appendHeaderField(r.Header.Get("Origin"))
	appendHeaderField(r.Header.Get("X-Api-Key"))
	appendHeaderField(r.Header.Get("X-Original-URL"))
	appendHeaderField(r.Header.Get("X-Rewrite-URL"))
	appendHeaderField(r.Header.Get("X-Api-Version"))
	appendHeaderField(r.Header.Get("Upgrade"))
	appendHeaderField(r.Header.Get("Sec-WebSocket-Protocol"))
	appendHeaderField(r.Header.Get("Sec-WebSocket-Extensions"))
	if r.Header.Get("Cookie") != "" {
		for _, c := range r.Cookies() {
			if c.Name == t.honeyCookieName || strings.HasPrefix(c.Name, "_edge_chk_") || c.Name == "__cp_studio_token" {
				continue
			}
			if hdrBuilder.Len() > 0 {
				hdrBuilder.WriteByte(' ')
			}
			hdrBuilder.WriteString(c.Name)
			hdrBuilder.WriteByte('=')
			hdrBuilder.WriteString(c.Value)
			hdrBuilder.WriteByte(';')
		}
	}
	var headerRes CanonicalResult
	if hdrBuilder.Len() > 0 {
		headerRes = Canonicalize(strings.TrimSpace(hdrBuilder.String()))
	}

	// 6. Inspect up to 128 KB request body across leading 64 KB, bridge, trailing 32 KB, and multipart/form-data parts.
	origBody := r.Body
	bodyPtr, totalBodyRead, truncatedOver128K, bodyErr, isTimeout := readRequestBodyForInspection(r, MaxInspectBodyBytes)
	if bodyErr != nil {
		out.bodyReadErr = bodyErr
		out.bodyReadTimeout = isTimeout
		return out
	}
	var bodyBuf []byte
	if bodyPtr != nil {
		defer func() {
			// CP-016: Clone all retained strings on the named return struct before wrapping r.Body
			// so zero sub-slices of *bodyPtr can ever escape inspectRequest.
			out.cloneStrings()
			if out.bodyReadErr != nil {
				_ = origBody.Close()
				releaseInspectSlice(bodyPtr)
				return
			}
			r.Body = newPooledRewindBody(origBody, bodyPtr, totalBodyRead)
		}()
		inspectLen := totalBodyRead
		if int64(inspectLen) > MaxInspectBodyBytes {
			inspectLen = MaxInspectBodyBytes
		}
		bodyBuf = (*bodyPtr)[:inspectLen]
	}
	bodyWindows := buildBodyInspectionWindows(bodyBuf)
	if mpSurf, ok, mpErr := extractMultipartFormSurface(r, bodyBuf, truncatedOver128K); mpErr != nil {
		out.bodyReadErr = mpErr
		return out
	} else if ok {
		bodyWindows = append([]CanonicalResult{mpSurf}, bodyWindows...)
	}
	paddingScore, paddingReason := detectBodyPaddingAnomaly(r, bodyBuf, truncatedOver128K)

	// 6a-ws. Inspect HTTP Upgrade / WebSocket tunneling, h2c smuggling, and Cross-Site WebSocket Hijacking probes.
	t.mu.Lock()
	allowWS := t.allowWebSockets
	t.mu.Unlock()
	if wsScore, wsReason, wsEv := inspectWebSocketAndUpgrade(r, allowWS); wsScore > 0 {
		out.score += wsScore
		if out.vector == VectorNone {
			out.vector = VectorWebSocketProbe
			out.reason = wsReason
			recordEvidence(wsEv)
		}
	}

	// 6a. Stateful Causal Honey-Chain: detect replay of any HMAC-verified steganographic bait credential!
	if cTok, cKind, ok := t.detectReplayedStegoCredential(r, bodyBuf); ok {
		out.score += 100
		out.vector = VectorCausalHoneyChain
		out.reason = "Replayed HMAC-verified steganographic bait credential (" + cKind + ")"
		out.causalToken = cTok
		out.causalKind = cKind
		recordEvidence(uriRes)
	}

	// 6b. DNS Rebinding & Unauthorized Wildcard Recon Subdomain Sinkhole.
	if dnsScore, dnsReason := t.inspectHostAndDNS(r); dnsScore > 0 {
		out.score += dnsScore
		if out.vector == VectorNone {
			out.vector = VectorDNSSinkhole
			out.reason = dnsReason
			recordEvidence(Canonicalize("Host: " + r.Host))
		}
	}

	// 6c. Native TLS ClientHello Browser-Spoofing Detector.
	if tlsScore, tlsReason := inspectTLSBrowserSpoofing(r); tlsScore > 0 {
		out.score += tlsScore
		if out.vector == VectorNone {
			out.vector = VectorBrowserTLSSpoof
			out.reason = tlsReason
			recordEvidence(uaRes)
		}
	}

	surfaces := make([]CanonicalResult, 0, 5+len(bodyWindows))
	surfaces = append(surfaces, uriRes, pathRes, uaRes, headerRes, Canonicalize(r.Host))
	surfaces = append(surfaces, bodyWindows...)

	// 6d. Out-of-Band DNS Callback / Interaction Exfiltration Probe Interception.
	for _, surf := range surfaces {
		if surf.Canonical == "" {
			continue
		}
		for _, oobDom := range oobDNSDomains {
			if strings.Contains(surf.Canonical, oobDom) {
				out.score += 95
				if out.vector == VectorNone || out.vector == VectorScannerUA {
					out.vector = VectorOOBDNSProbe
					out.reason = "Out-of-band DNS callback domain intercepted (" + oobDom + ")"
					recordEvidence(surf)
				}
				break
			}
		}
	}

	isPriorityPerimeterTrap := func(v Vector) bool {
		return v == VectorHoneyTrap || v == VectorCausalHoneyChain || v == VectorDNSSinkhole
	}

	applyRuleGroup := func(rules []signatureRule, candidates []CanonicalResult, highSpecificity bool) {
		for _, surf := range candidates {
			if surf.Canonical == "" {
				continue
			}
			for _, rule := range rules {
				if !matchesRuleWithContext(surf, rule) {
					continue
				}
				out.score += rule.score
				if out.vector == VectorNone || out.vector == VectorScannerUA || (highSpecificity && !isPriorityPerimeterTrap(out.vector)) {
					out.vector = rule.vector
					out.reason = rule.reason
					recordEvidence(surf)
				}
				return
			}
		}
	}

	applyRuleGroup(sqliRules, surfaces, true)
	applyRuleGroup(noSQLiRules, surfaces, true)
	applyRuleGroup(sstiRules, surfaces, true)
	applyRuleGroup(cmdInjectionRules, surfaces, true)
	applyRuleGroup(ssrfRules, surfaces, true)
	applyRuleGroup(xxeRules, surfaces, true)
	applyRuleGroup(traversalRules, surfaces, false)

	pathOverrideSurface := cleanPath + " " + strings.ToLower(r.Header.Get("X-Original-URL")+" "+r.Header.Get("X-Rewrite-URL"))
	if cleanPath == "/backup" || strings.HasPrefix(cleanPath, "/backup/") || strings.HasPrefix(cleanPath, "/backup.") {
		out.score += 70
		if out.vector == VectorNone {
			out.vector = VectorRecon
			out.reason = "Backup archive directory enumeration"
			recordEvidence(uriRes)
		}
	} else {
		applyRuleGroup(reconPathRules, []CanonicalResult{{
			Raw:        rawURI,
			Canonical:  pathOverrideSurface,
			Obfuscated: pathRes.Obfuscated || uriRes.Obfuscated,
			Transforms: uriRes.Transforms,
		}}, false)
	}

	applyRuleGroup(rceXSSRules, surfaces, false)
	applyRuleGroup(interactiveProbeRules, surfaces, false)

	// 7. Adaptive Immune Antibody Check: match novel self-learned exploit motifs vetted against GoldenHumanCorpus.
	t.mu.Lock()
	immuneMatcher := t.immune
	t.mu.Unlock()
	if immuneMatcher != nil && out.score == 0 {
		for _, surf := range surfaces {
			if matched, sig := immuneMatcher.Match(surf.Canonical, surf.CompactShadow); matched {
				out.score += 80
				out.vector = VectorAdaptiveImmune
				out.reason = "Matched self-learned Adaptive Immune antibody (" + sig + ")"
				recordEvidence(surf)
				break
			}
		}
	}

	if paddingScore > 0 {
		out.score += paddingScore
		if out.vector == VectorNone {
			out.vector = VectorInteractiveProbe
			out.reason = paddingReason
			if len(bodyWindows) > 0 {
				recordEvidence(bodyWindows[len(bodyWindows)-1])
			}
		}
	}

	out.cloneStrings()
	return out
}

func buildBodyInspectionWindows(buf []byte) []CanonicalResult {
	n := len(buf)
	if n == 0 {
		return nil
	}
	if n <= LeadingBodyWindowBytes {
		return []CanonicalResult{Canonicalize(string(buf))}
	}

	windows := make([]CanonicalResult, 0, 3)
	// Leading 64 KB window
	windows = append(windows, Canonicalize(string(buf[:LeadingBodyWindowBytes])))

	// Middle bridge window (covers 48 KB .. 100 KB so payloads seated between leading 64 KB and trailing 32 KB cannot hide)
	midStart := LeadingBodyWindowBytes - 4096
	midEnd := n - TrailingBodyWindowBytes + 4096
	if midEnd > midStart {
		if midEnd > n {
			midEnd = n
		}
		windows = append(windows, Canonicalize(string(buf[midStart:midEnd])))
	}

	// Trailing 32 KB window
	trailStart := n - TrailingBodyWindowBytes
	if trailStart < 0 {
		trailStart = 0
	}
	trailStr := string(buf[trailStart:])
	if len(trailStr) > 320 {
		// Trim leading padding chaff in the forensic raw snippet if the exploit sits near the tail end
		trimmed := strings.TrimLeft(trailStr, " \t\r\nA0x_")
		if len(trimmed) > 0 && len(trimmed) < len(trailStr) {
			res := Canonicalize(trailStr)
			res.Raw = "...[padded]..." + truncateForensic(trimmed, 240)
			windows = append(windows, res)
			return windows
		}
	}
	windows = append(windows, Canonicalize(trailStr))
	return windows
}

// detectBodyPaddingAnomaly scores unauthenticated requests attempting WAF body-limit bypass via repetitive padding bloat.
func detectBodyPaddingAnomaly(r *http.Request, buf []byte, exceeded128KB bool) (int, string) {
	if len(buf) < 32768 {
		return 0, ""
	}
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return 0, ""
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	isParamPayload := strings.Contains(ct, "json") || strings.Contains(ct, "urlencoded") || ct == ""
	if !isParamPayload {
		return 0, ""
	}

	var freq [256]int
	wsCount := 0
	maxByteFreq := 0
	for _, b := range buf {
		freq[b]++
		if freq[b] > maxByteFreq {
			maxByteFreq = freq[b]
		}
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' {
			wsCount++
		}
	}

	domRatio := float64(maxByteFreq) / float64(len(buf))
	wsRatio := float64(wsCount) / float64(len(buf))

	if domRatio >= 0.82 || wsRatio >= 0.80 {
		return 55, fmt.Sprintf("Unauthenticated WAF body-padding anomaly (%d bytes repetitive filler)", len(buf))
	}
	if exceeded128KB && (domRatio >= 0.65 || wsRatio >= 0.65) {
		return 55, "Oversized >128KB unauthenticated padded parameter payload"
	}
	return 0, ""
}

func matchesRuleWithContext(surf CanonicalResult, rule signatureRule) bool {
	if rule.pattern == "union select" || rule.pattern == "unionselect" {
		return hasSQLUnionSelectContext(surf)
	}

	matched := strings.Contains(surf.Canonical, rule.pattern)
	if !matched && rule.matchShadow && surf.CompactShadow != "" {
		cp := rule.pattern
		if strings.IndexByte(cp, ' ') >= 0 {
			if cached, ok := precomputedCompactPatterns[cp]; ok {
				cp = cached
			} else {
				cp = strings.ReplaceAll(cp, " ", "")
			}
		}
		matched = strings.Contains(surf.CompactShadow, cp)
	}
	return matched
}

func hasSQLUnionSelectContext(surf CanonicalResult) bool {
	s := surf.Canonical
	hasBoundaryMatch := false

	idx := 0
	for {
		pos := strings.Index(s[idx:], "union select")
		if pos < 0 {
			break
		}
		absPos := idx + pos
		after := absPos + len("union select")
		beforeOK := absPos == 0 || !isAlpha(s[absPos-1])
		afterOK := after >= len(s) || !isAlpha(s[after])
		if beforeOK && afterOK {
			hasBoundaryMatch = true
			break
		}
		idx = after
	}

	if !hasBoundaryMatch {
		if surf.Obfuscated && strings.Contains(surf.CompactShadow, "unionselect") {
			return true
		}
		return false
	}

	if surf.Obfuscated {
		return true
	}
	for _, indicator := range []string{
		"--", "/*", "*/", ";", "select *", "select null",
		"select 0", "select 1", "select 2", "select 3", "select 4",
		"select 5", "select 6", "select 7", "select 8", "select 9",
		"select @@", "version(", "concat(", "database(", "user(", "chr(", "char(",
	} {
		if strings.Contains(s, indicator) {
			return true
		}
	}
	if pos := strings.Index(s, "union select "); pos >= 0 {
		tail := s[pos+len("union select "):]
		if len(tail) > 48 {
			tail = tail[:48]
		}
		if strings.Contains(tail, ",") {
			return true
		}
	}
	return hasNonContractionQuote(s)
}

func hasNonContractionQuote(s string) bool {
	if strings.Contains(s, `"`) && !strings.HasPrefix(strings.TrimSpace(s), "{") {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '\'' {
			continue
		}
		prevAlpha := i > 0 && isAlpha(s[i-1])
		nextAlpha := i+1 < len(s) && isAlpha(s[i+1])
		if !(prevAlpha && nextAlpha) {
			return true
		}
	}
	return false
}

func isAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

const (
	defaultPooledInspectCap = 8192
	maxPooledInspectCap     = MaxInspectBodyBytes + 16384
)

var bodyInspectSlicePool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, defaultPooledInspectCap)
		return &b
	},
}

func acquireInspectSlice(hint int) *[]byte {
	bp := bodyInspectSlicePool.Get().(*[]byte)
	b := (*bp)[:0]
	if hint > cap(b) {
		if hint > maxPooledInspectCap {
			hint = maxPooledInspectCap
		}
		b = make([]byte, 0, hint)
	}
	*bp = b
	return bp
}

func releaseInspectSlice(bp *[]byte) {
	if bp == nil {
		return
	}
	b := *bp
	if cap(b) > maxPooledInspectCap {
		return
	}
	clear(b)
	*bp = b[:0]
	bodyInspectSlicePool.Put(bp)
}

// pooledRewindBody replays the inspected prefix from a pooled *[]byte slice before delegating to origBody.
// Read and Close are safe for concurrent invocation, and mu is never held across blocking origBody I/O (CP-016).
type pooledRewindBody struct {
	mu        sync.Mutex
	buf       *[]byte
	offset    int
	limit     int
	closed    bool
	origBody  io.ReadCloser
	closeOnce sync.Once
	closeErr  error
}

func newPooledRewindBody(origBody io.ReadCloser, buf *[]byte, limit int) *pooledRewindBody {
	if buf != nil && limit <= 0 {
		releaseInspectSlice(buf)
		buf = nil
		limit = 0
	}
	return &pooledRewindBody{
		buf:      buf,
		offset:   0,
		limit:    limit,
		origBody: origBody,
	}
}

func (p *pooledRewindBody) Read(dst []byte) (int, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	if p.buf != nil {
		if p.offset < p.limit {
			n := copy(dst, (*p.buf)[p.offset:p.limit])
			p.offset += n
			if p.offset >= p.limit {
				releaseInspectSlice(p.buf)
				p.buf = nil
			}
			p.mu.Unlock()
			return n, nil
		}
		releaseInspectSlice(p.buf)
		p.buf = nil
	}
	orig := p.origBody
	p.mu.Unlock()
	return orig.Read(dst)
}

func (p *pooledRewindBody) Close() error {
	p.mu.Lock()
	p.closed = true
	if p.buf != nil {
		releaseInspectSlice(p.buf)
		p.buf = nil
	}
	orig := p.origBody
	p.mu.Unlock()

	p.closeOnce.Do(func() {
		if orig != nil {
			p.closeErr = orig.Close()
		}
	})
	return p.closeErr
}

func readRequestBodyForInspection(r *http.Request, limit int64) (bufPtr *[]byte, totalRead int, exceeded bool, readErr error, isTimeout bool) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 ||
		r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return nil, 0, false, nil, false
	}

	origCloser := r.Body
	maxRead := int(limit) + 1
	hint := defaultPooledInspectCap
	if r.ContentLength > 0 {
		if r.ContentLength < int64(maxRead) {
			hint = int(r.ContentLength)
		} else {
			hint = maxRead
		}
	}

	bp := acquireInspectSlice(hint)
	b := (*bp)[:0]

	for len(b) < maxRead {
		if len(b) == cap(b) {
			nextCap := cap(b) * 2
			if nextCap < defaultPooledInspectCap {
				nextCap = defaultPooledInspectCap
			}
			if nextCap > maxRead {
				nextCap = maxRead
			}
			grown := make([]byte, len(b), nextCap)
			copy(grown, b)
			clear(b)
			b = grown
		}
		avail := cap(b)
		if avail > maxRead {
			avail = maxRead
		}
		n, err := origCloser.Read(b[len(b):avail])
		if n > 0 {
			b = b[:len(b)+n]
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			*bp = b
			_ = origCloser.Close()
			releaseInspectSlice(bp)
			var netErr net.Error
			timedOut := errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
			return nil, 0, false, err, timedOut
		}
	}

	*bp = b
	return bp, len(b), int64(len(b)) > limit, nil, false
}

func (t *Tracker) extractClientIP(r *http.Request) string {
	peerIP := parseRemoteHost(r.RemoteAddr)

	if t.isTrustedForwarder(peerIP) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			if candidate := strings.TrimSpace(parts[0]); candidate != "" {
				if addr, err := netip.ParseAddr(candidate); err == nil {
					return addr.String()
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if addr, err := netip.ParseAddr(xri); err == nil {
				return addr.String()
			}
		}
	}

	if peerIP != "" {
		return peerIP
	}
	return "0.0.0.0"
}

func (t *Tracker) isTrustedForwarder(peerIP string) bool {
	if t.trustAllXFF {
		return true
	}
	if len(t.trustedProxies) == 0 || peerIP == "" {
		return false
	}
	addr, err := netip.ParseAddr(peerIP)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range t.trustedProxies {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func parseRemoteHost(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err == nil && host != "" {
		return host
	}
	return trimmed
}

func truncateForensic(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
