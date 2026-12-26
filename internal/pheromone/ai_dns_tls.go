package pheromone

import (
	"hash/fnv"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/tlsguard"
)

const (
	cadenceBurstMaxGap      = 1100 * time.Millisecond
	cadenceLLMPauseMin      = 1200 * time.Millisecond
	cadenceLLMPauseMax      = 9000 * time.Millisecond
	cadenceMinBurstProbes   = 3
	cadenceMaxBurstProbes   = 12
	cadenceMinUniqueTargets = 3
)

// cadenceTracker records lightweight inter-arrival timing and endpoint mutation state per session/host
// to fingerprint autonomous tool-calling LLM pentest agents (burst -> 1.2s-9.0s LLM inference pause -> mutated URI).
type cadenceTracker struct {
	lastAt         time.Time
	burstProbes    int
	uniqueCount    int
	recentHashes   [8]uint32
	ringIdx        int
	pauseCycles    int
	alreadyFlagged bool
}

func (ct *cadenceTracker) observe(now time.Time, method, rawURI string) (triggered bool, reason string) {
	if ct.alreadyFlagged {
		return false, ""
	}
	uriHash := hashTargetSignature(method, rawURI)
	isNewTarget := true
	for i := 0; i < ct.uniqueCount && i < len(ct.recentHashes); i++ {
		if ct.recentHashes[i] == uriHash {
			isNewTarget = false
			break
		}
	}
	if isNewTarget {
		ct.recentHashes[ct.ringIdx%len(ct.recentHashes)] = uriHash
		ct.ringIdx++
		if ct.uniqueCount < len(ct.recentHashes) {
			ct.uniqueCount++
		}
	}

	if ct.lastAt.IsZero() {
		ct.lastAt = now
		ct.burstProbes = 1
		return false, ""
	}

	gap := now.Sub(ct.lastAt)
	ct.lastAt = now

	switch {
	case gap >= 0 && gap <= cadenceBurstMaxGap:
		ct.burstProbes++

	case gap >= cadenceLLMPauseMin && gap <= cadenceLLMPauseMax:
		// Check whether a bounded tool-call burst (3..12 probes) preceded this LLM inference pause
		// and whether this post-inference request mutates the URI/query target!
		if ct.burstProbes >= cadenceMinBurstProbes && ct.burstProbes <= cadenceMaxBurstProbes && isNewTarget && ct.uniqueCount >= cadenceMinUniqueTargets {
			ct.pauseCycles++
			ct.alreadyFlagged = true
			return true, "Autonomous AI agent burst-pause-mutate cadence detected"
		}
		ct.burstProbes = 1

	default:
		ct.burstProbes = 1
		ct.uniqueCount = 1
		ct.recentHashes[0] = uriHash
		ct.ringIdx = 1
	}

	return false, ""
}

func hashTargetSignature(method, rawURI string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(method))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strings.ToLower(rawURI)))
	return h.Sum32()
}

var shadowReconSubdomainPrefixes = []string{
	"vpn-dev.",
	"db-admin.",
	"staging-k8s.",
	"vault-internal.",
	"k8s-admin.",
	"corp-vpn.",
	"internal-db.",
	"dev-admin.",
	"git-internal.",
	"sso-admin.",
}

var oobDNSDomains = []string{
	"oastify.com",
	"burpcollaborator.net",
	"interact.sh",
	"interactsh.com",
	"oast.pro",
	"oast.live",
	"oast.site",
	"oast.online",
	"oast.fun",
	"oast.me",
	"dnslog.cn",
	"ceye.io",
	"bxss.me",
	"canarytokens.com",
}

// inspectHostAndDNS checks for DNS Rebinding against AllowedHosts and unauthorized wildcard recon subdomains.
func (t *Tracker) inspectHostAndDNS(r *http.Request) (score int, reason string) {
	rawHost := strings.TrimSpace(r.Host)
	if rawHost == "" {
		return 0, ""
	}
	host := normalizeHostHeader(rawHost)
	if host == "" {
		return 0, ""
	}

	// 1. Always sinkhole cloud metadata / link-local DNS rebinding Host headers.
	if host == "169.254.169.254" || host == "metadata.google.internal" || host == "0.0.0.0" {
		return 100, "DNS rebinding metadata Host header blocked (" + host + ")"
	}

	// 2. Always sinkhole unauthorized shadow-infrastructure recon subdomains (vpn-dev.*, db-admin.*, staging-k8s.*).
	for _, pfx := range shadowReconSubdomainPrefixes {
		if strings.HasPrefix(host, pfx) {
			return 100, "Unauthorized recon subdomain sinkholed (" + host + ")"
		}
	}

	// 3. Enforce explicit AllowedHosts whitelist when configured (defeats arbitrary DNS Rebinding IP/domain mismatches).
	if len(t.allowedHosts) > 0 && !matchesAllowedHosts(host, t.allowedHosts) {
		return 100, "DNS rebinding or unauthorized Host mismatch (" + host + ")"
	}

	return 0, ""
}

func normalizeHostHeader(rawHost string) string {
	h := strings.TrimSpace(strings.ToLower(rawHost))
	if strings.HasPrefix(h, "[") {
		if hostOnly, _, err := net.SplitHostPort(h); err == nil {
			return strings.Trim(hostOnly, "[]")
		}
		return strings.Trim(h, "[]")
	}
	if strings.Count(h, ":") == 1 {
		if hostOnly, _, err := net.SplitHostPort(h); err == nil {
			h = hostOnly
		}
	}
	return strings.TrimSuffix(h, ".")
}

func matchesAllowedHosts(host string, allowed []string) bool {
	for _, pattern := range allowed {
		p := normalizeHostHeader(pattern)
		if p == "" {
			continue
		}
		if p == "*" || host == p {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		}
	}
	return false
}

// inspectTLSBrowserSpoofing compares a modern browser User-Agent claim against the actual TLS ClientHello handshake profile.
func inspectTLSBrowserSpoofing(r *http.Request) (score int, reason string) {
	ua := r.UserAgent()
	claimsModernBrowser := strings.Contains(ua, "Chrome/") ||
		strings.Contains(ua, "Firefox/") ||
		(strings.Contains(ua, "Safari/") && strings.Contains(ua, "Version/"))

	if !claimsModernBrowser {
		return 0, ""
	}

	if prof, ok := tlsguard.FromContext(r.Context()); ok {
		// Genuine modern Chrome, Firefox, and Safari TLS stacks ALWAYS advertise ALPN "h2" and >= 4 cipher suites / >= 2 curves.
		if !prof.HasH2ALPN || prof.CipherCnt < 4 || prof.CurveCnt < 2 {
			return 85, "TLS ClientHello fingerprint contradicts claimed desktop browser User-Agent"
		}
	}

	// Plain-HTTP header contradiction check: HTTP/1.0 with modern Chrome/120+ User-Agent and scripting Accept-Encoding
	if r.ProtoMajor == 1 && r.ProtoMinor == 0 && strings.Contains(ua, "Chrome/12") {
		return 75, "HTTP/1.0 transport contradicts claimed modern Chromium User-Agent"
	}

	return 0, ""
}
