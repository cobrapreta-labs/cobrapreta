package tardigrade

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cobrapreta-labs/cobrapreta/internal/cobrapreta"
	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/funnelweb"
	"github.com/cobrapreta-labs/cobrapreta/internal/octopus"
	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
	"github.com/cobrapreta-labs/cobrapreta/internal/ratel"
	"github.com/cobrapreta-labs/cobrapreta/internal/telemetry"
)

// Dependencies bundles the biomimetic defense modules, proxy posture, route policies, Fleet Mesh, and SIEM hooks coordinated by Tardigrade.
type Dependencies struct {
	UpstreamURL       string
	ProxyMode         string
	RoutePolicies     []config.RoutePolicyConfig
	LocalWriteTimeout time.Duration
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error)
	Hub               *telemetry.Hub
	Pheromone         *pheromone.Tracker
	Ratel             *ratel.Guard
	FunnelWeb         *funnelweb.Labyrinth
	CobraVenom        *cobrapreta.Engine
	Octopus           *octopus.Brain
	OnTrapEvent       func(ev telemetry.Event, fromFleet bool)
}

// Shield is the Tardigrade reverse-proxy isolation layer protecting the real upstream service.
type Shield struct {
	upstream          *url.URL
	proxy             *httputil.ReverseProxy
	transport         *http.Transport
	proxyMode         string
	routePolicies     []config.RoutePolicyConfig
	localWriteTimeout time.Duration
	hub               *telemetry.Hub
	phero             *pheromone.Tracker
	ratel             *ratel.Guard
	labyrinth         *funnelweb.Labyrinth
	venom             *cobrapreta.Engine
	octopus           *octopus.Brain
	onTrapEvent       func(ev telemetry.Event, fromFleet bool)
}

type pooledCopyBuffer struct {
	pool sync.Pool
}

var sharedProxyBufferPool = &pooledCopyBuffer{
	pool: sync.Pool{
		New: func() any {
			buf := make([]byte, 32*1024)
			return &buf
		},
	},
}

func (p *pooledCopyBuffer) Get() []byte {
	bp := p.pool.Get().(*[]byte)
	return *bp
}

func (p *pooledCopyBuffer) Put(b []byte) {
	if cap(b) < 32*1024 {
		return
	}
	b = b[:32*1024]
	p.pool.Put(&b)
}

type eofTrackingBody struct {
	rc     io.ReadCloser
	reqCtx context.Context
	hub    *telemetry.Hub
	once   sync.Once
	sawEOF atomic.Bool
}

func (b *eofTrackingBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if err == io.EOF {
		b.sawEOF.Store(true)
		b.once.Do(func() {
			b.hub.RecordUpstreamCompleted()
		})
	} else if err != nil {
		b.once.Do(func() {
			if b.reqCtx != nil && b.reqCtx.Err() != nil {
				b.hub.RecordClientAborted()
			} else {
				b.hub.RecordUpstreamError()
			}
		})
	}
	return n, err
}

func (b *eofTrackingBody) Close() error {
	err := b.rc.Close()
	if !b.sawEOF.Load() {
		b.once.Do(func() {
			b.hub.RecordClientAborted()
		})
	}
	return err
}

// NewShield creates a hardened reverse-proxy isolation handler fronting UpstreamURL with dedicated Transport timeouts and zero static wire identifiers.
func NewShield(deps Dependencies) (*Shield, error) {
	target, err := url.Parse(deps.UpstreamURL)
	if err != nil || target.Scheme == "" || target.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q", deps.UpstreamURL)
	}

	// Conservative default posture: "shadow" unless "enforce" is explicitly configured (CP-005, CP-015).
	mode := strings.ToLower(strings.TrimSpace(deps.ProxyMode))
	if mode != "enforce" {
		mode = "shadow"
	}

	localWriteTimeout := deps.LocalWriteTimeout
	if localWriteTimeout <= 0 {
		localWriteTimeout = 20 * time.Second
	}

	policies := make([]config.RoutePolicyConfig, 0, len(deps.RoutePolicies))
	for _, p := range deps.RoutePolicies {
		pfx := strings.TrimSpace(p.Prefix)
		m := strings.ToLower(strings.TrimSpace(p.Mode))
		if pfx != "" && m != "" {
			policies = append(policies, config.RoutePolicyConfig{Prefix: pfx, Mode: m})
		}
	}
	// Longest prefix wins for deterministic route policy matching
	sort.Slice(policies, func(i, j int) bool {
		return len(policies[i].Prefix) > len(policies[j].Prefix)
	})

	dialFn := deps.DialContext
	if dialFn == nil {
		dialFn = (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
	}

	// Dedicated, bounded upstream http.Transport (CP-007)
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialFn,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		MaxConnsPerHost:       128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	if deps.Hub != nil {
		deps.Hub.SetProxyMode(mode)
		deps.Hub.EnsureUpstreamOrigin(target.String())
	}

	s := &Shield{
		upstream:          target,
		transport:         transport,
		proxyMode:         mode,
		routePolicies:     policies,
		localWriteTimeout: localWriteTimeout,
		hub:               deps.Hub,
		phero:             deps.Pheromone,
		ratel:             deps.Ratel,
		labyrinth:         deps.FunnelWeb,
		venom:             deps.CobraVenom,
		octopus:           deps.Octopus,
		onTrapEvent:       deps.OnTrapEvent,
	}

	rp := &httputil.ReverseProxy{
		Transport:     transport,
		BufferPool:    sharedProxyBufferPool,
		FlushInterval: 100 * time.Millisecond,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			for k := range pr.Out.Header {
				lk := strings.ToLower(k)
				if strings.HasPrefix(lk, "x-edge-") || strings.HasPrefix(lk, "x-cobrapreta-") {
					pr.Out.Header.Del(k)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			s.hub.RecordUpstreamHeadersReceived()
			// Preserve io.ReadWriteCloser untouched on 101 Switching Protocols (WebSocket upgrades).
			if resp.StatusCode == http.StatusSwitchingProtocols {
				s.hub.RecordUpstreamCompleted()
				return nil
			}
			if resp.Body == nil || resp.Body == http.NoBody {
				s.hub.RecordUpstreamCompleted()
				return nil
			}
			var reqCtx context.Context
			if resp.Request != nil {
				reqCtx = resp.Request.Context()
			}
			resp.Body = &eofTrackingBody{
				rc:     resp.Body,
				reqCtx: reqCtx,
				hub:    s.hub,
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, proxyErr error) {
			s.applyLocalWriteDeadline(w)
			if r != nil && r.Context().Err() != nil {
				s.hub.RecordClientAborted()
				return
			}
			s.hub.RecordUpstreamError()
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"bad_gateway","code":502}` + "\n"))
		},
	}
	s.proxy = rp

	return s, nil
}

func (s *Shield) applyLocalWriteDeadline(w http.ResponseWriter) {
	if s.localWriteTimeout <= 0 {
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.localWriteTimeout))
}

func (s *Shield) clearWriteDeadlineForStreaming(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
}

func (s *Shield) resolveRouteMode(reqPath string) string {
	for _, rp := range s.routePolicies {
		if reqPath == rp.Prefix || strings.HasPrefix(reqPath, rp.Prefix) {
			return rp.Mode
		}
	}
	return ""
}

func (s *Shield) forwardToUpstream(w http.ResponseWriter, r *http.Request) {
	s.clearWriteDeadlineForStreaming(w)
	s.hub.RecordUpstreamForwarded()
	s.proxy.ServeHTTP(w, r)
}

// ServeHTTP inspects every request through route policies, Ratel, and Pheromone before forwarding upstream or diverting to the Illusion Universe.
func (s *Shield) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.hub.RecordRequest()

	// 0. Per-route allowlist / inspection-bypass fast path (CP-005): e.g. /healthz, /static/
	routeMode := s.resolveRouteMode(r.URL.Path)
	if routeMode == "allowlist" || routeMode == "bypass_inspection" {
		s.hub.RecordCleanClassified()
		s.forwardToUpstream(w, r)
		return
	}
	shadowOnly := s.proxyMode == "shadow"
	if routeMode == "shadow_only" {
		shadowOnly = true
	} else if routeMode == "enforce" {
		shadowOnly = false
	}

	fp, clientIP := s.phero.Fingerprint(r)

	if !shadowOnly {
		// 1. Handle Ratel SHA-256 Proof-of-Work verification endpoint.
		if r.URL.Path == ratel.VerifyEndpoint {
			s.applyLocalWriteDeadline(w)
			if s.ratel.HandleVerifyEndpoint(w, r, fp) {
				s.hub.RecordPoWSolved()
				s.hub.Publish(telemetry.Event{
					Type:        telemetry.EventRatelPoWSolved,
					Module:      "ratel",
					Severity:    "info",
					Fingerprint: fp,
					ClientIP:    clientIP,
					Method:      r.Method,
					Path:        r.URL.Path,
					Vector:      "pow_verified",
					Detail:      "Client solved SHA-256 Proof-of-Work challenge",
					PoWBits:     s.ratel.DifficultyBits(),
				})
			}
			return
		}

		// 2. If Canary anti-ransomware lockdown is engaged, isolate the upstream completely.
		if s.hub.IsLockdown() {
			s.hub.RecordLocalDeceptionServed()
			s.serveIllusionUniverse(w, r, pheromone.Decision{
				Fingerprint:   fp,
				ClientIP:      clientIP,
				HitCount:      3,
				Trapped:       true,
				Vector:        pheromone.VectorInteractiveProbe,
				RequestVector: pheromone.VectorInteractiveProbe,
				Reason:        "Canary lockdown active: upstream isolated",
			})
			return
		}

		// 3. Ratel Honey Badger velocity check & asymmetric SHA-256 PoW gate.
		s.applyLocalWriteDeadline(w)
		ratelRes := s.ratel.Evaluate(w, r, fp)
		if ratelRes.SolvedInline {
			s.hub.RecordPoWSolved()
			s.hub.Publish(telemetry.Event{
				Type:        telemetry.EventRatelPoWSolved,
				Module:      "ratel",
				Severity:    "info",
				Fingerprint: fp,
				ClientIP:    clientIP,
				Method:      r.Method,
				Path:        r.URL.Path,
				Vector:      "pow_verified_inline",
				Detail:      "Client solved inline SHA-256 Proof-of-Work header",
				PoWBits:     s.ratel.DifficultyBits(),
			})
		}
		if !ratelRes.Allowed {
			bits := s.ratel.DifficultyBits()
			s.hub.RecordPoWIssued(bits)
			s.hub.RecordLocalDeceptionServed()
			s.hub.Publish(telemetry.Event{
				Type:        telemetry.EventRatelPoWIssued,
				Module:      "ratel",
				Severity:    "warn",
				Fingerprint: fp,
				ClientIP:    clientIP,
				Method:      r.Method,
				Path:        r.URL.Path,
				Vector:      "high_velocity_burst",
				Detail:      fmt.Sprintf("Issued %d-bit SHA-256 Proof-of-Work challenge", bits),
				PoWBits:     bits,
			})
			return
		}
	}

	// 4. Pheromone multi-pass anti-evasion inspection, stream integrity verification, and CGNAT-safe Dual-Key lookup.
	decision := s.phero.Evaluate(r)
	if decision.BodyReadError != nil {
		// CP-008: Never forward partial, reset, or corrupted request streams to upstream.
		s.applyLocalWriteDeadline(w)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if decision.BodyReadTimeout {
			w.WriteHeader(http.StatusRequestTimeout)
			_, _ = w.Write([]byte(`{"error":"request_timeout","code":408}` + "\n"))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"malformed_request_stream","code":400}` + "\n"))
		return
	}

	if !shadowOnly && s.phero.RobotsBaitEnabled() && (r.URL.Path == "/robots.txt" || r.URL.Path == "/.well-known/security-endpoints") {
		s.serveZeroClickBaitIndex(w, r, fp)
		s.hub.RecordLocalDeceptionServed()
		if !decision.Trapped {
			s.hub.RecordCleanClassified()
		}
		return
	}

	if !decision.Trapped {
		if !shadowOnly {
			if _, err := r.Cookie(s.phero.HoneyCookieName()); err != nil {
				s.phero.IssueHoneyCookie(w, fp)
			}
		}
		s.hub.RecordCleanClassified()
		s.forwardToUpstream(w, r)
		return
	}

	// Shadow Mode (global or per-route shadow_only): audit detection in telemetry without diverting live traffic!
	if shadowOnly {
		s.hub.Publish(telemetry.Event{
			Type:             telemetry.EventPheromoneTag,
			Module:           "pheromone",
			Severity:         "warn",
			ShadowMode:       true,
			Fingerprint:      decision.Fingerprint,
			ClientIP:         decision.ClientIP,
			Method:           r.Method,
			Path:             r.URL.RequestURI(),
			Vector:           string(decision.Vector),
			Detail:           fmt.Sprintf("[SHADOW] Would divert fingerprint (score=%d): %s", decision.TotalScore, decision.Reason),
			RawPayload:       decision.RawPayload,
			CanonicalPayload: decision.CanonicalPayload,
			Obfuscated:       decision.Obfuscated,
			Transforms:       decision.Transforms,
			Score:            decision.TotalScore,
		})
		s.forwardToUpstream(w, r)
		return
	}

	if decision.NewlyTrapped {
		s.hub.RecordTrappedSession()
		s.hub.SetActiveTrapped(s.phero.ActiveTrappedCount())
		ev := s.hub.Publish(telemetry.Event{
			Type:             telemetry.EventPheromoneTag,
			Module:           "pheromone",
			Severity:         "critical",
			Fingerprint:      decision.Fingerprint,
			ClientIP:         decision.ClientIP,
			Method:           r.Method,
			Path:             r.URL.RequestURI(),
			Vector:           string(decision.Vector),
			Detail:           fmt.Sprintf("Fingerprint marked (score=%d): %s", decision.TotalScore, decision.Reason),
			RawPayload:       decision.RawPayload,
			CanonicalPayload: decision.CanonicalPayload,
			Obfuscated:       decision.Obfuscated,
			Transforms:       decision.Transforms,
			Score:            decision.TotalScore,
			StegoSample:      decision.CausalToken,
			StegoKind:        decision.CausalKind,
			StegoVerified:    decision.CausalToken != "",
		})
		if s.onTrapEvent != nil {
			s.onTrapEvent(ev, decision.FromFleetMesh)
		}
	}

	// 5. Trapped attacker in enforce mode: silently divert into the HTTP 200 OK Illusion Universe.
	s.hub.RecordLocalDeceptionServed()
	s.serveIllusionUniverse(w, r, decision)
}

func (s *Shield) serveZeroClickBaitIndex(w http.ResponseWriter, r *http.Request, fingerprint string) {
	s.applyLocalWriteDeadline(w)
	s.phero.IssueHoneyCookie(w, fingerprint)
	w.Header().Set("Cache-Control", "public, max-age=300")
	baits := s.phero.BaitPaths()

	if r.URL.Path == "/.well-known/security-endpoints" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"restricted_routes": baits,
		})
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	var b strings.Builder
	b.WriteString("User-agent: *\n")
	for _, p := range baits {
		b.WriteString("Disallow: ")
		b.WriteString(p)
		b.WriteString("/\n")
	}
	_, _ = w.Write([]byte(b.String()))
}

func (s *Shield) serveIllusionUniverse(w http.ResponseWriter, r *http.Request, decision pheromone.Decision) {
	s.applyLocalWriteDeadline(w)
	persona := s.octopus.ApplyPolymorphicHeaders(w, r, decision.Fingerprint)
	s.phero.IssueHoneyCookie(w, decision.Fingerprint)

	// Route 0: Stateful Anti-AI Causal Honey-Chain (attacker replayed an HMAC-verified steganographic decoy credential!)
	if decision.RequestVector == pheromone.VectorCausalHoneyChain || decision.CausalToken != "" {
		illusion := s.octopus.SynthesizeCausalChain(r, decision.CausalToken, decision.CausalKind, decision.HitCount)
		w.Header().Set("Content-Type", illusion.ContentType)
		elapsed := s.labyrinth.StreamTarpitProgressive(r.Context(), w, http.StatusOK, illusion.Body, decision.Fingerprint, decision.HitCount, r.URL.RequestURI())
		s.octopus.RecordPersonaOutcome(persona, maxMillis(elapsed))
		stegoOK, stegoKind := s.venom.VerifyStegoCredential(illusion.StegoSample)
		s.hub.RecordOctopusIllusion(illusion.Tier, false)
		ev := s.hub.Publish(telemetry.Event{
			Type:             telemetry.EventOctopusIllusion,
			Module:           "octopus",
			Severity:         "critical",
			Fingerprint:      decision.Fingerprint,
			ClientIP:         decision.ClientIP,
			Method:           r.Method,
			Path:             r.URL.RequestURI(),
			Vector:           string(pheromone.VectorCausalHoneyChain),
			Detail:           fmt.Sprintf("Causal honey-chain stage #%d accepted fake %s and fed rotated shard lease", decision.HitCount, decision.CausalKind),
			RawPayload:       decision.RawPayload,
			CanonicalPayload: decision.CanonicalPayload,
			Persona:          persona,
			Score:            decision.TotalScore,
			StegoSample:      illusion.StegoSample,
			StegoKind:        stegoKind,
			StegoVerified:    stegoOK,
			TimeWastedMS:     maxMillis(elapsed),
			BrainTier:        illusion.Tier,
		})
		if s.onTrapEvent != nil {
			s.onTrapEvent(ev, decision.FromFleetMesh)
		}
		return
	}

	// Route A: Active SQL Injection probe -> CobraPreta GPU-hostile Argon2id Venom + Steganographic Credentials.
	if decision.RequestVector == pheromone.VectorSQLi {
		dump := s.venom.GenerateSQLiDump(r, decision.Fingerprint)
		w.Header().Set("Content-Type", dump.ContentType)
		elapsed := s.labyrinth.StreamTarpitProgressive(r.Context(), w, http.StatusOK, dump.Body, decision.Fingerprint, decision.HitCount, r.URL.RequestURI())
		s.octopus.RecordPersonaOutcome(persona, maxMillis(elapsed))
		s.hub.AddDecoyHashes(uint64(dump.HashesFed))
		s.hub.Publish(telemetry.Event{
			Type:             telemetry.EventCobraVenomDump,
			Module:           "cobrapreta",
			Severity:         "critical",
			Fingerprint:      decision.Fingerprint,
			ClientIP:         decision.ClientIP,
			Method:           r.Method,
			Path:             r.URL.RequestURI(),
			Vector:           string(decision.Vector),
			Detail:           fmt.Sprintf("Fed %d Argon2id decoys + HMAC stego key (ref=%s, persona=%s)", dump.HashesFed, dump.RequestRef, persona),
			RawPayload:       decision.RawPayload,
			CanonicalPayload: decision.CanonicalPayload,
			Obfuscated:       decision.Obfuscated,
			Transforms:       decision.Transforms,
			Persona:          persona,
			Score:            decision.TotalScore,
			HashesFed:        dump.HashesFed,
			StegoSample:      dump.StegoSample,
			StegoKind:        dump.StegoKind,
			StegoVerified:    dump.StegoVerified,
			TimeWastedMS:     maxMillis(elapsed),
		})
		return
	}

	// Route B: Directory brute-force / archive recon / dynamic honey-trap directories -> FunnelWeb Infinite Fractal Labyrinth.
	if funnelweb.ShouldTrapPath(r.URL.Path) || decision.RequestVector == pheromone.VectorHoneyTrap || (decision.Vector == pheromone.VectorScannerUA && strings.HasSuffix(r.URL.Path, "/")) {
		if strings.HasSuffix(r.URL.Path, "/") || funnelweb.ShouldTrapPath(r.URL.Path) {
			elapsed, isArtifact := s.labyrinth.ServeForClientHit(w, r, decision.Fingerprint, decision.HitCount)
			s.octopus.RecordPersonaOutcome(persona, maxMillis(elapsed))
			s.hub.RecordLabyrinthNode()
			nodeKind := "fractal directory"
			if isArtifact {
				nodeKind = "archive stream"
			}
			s.hub.Publish(telemetry.Event{
				Type:             telemetry.EventFunnelWebTarpit,
				Module:           "funnelweb",
				Severity:         "warn",
				Fingerprint:      decision.Fingerprint,
				ClientIP:         decision.ClientIP,
				Method:           r.Method,
				Path:             r.URL.RequestURI(),
				Vector:           string(decision.Vector),
				Detail:           fmt.Sprintf("Stalled in %s progressive tarpit (+%dms, hit #%d, persona=%s)", nodeKind, maxMillis(elapsed), decision.HitCount, persona),
				RawPayload:       decision.RawPayload,
				CanonicalPayload: decision.CanonicalPayload,
				Obfuscated:       decision.Obfuscated,
				Transforms:       decision.Transforms,
				Persona:          persona,
				Score:            decision.TotalScore,
				TimeWastedMS:     maxMillis(elapsed),
			})
			return
		}
	}

	// Route C: Deep interactive probe, NoSQLi, SSTI, SSRF, XXE, CmdInjection, .env, or subsequent trapped session requests -> Mimic Octopus 3-tier AI Brain.
	start := time.Now()
	illusion := s.octopus.Synthesize(r.Context(), r, decision.Vector)
	w.Header().Set("Content-Type", illusion.ContentType)
	_ = s.labyrinth.StreamTarpitProgressive(r.Context(), w, http.StatusOK, illusion.Body, decision.Fingerprint, decision.HitCount, r.URL.RequestURI())
	totalElapsed := time.Since(start)
	s.octopus.RecordPersonaOutcome(persona, maxMillis(totalElapsed))

	var stegoOK bool
	var stegoKind string
	if illusion.StegoSample != "" {
		stegoOK, stegoKind = s.venom.VerifyStegoCredential(illusion.StegoSample)
	}

	s.hub.RecordOctopusIllusion(illusion.Tier, illusion.Cached)
	s.hub.SetBrainMode(illusion.Tier)
	cacheTag := ""
	if illusion.Cached {
		cacheTag = " [LRU cached]"
	}
	s.hub.Publish(telemetry.Event{
		Type:             telemetry.EventOctopusIllusion,
		Module:           "octopus",
		Severity:         "warn",
		Fingerprint:      decision.Fingerprint,
		ClientIP:         decision.ClientIP,
		Method:           r.Method,
		Path:             r.URL.RequestURI(),
		Vector:           string(decision.Vector),
		Detail:           fmt.Sprintf("Served %s illusion%s (hit #%d, persona=%s)", illusion.Tier, cacheTag, decision.HitCount, persona),
		RawPayload:       decision.RawPayload,
		CanonicalPayload: decision.CanonicalPayload,
		Obfuscated:       decision.Obfuscated,
		Transforms:       decision.Transforms,
		Persona:          persona,
		Score:            decision.TotalScore,
		StegoSample:      illusion.StegoSample,
		StegoKind:        stegoKind,
		StegoVerified:    stegoOK,
		TimeWastedMS:     maxMillis(totalElapsed),
		BrainTier:        illusion.Tier,
	})
}

func maxMillis(d time.Duration) int64 {
	ms := d.Milliseconds()
	if ms < 1 {
		return 1
	}
	return ms
}
