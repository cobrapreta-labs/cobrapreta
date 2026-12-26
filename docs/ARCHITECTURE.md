# CobraPreta Architecture, Benchmarks & Operational Reference (`v0.1.0-beta.1`)

Deep technical manual for **CobraPreta v0.1.0-beta.1** (*Experimental Inline Defensive Reverse Proxy*). For the `CP-001` through `CP-016` security and reliability remediation matrix, see [`../AUDIT_RESPONSE.md`](../AUDIT_RESPONSE.md). For ethical testing boundaries and vulnerability disclosure, see [`../SECURITY.md`](../SECURITY.md).

---

## 1. Internal Go Package Architecture (13 Packages)

| Package | Biological Inspiration / Role | Defensive Mechanism & Bounded Resource Guarantees |
| :--- | :--- | :--- |
| **`internal/config`** | Homeostatic Regulation | YAML + `.env` loader with conservative defaults (`proxy_mode: "shadow"`, `immune.mode: "observe"`, `write_timeout_ms: 0`), 256-bit `InstanceSecretSeed` CSPRNG initialization, and `EgressReport()` central outbound channel accounting. |
| **`internal/telemetry`** | Neural Signal Bus | Lock-coordinated bounded SSE event broadcaster (`MaxSSESubscribers = 32`, `0 allocs/op` when idle) and atomic lifecycle counters (`CleanClassified`, `UpstreamForwarded`, `UpstreamHeadersReceived`, `UpstreamCompleted`, `ClientAborted`, `UpstreamErrors`). |
| **`internal/pheromone`** | Social Insect Alarm Pheromones | **CGNAT-Safe Dual-Key Memory** (`<= 65,536`-entry Session & Host LRUs): traps offending composite sessions (`IP + UA + Proto + TLS ClientHello + Client-Hints`) immediately while requiring `>= 3` distinct hostile sessions within `120s` before escalating to host/subnet-wide sticky isolation. Uses `sync.Pool` request-body rewind buffers, 3-pass anti-evasion canonicalization, `multipart/form-data` & WebSocket/`h2c` inspection, DNS rebinding guards, and OOB callback detection. |
| **`internal/immune`** | Vertebrate Adaptive Antibodies | **Observe-First Self-Learning Memory**: defaults to `mode: "observe"` with `min_distinct_sources: 2`, `24h` TTL expiry, `RevokeAntibody(id)` rollback, 256-entry audit log, `[256]bool` LUT + **3-byte trigram anchor index**, three pairwise-disjoint curated programmatic corpora (`GoldenCorpus`, `ValidationCorpus`, `HoldoutCorpus`), and transactional `fsync` persistence that aborts cleanly if `.bak` creation fails (`CP-003`). |
| **`internal/ratel`** | Honey Badger (*Mellivora capensis*) | Per-client and global burst velocity detector (`<= 65,536` LRU buckets) issuing stateless HMAC-signed SHA-256 leading-zero-bit Proof-of-Work challenges verified in constant hash operations. |
| **`internal/funnelweb`** | Funnel-Web Spider | Deterministic recursive directory/archive tree derived from `HMAC-SHA256(InstanceSecretSeed, path)` plus seed-derived `robots.txt` bait routes, streamed through a channel-semaphore-capped Micro-Tarpit (`64` global / `4` per-fingerprint slots). |
| **`internal/cobrapreta`** | São Tomé Black Cobra (*Naja peroescobari*) | **Steganographic SQLi Venom**: serves background-replenished decoy rows containing genuine memory-hard `Argon2id` hashes (`19 MiB x 2`) and `HMAC-SHA256` steganographic bait keys (`sk_live_...`, `AKIA...`, `ghp_...`) with zero static canary literals on `:8080`. Includes local **Canary Honeyfile Watcher**. |
| **`internal/octopus`** | Mimic Octopus (*Thaumoctopus mimicus*) | **Local-First Zero-Egress Brain**: runs 100% locally via Native Go Procedural synthesis + **Adaptive Persona Bandit** and **Stateful Causal Honey-Chain** shard mirages (`allow_external_ai: false` and `ollama_enabled: false` by default). Opt-in local Ollama or opt-in Google Gemini (`ALLOW_EXTERNAL_AI=true`) receives only structurally redacted metadata (`SanitizeRequestForExternalAI`). |
| **`internal/tardigrade`** | Tardigrade Cryptobiosis | Hardened `httputil.ReverseProxy` with `sync.Pool` `BufferPool`, dedicated bounded `&http.Transport` (`MaxConnsPerHost: 128`, `ResponseHeaderTimeout: 15s`), `FlushInterval: 100ms` streaming/SSE passthrough, `write_timeout_ms: 0` global streaming safety + per-request `http.ResponseController` deadlines on local responses, conservative **`proxy_mode: "shadow"`** default, and EOF-accurate stream accounting. |
| **`internal/tlsguard`** | Cuttlefish Polarized Vision | Optional native HTTPS listener (`TLS_CERT_FILE`/`TLS_KEY_FILE` or `-tls-ephemeral`) capturing `tls.ClientHelloInfo` via atomic connection holders to score clients spoofing desktop browser `User-Agent` headers. |
| **`internal/studio`** | Visual Command Cortex | Embedded (`//go:embed`) offline WOFF2 typography, 60fps WebGL 2.5D serpent posture stage, real-data SOC telemetry workspace, masked synthetic bait forensic drawer, and constant-time remote Bearer/cookie token guard. |
| **`internal/fleet`** | Army Ant Colony Relay | Disabled by default (`fleet.enabled: false`). Optional HMAC-SHA256 authenticated peer gossip (`/api/fleet/gossip`) with `60s` timestamp drift and `4,096`-nonce replay guard. |
| **`internal/alerts`** | Bio-Luminescent Distress Signal | Disabled by default (`alerts.enabled: false`). Optional bounded async webhook worker (`QueueSize: 256`) supporting **Slack / JSON** and **CEF** SIEM payloads with masked synthetic bait keys. |

---

## 2. Operational Semantics, Request Lifecycle & Governance

### 2.1 Inspected Request Lifecycle

<p align="center">
  <img src="assets/architecture-lifecycle.png" alt="CobraPreta Request Lifecycle: Route policy allowlist forwarding, Ratel HTTP 429 rate challenge, 128 KB body inspection HTTP 400/408 guard, Pheromone classification, local deception response, and Tardigrade origin forwarding" width="100%">
</p>

1. **Default `Shadow Mode` & Shared-NAT / CGNAT Topology**:
   - CobraPreta boots in `PROXY_MODE=shadow` and `IMMUNE_MODE=observe` by default so operators can inspect `[SHADOW]` events and `egress_policy` in `/api/snapshot` without affecting live sessions.
   - Standard corporate NAT and mobile CGNAT peers with distinct browser User-Agents, `Accept-Language`, `Sec-CH-UA-*`, or TLS profiles remain isolated from single-session traps below the 3-session escalation window (`TestMultiUserSharedNATCorporateMobileAndPrivacySimulation`). Privacy browsers sharing one exit IP with bit-identical masked headers and identical transport traits map to the same composite tuple; evaluate your NAT/proxy topology in `shadow` mode before enabling `enforce`.
2. **Outbound Egress Policy (`/api/snapshot` -> `egress_policy`)**:
   - **External AI, Fleet gossip, and webhooks disabled by default** (local Ollama is also disabled by default: `allow_external_ai: false`, `ollama_enabled: false`, `fleet.enabled: false`, `alerts.enabled: false`). Under `config.Default()`, CobraPreta opens outbound network connections **exclusively** to `UPSTREAM_URL` (`TestDefaultConfigDialsExclusivelyUpstreamOrigin`).
   - If you explicitly opt into Tier-1 Google Gemini (`ALLOW_EXTERNAL_AI=true` + `GEMINI_API_KEY`), `SanitizeRequestForExternalAI` strips query values, headers, cookies, bodies, JWTs, UUIDs, and emails (`<redacted>`) prior to prompt transmission.
3. **`128 KB` Request Body Inspection Window & Streaming Integrity**:
   - Bodyless requests (`GET`, `HEAD`, `OPTIONS`, or `ContentLength == 0`) skip body buffer allocation completely.
   - For requests carrying bodies, CobraPreta **detects malformed or interrupted request bodies within the configured 128 KB inspection window while preserving streaming semantics for larger uploads** via thread-safe, deadlock-free `sync.Pool` rewind buffers (`CP-008`, `CP-016`).

### 2.2 Observability & Adaptive Rule Governance

<p align="center">
  <img src="assets/architecture-governance.png" alt="CobraPreta Observability and Governance: Telemetry hub EOF/abort tracking and bounded SSE stream to Local Studio 127.0.0.1:9090 alongside observe-first adaptive memory, corpus validation, 24-hour rule lifetime, revocation, and signed backup persistence" width="100%">
</p>

4. **Stream-Safe Timeouts & Exact `UpstreamCompleted` Semantics**:
   - Global `http.Server.WriteTimeout` defaults to `0` (`write_timeout_ms: 0`) so legitimate long-lived upstream SSE streams, WebSocket upgrades, and large file downloads are not severed after 30 seconds, while bounded local PoW, tarpit, and decoy responses apply per-request deadlines via `http.ResponseController.SetWriteDeadline` (`CP-014`).
   - **`UpstreamCompleted` measures upstream origin response bodies read to `io.EOF` by the proxy** (noting downstream client TCP reception depends on final socket flush). Early client disconnects increment `ClientAborted`, and mid-stream origin drops increment `UpstreamErrors` (`CP-010`).
5. **Curated Programmatic Regression & Independent Holdout Corpora**:
   - Legitimate evaluation traffic is split into three pairwise-disjoint **curated programmatic regression and independent holdout corpora** (`0` production PII): `336` `GoldenCorpus` anti-poisoning fixtures, `150` `ValidationCorpus` calibration fixtures, and `168` test-only `HoldoutCorpus` fixtures never visible to `immune` during learning (`0 / 654` false traps).

---

## 3. Measured Go Benchmarks & Multi-Scale `0..2048` Antibody Curve

Reproducible benchmarks measured on `linux/amd64` (12 hardware threads, Go 1.23) via:

```bash
go test -bench=. -benchmem -benchtime=350ms -run=^$ ./internal/immune ./internal/tardigrade
```

All scaling sub-benchmarks assert `ActiveCount() == targetN` prior to `b.ResetTimer()`.

### 3.1 Core Proxy & Inspection Micro-Benchmarks

| Benchmark | Latency (`ns/op`) | Memory (`B/op`) | Allocs (`allocs/op`) | What Is Measured |
| :--- | ---: | ---: | ---: | :--- |
| **`BenchmarkStudioTelemetryIdle0Subscribers`** | **`9.42 ns/op`** | `0 B/op` | `0` | Per-request telemetry accounting when `:9090` has no open SSE tabs |
| **`BenchmarkStudioTelemetryActive4Subscribers`** | **`2,822 ns/op`** | `1,626 B/op` | `4` | Live event pulse fan-out across `4` active SSE Studio subscribers |
| **`BenchmarkOctopusCausalHoneyChainSynthesis`** | **`10,270 ns/op`** | `5,858 B/op` | `77` | Stateful multi-stage shard export JSON mirage + rotated HMAC stego key |
| **`BenchmarkPheromoneCleanGETInspection`** | **`16,151 ns/op`** | `7,436 B/op` | `55` | Pure clean `GET` inspection (canonicalizer + rule groups + Dual-Key LRU, body skipped) |
| **`BenchmarkPheromoneObfuscatedSQLiInspection`** | **`16,013 ns/op`** | `8,228 B/op` | `59` | 3-pass URL/comment canonicalizer + multi-surface scoring + Dual-Key LRU |
| **`BenchmarkDirectUpstreamBaseline`** | **`167,367 ns/op`** | `45,406 B/op` | `92` | Standard library `httputil.NewSingleHostReverseProxy` loopback TCP baseline |
| **`BenchmarkCobraPretaCleanPassObserve`** | **`242,568 ns/op`** | `67,989 B/op` | `193` | Full loopback proxy round-trip (`+75.2 us`, `+22.6 KB/op` net delta over stdlib baseline) |
| **`BenchmarkMultipartUploadPassthrough32KB`** | **`1,822,543 ns/op`** | `1,074,091 B/op` | `273` | `32 KB` `multipart/form-data` boundary extraction + thread-safe pooled rewind (`17.33 MB/s`) |

### 3.2 Verified `0..2048` Active Antibody Scaling Curve (`ActiveCount() == N` Asserted)

| Active Antibodies (`N`) | Clean URL Match (`ns/op`, `B/op`) | JSON Checkout Match (`ns/op`, `B/op`) | Full Proxy Clean Pass Enforce (`ns/op`, `B/op`, `allocs/op`) |
| ---: | ---: | ---: | ---: |
| **`0`** | `3.70 ns/op` · `0 B/op` | `3.40 ns/op` · `0 B/op` | `226,465 ns/op` · `63,057 B/op` · `193` |
| **`128`** | `60.17 ns/op` · `0 B/op` | `804.9 ns/op` · `0 B/op` | `231,442 ns/op` · `62,155 B/op` · `193` |
| **`512`** | `61.06 ns/op` · `0 B/op` | `724.0 ns/op` · `0 B/op` | `234,968 ns/op` · `65,437 B/op` · `193` |
| **`1,024`** | `62.95 ns/op` · `0 B/op` | `756.0 ns/op` · `0 B/op` | `223,031 ns/op` · `64,578 B/op` · `193` |
| **`2,048`** | `75.47 ns/op` · `0 B/op` | `724.7 ns/op` · `0 B/op` | `320,726 ns/op` · `64,314 B/op` · `193` |

---

## 4. Manual Curl Walkthrough, Build & Pre-Commit OPSEC Verification

### 4.1 Interactive Arena Curl Scenarios (`127.0.0.1:8080`)

With `docker compose -f docker-compose.arena.yml up --build` running locally:

```bash
# Step 1: Legitimate request with apostrophe names (passes cleanly to origin upstream)
curl -s -A "CleanBrowser/7.1" "http://127.0.0.1:8080/api/status?buyer=Sean+O%27Connor"

# Step 2: Double-encoded + inline-commented SQLi -> traps offending session & feeds Argon2id + HMAC stego decoys
curl -s -A "sqlmap/1.8" -H "Accept: application/json" \
  "http://127.0.0.1:8080/api/status?id=1%2527%20UN%2f**%2fION%20SEL%2f**%2fECT%201--"

# Step 3: Shared-NAT safety vs --random-agent escalation:
# A clean colleague browser with distinct UA/client-hints on the same IP still reaches upstream after 1-2 bad sessions,
# whereas 3 distinct hostile rotated UAs escalate host-wide sticky isolation.
curl -s -A "RotatedUA/2.0" "http://127.0.0.1:8080/api/status?id=2%27%20OR%201=1--"
curl -s -A "RotatedUA/3.0" "http://127.0.0.1:8080/api/status?id=3%27%20OR%201=1--"
curl -s -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0" "http://127.0.0.1:8080/api/status"

# Step 4: Scrape a seed-derived robots.txt trap route (score=100 FunnelWeb Labyrinth)
TRAP_PATH="$(curl -s http://127.0.0.1:8080/robots.txt | awk '/^Disallow:/ {print $2; exit}')"
curl -i -A "gobuster/3.6" "http://127.0.0.1:8080${TRAP_PATH}"
```

### 4.2 Static Build, Race Suite & Pre-Commit OPSEC Scanner

The repository includes an automated GitHub Actions workflow ([`../.github/workflows/ci.yml`](../.github/workflows/ci.yml)) for static analysis, race detection, regression testing, OPSEC checks, and reproducible benchmarks:

```bash
# Static analysis, full 13-package race-detector test suite, and verified multi-scale benchmarks
go vet ./...
go test -count=1 -race ./...
go test -bench=. -benchmem -benchtime=350ms -run=^$ ./internal/immune ./internal/tardigrade

# Build single static binary (self-hosted WOFF2 fonts & WebGL assets embedded via //go:embed)
go build -o cobrapreta ./cmd/cobrapreta

# Configure repository-local institutional Git identity and run the 7-check OPSEC + media metadata scanner
git config --local user.name "CobraPreta-Labs"
git config --local user.email "cobrapreta.labs@proton.me"
bash ./scripts/opsec_audit.sh
```

---

## 5. Repository Structure

```text
cobrapreta/
├── .github/workflows/ci.yml         # Ubuntu Go 1.23 CI (opsec_audit, go vet, -race suite, benchmarks)
├── LICENSE                          # GNU Affero General Public License v3.0 (AGPL-3.0, CobraPreta-Labs)
├── README.md                        # Overview, visual demo, quick start, governance & licensing
├── AUDIT_RESPONSE.md                # CP-001..CP-016 remediation matrix & 0..2048 scaling benchmarks
├── SECURITY.md                      # Defensive charter, localhost Arena policy & vulnerability reporting
├── AGENTS.md                        # Engineering, zero-egress, persistence & OPSEC constitution
├── DESIGN.md                        # Centralized CSS design tokens, SOC typography & 3-layer serpent hero spec
├── docs/
│   ├── ARCHITECTURE.md              # Deep package manual, operational notes, benchmarks & build reference
│   └── assets/                      # SVG banner, high-contrast architecture PNGs & live Arena demo GIF
├── cmd/cobrapreta/main.go           # Hardened CLI entrypoint (v0.1.0-beta.1), TLS/Fleet/SIEM/Immune bootstrap
├── configs/cobrapreta.example.yaml  # Documented YAML (shadow/observe defaults, write_timeout_ms: 0, zero egress)
├── .env.example                     # PROXY_MODE=shadow, IMMUNE_MODE=observe, ALLOW_EXTERNAL_AI=false, OLLAMA_ENABLED=false
├── internal/
│   ├── alerts/                      # Optional async SIEM dispatcher (disabled by default; JSON/Slack/CEF)
│   ├── cobrapreta/                  # Argon2id venom + HMAC stego credentials + Canary file watcher
│   ├── config/                      # YAML + .env validator, EgressReport(), conservative shadow/observe defaults
│   ├── fleet/                       # Optional HMAC-SHA256 Fleet Mesh gossip (disabled by default)
│   ├── funnelweb/                   # Seeded HMAC-SHA256 fractal labyrinth & semaphore-capped tarpit
│   ├── immune/                      # Trigram-indexed observe-first antibodies, 3 disjoint corpora & synced .bak state
│   ├── octopus/                     # Local-first procedural brain, PII prompt sanitizer & Causal Honey-Chain
│   ├── pheromone/                   # CGNAT-safe Dual-Key LRU, sync.Pool 128KB rewind, multipart/WS & canonicalizer
│   ├── ratel/                       # Honey Badger velocity detector & stateless SHA-256 PoW gate
│   ├── studio/                      # Embedded (//go:embed) 60fps WebGL Serpent & SOC telemetry workspace (<=32 SSE)
│   ├── tardigrade/                  # Hardened ReverseProxy, sync.Pool BufferPool, EOF accounting & benchmarks
│   ├── telemetry/                   # Lock-coordinated SSE broadcaster, EgressStatus & stream lifecycle counters
│   └── tlsguard/                    # Native HTTPS listener & TLS ClientHello browser-spoofing inspector
├── scripts/
│   ├── arena_barrage.sh             # Localhost-locked 9-stage Arena verification barrage
│   └── opsec_audit.sh               # Pre-commit code + binary media metadata OPSEC scanner
├── arena/target-dummy/main.go       # Sao Tome Sovereign Cocoa Trade Portal (protected dummy upstream)
├── Dockerfile                       # Hardened multi-stage non-root container build
└── docker-compose.arena.yml         # 1-command localhost-bound ethical testing lab (PROXY_MODE: enforce)
```
