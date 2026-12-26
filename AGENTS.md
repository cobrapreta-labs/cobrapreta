# AGENTS.md: CobraPreta `v0.1.0-beta.1` Engineering, Audit Invariants (`CP-001`..`CP-015`) & OPSEC Constitution

Authoritative engineering, security, and UI rules for humans and AI agents modifying `github.com/cobrapreta-labs/cobrapreta` (licensed under GNU `AGPL-3.0`, Copyright 2026 `CobraPreta-Labs`).

- **UI, Typography, Shader, SVG & Responsive Changes (`internal/studio/`, `docs/assets/`)**: Follow [`DESIGN.md`](DESIGN.md) as the visual source of truth (centralized CSS custom-property tokens in `internal/studio/assets/studio.css`, locally bundled OFL WOFF2 fonts: `Plus Jakarta Sans` for the unbroken `#FFFFFF` `COBRAPRETA` hero wordmark, `Inter Tight 600` for major headings, `Inter 400/500/600` with `tabular-nums` for operational UI and KPIs, `JetBrains Mono 400/500` for technical values, timestamps, IPs, fingerprints, paths, payloads, and JSON; WCAG AA `>= 4.5:1` text contrast; explicit text+dot severity indicators; official Flag of Sao Tome and Principe SVG; three-layer near-black petroleum-green wildlife studio cobra atmosphere transitioning smoothly to molten-amber and deep blood-burgundy on threat posture changes; calm-vigilance non-mechanical serpent kinematics with grounded coils, anatomical dark-burgundy forked tongue, isotropic portrait hero scaling, and frame-time-independent WebGL rendering paused when hidden/offscreen; zero synthetic telemetry metrics or external runtime CDNs).
- **Security Audit & CI Matrix**: Keep [`AUDIT_RESPONSE.md`](AUDIT_RESPONSE.md) (`CP-001`..`CP-015`) and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) green whenever touching proxy, SSE, egress, corpus, or persistence paths.

---

## 1. Defensive Scope & Zero-Wire-Leak Law

- CobraPreta operates strictly inside its own reverse-proxy memory and configured local canary/immune directories. Keep zero offensive payloads and zero external strike-back code (`scripts/arena_barrage.sh` stays locked to `127.0.0.1` / `localhost`).
- **Strict 8-Term `:8080` Wire Ban (`TestZeroWireSelfFingerprintingAllVectors`)**: Every `:8080` response (including Ratel `429` HTML/JSON PoW pages, Causal Honey-Chain mirages, SQLi dumps, `robots.txt`, and FunnelWeb streams) must emit **zero** case-insensitive occurrences of `"cobrapreta"`, `"ratel"`, `"pheromone"`, `"funnelweb"`, `"tardigrade"`, `"naja"`, `"cp-stp"`, or `"canary"`.

---

## 2. Production Hardening Invariants (`CP-001` to `CP-015`)

1. **Conservative First-Boot Defaults & Zero Auxiliary Egress (`CP-002`, `CP-005`, `CP-011`, `CP-015`)**:
   - Keep `server.proxy_mode: "shadow"` and `immune.mode: "observe"` as global defaults (`docker-compose.arena.yml` opts into `PROXY_MODE: "enforce"` explicitly).
   - Keep `allow_external_ai: false`, `ollama_enabled: false`, `fleet.enabled: false`, and `alerts.enabled: false` by default so `config.Default()` opens network connections exclusively to `UPSTREAM_URL` (`TestDefaultConfigDialsExclusivelyUpstreamOrigin`). Route opt-in LLM prompts through `SanitizeRequestForExternalAI`.
2. **Lock-Coordinated Bounded SSE (`CP-001`, `CP-009`, `internal/telemetry`, `internal/studio`)**:
   - Hold `subMu.RLock()` across non-blocking SSE channel sends and acquire `subMu.Lock()` in idempotent `unsubscribe()` before closing `sub.ch`. Cap subscribers at `MaxSSESubscribers = 32` (`HTTP 503` on overflow) and terminate SSE loops on `fmt.Fprintf` write errors.
3. **Crash-Safe Transactional Persistence (`CP-003`, `internal/immune`)**:
   - Write signed state to `<path>.tmp.<pid>`, `f.Sync()`, `f.Close()`, verify read-back `HMAC-SHA256`, and explicitly check `writeSyncedFile(cleanPath+".bak", prevBytes)`. If `.bak` creation or sync fails when a valid prior state exists, remove `.tmp`, increment `PersistenceErrors`, and abort without modifying `<path>`.
4. **Disjoint Corpora & Multi-Scale Indexed Antibodies (`CP-004`, `CP-006`, `CP-012`, `CP-013`, `internal/immune`)**:
   - Maintain zero overlap across the three curated programmatic regression corpora (`GoldenCorpus`, `ValidationCorpus`, and test-only `HoldoutCorpus` in `immune_holdout_test.go`). Assert `ActiveCount() == targetN` before `b.ResetTimer()` in all `0..2048` scaling benchmarks.
5. **Stream-Safe Proxy, `sync.Pool` Buffers & EOF Accounting (`CP-007`, `CP-008`, `CP-010`, `CP-014`, `internal/pheromone`, `internal/tardigrade`)**:
   - Keep global `WriteTimeoutMS: 0` and clear per-request write deadlines before `forwardToUpstream` while applying bounded `http.ResponseController` deadlines on local challenge/decoy responses.
   - Skip body allocation on bodyless requests, pool rewind and `ReverseProxy` buffers via `sync.Pool`, reject malformed/interrupted `<= 128 KB` streams (`400`/`408`), and increment `UpstreamCompleted` strictly on `resp.Body` `io.EOF` (`UpstreamHeadersReceived` on headers, `ClientAborted` on early close/cancel, `UpstreamErrors` on mid-stream failure).

---

## 3. Mandatory Verification & OPSEC Gate

Every change across all 13 packages must exit `0` before completion:

```bash
go vet ./...
go test -v -race ./...
go test -bench=. -benchmem -benchtime=350ms -run=^$ ./internal/immune ./internal/tardigrade
bash ./scripts/opsec_audit.sh
```
