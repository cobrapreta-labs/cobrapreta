<div align="center">

<img src="docs/assets/cobrapreta-hero.svg" alt="CobraPreta: Sao Tome and Principe Active Cyber-Deception Engine" width="100%">

<br>

[![Origin: Sao Tome & Principe](https://img.shields.io/badge/%E2%98%85_%E2%98%85_Origin-S%C3%A3o_Tom%C3%A9_%26_Pr%C3%ADncipe-12AD2B?style=for-the-badge&labelColor=050507)](https://github.com/cobrapreta-labs/cobrapreta)
[![Release: v0.1.0-beta.1](https://img.shields.io/badge/Release-v0.1.0--beta.1-FFCE00?style=for-the-badge&labelColor=050507)](AUDIT_RESPONSE.md)
[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-FFCE00?style=for-the-badge&labelColor=050507&logo=go&logoColor=FFCE00)](go.mod)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-12AD2B?style=for-the-badge&labelColor=050507)](LICENSE)
[![Defense Posture](https://img.shields.io/badge/Posture-Defensive_%26_Legal_Only-D21034?style=for-the-badge&labelColor=050507)](README.md#legal-licensing--ethical-scope)

**CobraPreta v0.1.0-beta.1: Experimental Inline Defensive Reverse Proxy**

*Observe-first adaptive classification, bounded state management, configurable traffic policies, and local-first processing; intended for controlled evaluation and authorized testing environments.*

<br>

<img src="docs/assets/cobrapreta-live-demo.gif" alt="CobraPreta Live Arena Demo: 60fps WebGL 2.5D Serpent Overview in deep petroleum-green wildlife studio lighting with pure white COBRAPRETA wordmark, official Sao Tome and Principe flag, and anatomical forked tongue switching cleanly into the operational Telemetry Workspace and masked Forensic Drawer" width="100%">

</div>

---

## Overview & Safe Defaults

Named after **Cobra Preta** (*Naja peroescobari*), the endemic black cobra of **São Tomé and Príncipe 🇸🇹**, **CobraPreta** (`v0.1.0-beta.1`) is an inline defensive reverse proxy written in Go with an embedded local telemetry console (`:9090`).

Instead of crashing connections or relying on external cloud services, CobraPreta evaluates requests locally inside bounded LRU state tables and turns hostile scanners, injection probes, and automated agents into high-cost local dead ends when active enforcement is enabled:

- **Conservative First-Boot Posture (`shadow` + `observe`)**: Boots in `proxy_mode: "shadow"` and `immune.mode: "observe"` by default so operators can evaluate telemetry safely without diverting live traffic until explicitly opting into `proxy_mode: "enforce"`.
- **Zero Auxiliary Egress by Default**: External AI, local Ollama, Fleet gossip, and webhooks are all disabled by default (`allow_external_ai: false`, `ollama_enabled: false`, `fleet.enabled: false`, `alerts.enabled: false`). Under `config.Default()`, outbound connections are opened exclusively to `UPSTREAM_URL`.
- **Active Asymmetric Deception (`enforce` Mode)**: Diverts hostile sessions away from the origin into stateless SHA-256 Proof-of-Work velocity gates, semaphore-capped HTTP micro-tarpits, synthetic memory-hard `Argon2id` SQLi decoys, and HMAC-verified causal credential mirages with zero static wire identifiers on `:8080`.
- **Stream-Safe Proxy & Embedded Studio**: Preserves long-lived upstream SSE/downloads (`write_timeout_ms: 0` globally with per-request deadlines on local decoy responses), inspects up to a `128 KB` request body window via `sync.Pool` rewind buffers, and streams live forensic diffs to a self-hosted local Studio.

---

## Architecture & Request Flow

```mermaid
flowchart TD
    Client["Incoming HTTP/HTTPS Traffic (:8080)"] --> Policy["Route Policy & Shadow Posture Check<br/>Default: shadow (Arena: enforce)"]
    Policy -->|"allowlist / bypass"| Tardigrade["Tardigrade Hardened Reverse Proxy<br/>sync.Pool BufferPool + 100ms Flush + EOF Accounting"]
    Policy -->|"inspect"| Ratel["1. Ratel (Honey Badger)<br/>Bounded LRU Velocity Guard & Stateless SHA-256 PoW"]
    Ratel -->|"Burst Exceeded (enforce)"| PoW["HTTP 429 SHA-256 Puzzle<br/>Per-Request Local Write Deadline"]
    Ratel -->|"Velocity Normal / PoW Cleared"| Pheromone["CGNAT-Safe Dual-Key Pheromone + Indexed Immune<br/>sync.Pool 128KB Rewind + 3-Session Host Escalation"]

    Pheromone -->|"Malformed / Reset <=128KB"| BadStream["HTTP 400 / 408 Early Abort<br/>Prevents Partial Stream Forwarding"]
    Pheromone -->|"Clean or Shadow Mode"| Tardigrade
    Tardigrade --> Upstream["Protected Origin Application<br/>HeadersReceived / Completed (EOF) / Aborted / Errors"]

    Pheromone -->|"Hostile Session (enforce)"| Illusion["HTTP 200 OK Illusion Universe<br/>Zero Static Wire Identifiers"]

    Illusion -->|"SQL Injection"| Cobra["Cobra Preta Venom<br/>Decoy Rows + Argon2id Hashes + HMAC Stego Keys"]
    Illusion -->|"Directory / Backup Crawl"| Funnel["Funnel-Web Spider<br/>HMAC-SHA256 Fractal Labyrinth + Semaphore-Capped Tarpit"]
    Illusion -->|"API / Causal Chain / GraphQL"| Octopus["Mimic Octopus Local-First Brain + Persona Bandit<br/>Procedural Default -> Opt-In Local Ollama -> Opt-In Redacted Gemini"]

    Illusion -.->|"Host Score >= 85"| Immune["Observe-First Adaptive Immune Memory<br/>Trigram Index + 24h TTL + Disjoint Corpora + Synced .bak State"]
    Immune -.->|"Enforce Opt-In"| Pheromone

    Canary["Anti-Ransomware Canary Watcher<br/>Decoy Honeyfile SHA-256 Tripwire"] -->|"Bounded SSE (<= 32)"| Studio["CobraPreta Telemetry Studio (127.0.0.1:9090)<br/>60fps WebGL Serpent + Inter & JetBrains Mono SOC Workspace"]
    Ratel -.-> Studio
    Pheromone -.-> Studio
    Cobra -.-> Studio
    Funnel -.-> Studio
    Octopus -.-> Studio
```

---

## Quick Start: Local Docker Arena

Evaluate CobraPreta safely on your workstation against the bundled dummy origin (`arena/target-dummy`). All ports bind strictly to `127.0.0.1`, and `docker-compose.arena.yml` explicitly enables `PROXY_MODE: "enforce"` for interactive testing:

```bash
# 1. Start the localhost-bound Arena (proxy on 127.0.0.1:8080, Studio on 127.0.0.1:9090)
docker compose -f docker-compose.arena.yml up --build

# 2. In a second terminal, run the 9-stage localhost verification barrage while watching http://127.0.0.1:9090
bash ./scripts/arena_barrage.sh
```

---

## Documentation, Verification & Benchmarks

- **[Architecture, Benchmarks & Operational Reference (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)**: Complete 13-package reference, CGNAT/NAT topology guidance, `egress_policy`, `128 KB` body inspection and `UpstreamCompleted` EOF semantics, manual `curl` scenarios, build commands, and repository layout.
- **[Security & Reliability Audit Matrix (`AUDIT_RESPONSE.md`)](AUDIT_RESPONSE.md)**: Finding-by-finding remediation log (`CP-001` through `CP-016`), disjoint curated regression/holdout corpora (`0 / 654` false traps), and reproducible Go benchmark tables (`~3.7-75.5 ns/op` and `0 B/op` across `0..2048` indexed antibodies; `sync.Pool` clean-path pooling).
- **[Security Policy & Ethical Charter (`SECURITY.md`)](SECURITY.md)**: Defensive-only operational boundaries, mandatory localhost Arena testing rule, and coordinated vulnerability reporting.
- **[Design Tokens (`DESIGN.md`)](DESIGN.md) & [Engineering Constitution (`AGENTS.md`)](AGENTS.md)**: Self-hosted WOFF2 typography, WCAG AA SOC palette, WebGL kinematics, and concurrency/OPSEC invariants.
- **Continuous Integration**: The repository includes an automated GitHub Actions workflow ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) for static analysis (`go vet`), 13-package race detection (`go test -race`), OPSEC/metadata checks, and reproducible Go benchmarks.

---

## Legal, Licensing & Ethical Scope

- **Defensive & Legal Only**: Every mechanism operates exclusively inside your own reverse-proxy memory and local canary/state directories. CobraPreta contains **zero** offensive payloads, **zero** client-side exploits, and **zero** external strike-back routines.
- **License (`AGPL-3.0` Open-Source / Enterprise Dual-License Architecture)**: CobraPreta is Copyright (C) 2026 **CobraPreta-Labs** and distributed under the [GNU Affero General Public License v3.0 (`AGPL-3.0`)](LICENSE). Any network-accessible deployment or SaaS wrapper modifying CobraPreta must disclose its corresponding source under AGPL-3.0, while organizations requiring proprietary OEM or closed-network commercial licensing may inquire directly via official **CobraPreta-Labs** repository channels.

---

## Ethical Researcher Hall of Fame

We invite security researchers, Go engineers, and blue-team practitioners worldwide to evaluate CobraPreta **locally** inside the isolated Docker Arena (`docker compose -f docker-compose.arena.yml up --build`) rather than probing third-party infrastructure:

| Researcher / Handle | Contribution / Finding | Module | Year |
| :--- | :--- | :--- | :--- |
| **CobraPreta-Labs Core** | Founding architecture, `CP-001..CP-016` hardening & São Tomé biomimetic modules | All | 2026 |
| *Your Handle Here* | *Test locally via `docker-compose.arena.yml` & submit a PR!* | *Arena Challenge* | *2026+* |

---

<div align="center">

**★ ★ Built by CobraPreta-Labs · Proudly inspired by the biodiversity of São Tomé and Príncipe 🇸🇹**

</div>
