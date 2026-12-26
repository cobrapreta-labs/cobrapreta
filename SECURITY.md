# Security Policy & Ethical Testing Charter

## Defensive Scope Only

**CobraPreta** (`github.com/cobrapreta-labs/cobrapreta`) is strictly a **defensive cyber-deception and asymmetric cost defense engine**.

All protective mechanisms operate exclusively inside the defender's own reverse-proxy memory and local canary directory:
- Computational SHA-256 Proof-of-Work velocity gates (`internal/ratel`)
- Silent composite client fingerprinting and session diversion (`internal/pheromone`)
- Deterministic fractal directory trees and bounded HTTP micro-tarpits (`internal/funnelweb`)
- Decoy SQLi outputs populated with synthetic high-cost Argon2id hashes and local honeyfile integrity monitoring (`internal/cobrapreta`)
- Polymorphic HTTP headers and synthetic decoy responses (`internal/octopus`)
- Upstream reverse-proxy isolation (`internal/tardigrade`)

CobraPreta does **not** include offensive exploit payloads, client-side code execution attacks, or external counter-intrusion scripts.

## Mandatory Local Arena Testing Rule

All security research, penetration testing, red-team validation, and benchmark experiments involving CobraPreta **must be executed locally** inside the isolated Docker Arena provided in this repository:

```bash
docker compose -f docker-compose.arena.yml up --build
```

- **Never** run automated scanners, brute-force tools, or injection probes against third-party servers or public deployments without explicit written authorization from the infrastructure owner.
- In `docker-compose.arena.yml`, both the proxy (`127.0.0.1:8080`) and the Telemetry Studio (`127.0.0.1:9090`) bind strictly to the local loopback interface to prevent accidental network exposure during testing.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x-beta` (experimental) | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in CobraPreta itself (such as a proxy isolation bypass in `internal/tardigrade`, a memory exhaustion vector, a Proof-of-Work verification flaw, or a Telemetry Studio authentication bypass):

1. **Do not** exploit the issue against live third-party infrastructure.
2. Reproduce the finding locally using `docker-compose.arena.yml` or a minimal Go unit test (`go test -race ./...`).
3. Report the issue privately via **GitHub Security Advisories** ("Report a vulnerability" in the repository Security tab) so a coordinated fix can be released before public disclosure.

Verified researchers who responsibly disclose valid proxy bypasses or defensive hardening improvements are eligible for recognition in the **Ethical Researcher Hall of Fame** in `README.md`.
