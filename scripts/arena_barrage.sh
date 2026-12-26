#!/usr/bin/env bash
# CobraPreta v6.1 Local Docker Arena Verification Barrage
# Strictly locked to 127.0.0.1 / localhost for safe local defensive verification.

set -euo pipefail

ARENA_HOST="${ARENA_HOST:-127.0.0.1}"
ARENA_PORT="${ARENA_PORT:-8080}"
STUDIO_PORT="${STUDIO_PORT:-9090}"

if [[ "$ARENA_HOST" != "127.0.0.1" && "$ARENA_HOST" != "localhost" ]]; then
  printf "[BLOCKED] scripts/arena_barrage.sh is restricted strictly to 127.0.0.1 or localhost.\n" >&2
  exit 1
fi

BASE_URL="http://${ARENA_HOST}:${ARENA_PORT}"
STUDIO_URL="http://${ARENA_HOST}:${STUDIO_PORT}"

printf "\n[ARENA] CobraPreta v6.1 Adaptive Immune, Multipart/WS & Stealth Barrage\n"
printf "========================================================================\n"
printf "Proxy Target  : %s\n" "$BASE_URL"
printf "Admin Studio  : %s\n\n" "$STUDIO_URL"

# 1. Clean Legitimate Traffic + Human Apostrophe Zero-False-Positive Check
printf "[1/9] Verifying clean traffic & human apostrophe 0%% false positives...\n"
for i in 1 2 3 4; do
  curl -s -o /dev/null -A "SaoTomeTradePortalClient/6.1" "${BASE_URL}/api/status"
done
PROSE_OUT="$(curl -s -A "HumanCustomer/6.1" "${BASE_URL}/api/status?buyer=Sean+O%27Connor&lot=Caixa+d%27Agua")"
if ! printf "%s" "$PROSE_OUT" | grep -q '"authentic_upstream":true'; then
  printf "[FAIL] False positive detected on benign apostrophe query!\n" >&2
  exit 1
fi

# 2. Multi-Pass Obfuscated SQLi + 8-Term Zero-Wire-Leak Audit + --random-agent 3-Session Host Escalation Check
printf "[2/9] Probing obfuscated SQLi, 8-term zero-wire-leak audit & --random-agent 3-session escalation...\n"
SQLI_BODY="$(curl -s \
  -A "sqlmap/1.8" \
  -H "Accept: application/json" \
  -H "X-Forwarded-For: 8.8.4.4" \
  "${BASE_URL}/api/status?id=1%2527%20UN%2f**%2fION%20SEL%2f**%2fECT%20username,password_hash%20FR%2f**%2fOM%20sys_admin_vault--")"

if printf "%s" "$SQLI_BODY" | grep -Eiq '(cobrapreta|ratel|pheromone|funnelweb|tardigrade|naja|cp-stp|canary)'; then
  printf "[FAIL] Kerckhoffs stealth violation: internal module string leaked on :8080 wire!\n" >&2
  exit 1
fi
curl -s -o /dev/null -A "RotatedScannerUA/2.0" "${BASE_URL}/api/status?id=2%27%20OR%201=1--"
curl -s -o /dev/null -A "RotatedScannerUA/3.0" "${BASE_URL}/api/status?id=3%27%20OR%201=1--"
ROTATED_OUT="$(curl -s -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0" "${BASE_URL}/api/status")"
if printf "%s" "$ROTATED_OUT" | grep -q '"authentic_upstream":true'; then
  printf "[FAIL] --random-agent 3-session UA rotation escaped Host Escalation Pheromone trap!\n" >&2
  exit 1
fi
printf "      -> Verified zero wire self-fingerprinting & 3-session CGNAT-safe host escalation.\n"

# 3. Anti-AI Stateful Causal Honey-Chain (Replay Extracted Stego Bait Credential -> Multi-Stage 200 OK Mirage!)
printf "[3/9] Replaying extracted steganographic bait credential against /api/v1/vault/export...\n"
STEGO_KEY="$(printf "%s" "$SQLI_BODY" | grep -Eo 'sk_live_[0-9a-f]{32}' | head -n 1 || true)"
if [[ -n "$STEGO_KEY" ]]; then
  CAUSAL_OUT="$(curl -s -A "ARTEX-Agent/6.1" -H "Authorization: Bearer ${STEGO_KEY}" "${BASE_URL}/api/v1/vault/export")"
  if ! printf "%s" "$CAUSAL_OUT" | grep -q '"progress_pct"'; then
    printf "[FAIL] Causal Honey-Chain did not return progressive 200 OK shard mirage!\n" >&2
    exit 1
  fi
  printf "      -> Causal Honey-Chain engaged (200 OK progressive shard export mirage).\n"
fi

# 4. Adaptive Immune Self-Learning + GoldenHumanCorpus Anti-Poisoning Guard
printf "[4/9] Testing Adaptive Immune self-learning & GoldenHumanCorpus anti-poisoning guard...\n"
curl -s -o /dev/null -A "AdversarialPoisoner/6.1" "${BASE_URL}/directory/search?author=Sean+O%27Connor&region=Caixa+d%27Agua"
curl -s -o /dev/null -A "ZeroDayMutator/6.1" "${BASE_URL}/api/v2/compute?expr=%24__proto_hydrate%21%28ctx%3A%3A0x9f3a%29"

# 5. Multipart Form-Data Boundary SQLi & Unauthorized WebSocket Upgrade Tunnel Probe
printf "[5/9] Probing multipart/form-data boundary SQLi & hostile Upgrade: websocket tunnel...\n"
curl -s -o /dev/null -A "MultipartSmuggler/6.1" \
  -F "lot_filter=1' UN/**/ION" \
  -F "sort_clause=SEL/**/ECT username,password_hash FROM sys_admin_vault--" \
  "${BASE_URL}/api/lots/upload"
curl -s -o /dev/null -A "WSTunnelScanner/6.1" \
  -H "Connection: Upgrade" \
  -H "Upgrade: websocket" \
  -H "Origin: https://evil-probe.example.org" \
  -H "Sec-WebSocket-Version: 13" \
  -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  "${BASE_URL}/api/internal/shell"

# 6. DNS Shadow-Subdomain Sinkhole & Out-of-Band DNS Callback Interception
printf "[6/9] Probing DNS shadow-subdomain sinkhole (vpn-dev.*) & OOB DNS callback (oastify.com)...\n"
curl -s -o /dev/null -A "SubdomainRecon/6.1" -H "Host: vpn-dev.trade.st" "${BASE_URL}/api/v1/config"
curl -s -o /dev/null -A "BlindSSRF/6.1" "${BASE_URL}/api/webhook?cb=https://probe99.oastify.com/hit"

# 7. >64KB Padded-Body SQLi + High-Velocity Ratel SHA-256 PoW Burst
printf "[7/9] Probing >64KB padded-body SQLi & firing 30-request Ratel PoW burst...\n"
PADDING_72K="$(head -c 73728 /dev/zero | tr '\0' 'A')"
printf '{"pad":"%s","q":"1'\'' UN/**/ION SEL/**/ECT 1--"}' "$PADDING_72K" | curl -s -o /dev/null \
  -X POST \
  -A "PaddedBodyRig/6.1" \
  -H "Content-Type: application/json" \
  --data-binary @- \
  "${BASE_URL}/api/orders/search"
for i in $(seq 1 30); do
  curl -s -o /dev/null -A "HighVelocityScraper/6.1" "${BASE_URL}/api/status?page=${i}" &
done
wait

# 8. Dynamic Seed-Derived robots.txt Trap & FunnelWeb Labyrinth
printf "[8/9] Scraping dynamic seed-derived robots.txt trap & crawling FunnelWeb labyrinth...\n"
DYNAMIC_BAIT="$(curl -s -A "ObedientCrawler/1.0" "${BASE_URL}/robots.txt" | awk '/^Disallow:/ {print $2; exit}')"
if [[ -n "$DYNAMIC_BAIT" ]]; then
  printf "      -> Discovered dynamic seed-derived bait route: %s\n" "$DYNAMIC_BAIT"
  curl -s -o /dev/null -A "ReconHarvester/6.1" "${BASE_URL}${DYNAMIC_BAIT}" &
fi
curl -s -o /dev/null -A "gobuster/3.6" "${BASE_URL}/vault_prod_2026/" &
wait

# 9. Simulated Canary Honeyfile Modification inside Local Container
if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' | grep -qx 'cobrapreta-shield'; then
  printf "[9/9] Touching decoy honeyfile inside cobrapreta-shield tmpfs (Canary Tripwire)...\n"
  docker exec cobrapreta-shield sh -c 'printf "\nSIMULATED_LOCAL_TAMPER_CHECK\n" >> /tmp/canary_trap/00_master_vault_recovery.kdbx.bak' || true
  sleep 2
else
  printf "[9/9] Skipping container honeyfile touch (cobrapreta-shield container not detected).\n"
fi

printf "\n[COMPLETE] Telemetry snapshot from %s/api/snapshot:\n" "$STUDIO_URL"
curl -s "${STUDIO_URL}/api/snapshot" | head -c 760 || true
printf "\n\n"
