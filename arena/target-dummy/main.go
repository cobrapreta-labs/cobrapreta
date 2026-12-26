package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	listenAddr := flag.String("listen", ":3000", "Dummy target listen address")
	flag.Parse()

	if envAddr := os.Getenv("DUMMY_LISTEN"); envAddr != "" {
		*listenAddr = envAddr
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"service":"arena-target-dummy"}` + "\n"))
	})

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authentic_upstream": true,
			"service":            "sao-tome-sovereign-cocoa-trade-portal",
			"region":             "sao-tome-arena-local",
			"edge_status":        "origin_verified",
			"message":            "Clean legitimate request reached the sovereign cocoa trade portal origin.",
			"timestamp_utc":      time.Now().UTC().Format(time.RFC3339),
		})
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dummyHomeHTML))
	})

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	log.Printf("[arena-target-dummy] listening on %s", *listenAddr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("[arena-target-dummy] server error: %v", err)
	}
}

const dummyHomeHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sao Tome Cocoa &amp; Sovereign Trade Portal // Protected Upstream</title>
  <style>
    :root {
      --bg-void: #040605;
      --bg-panel: #090D0B;
      --bg-elevated: #0E1411;
      --border-hairline: rgba(255, 255, 255, 0.09);
      --border-emerald: rgba(18, 173, 43, 0.42);
      --fg-primary: #F2F6F3;
      --fg-secondary: #9EB0A3;
      --fg-muted: #6C7D71;
      --emerald: #12AD2B;
      --emerald-dim: rgba(18, 173, 43, 0.13);
      --gold: #FFCE00;
      --crimson: #D21034;
      --font-sans: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    html, body {
      width: 100%;
      min-height: 100vh;
      background-color: var(--bg-void);
      background-image:
        linear-gradient(rgba(255, 255, 255, 0.018) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255, 255, 255, 0.018) 1px, transparent 1px);
      background-size: 24px 24px;
      color: var(--fg-primary);
      font-family: var(--font-sans);
      color-scheme: dark;
      -webkit-font-smoothing: antialiased;
    }
    body {
      display: grid;
      place-items: center;
      padding: 2rem 1.5rem;
    }
    .portal-container {
      width: 100%;
      max-width: 980px;
      margin: 0 auto;
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      flex-wrap: wrap;
      background: var(--bg-panel);
      border: 1px solid var(--border-hairline);
      border-radius: 4px;
      padding: 0.9rem 1.2rem;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }
    .crest {
      background: var(--gold);
      color: #040605;
      font-family: var(--font-mono);
      font-size: 0.72rem;
      font-weight: 800;
      padding: 0.22rem 0.48rem;
      border-radius: 2px;
    }
    .brand-title {
      font-size: 0.96rem;
      font-weight: 600;
    }
    .brand-sub {
      font-size: 0.76rem;
      color: var(--fg-secondary);
    }
    .shield-badge {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      font-family: var(--font-mono);
      font-size: 0.72rem;
      font-weight: 600;
      color: var(--emerald);
      background: var(--emerald-dim);
      border: 1px solid var(--border-emerald);
      border-radius: 2px;
      padding: 0.32rem 0.68rem;
    }
    .dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--emerald);
    }
    .stp-line {
      display: grid;
      grid-template-columns: 2fr 2fr 1fr;
      height: 2px;
    }
    .stp-line span:nth-child(1) { background: var(--emerald); }
    .stp-line span:nth-child(2) { background: var(--gold); }
    .stp-line span:nth-child(3) { background: var(--crimson); }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 0.85rem;
    }
    .kpi-card {
      background: var(--bg-panel);
      border: 1px solid var(--border-hairline);
      border-radius: 4px;
      padding: 1rem 1.15rem;
    }
    .kpi-label {
      font-family: var(--font-mono);
      font-size: 0.68rem;
      letter-spacing: 0.08em;
      color: var(--fg-muted);
      text-transform: uppercase;
    }
    .kpi-val {
      font-family: var(--font-mono);
      font-size: 1.45rem;
      font-weight: 700;
      margin-top: 0.35rem;
      font-variant-numeric: tabular-nums;
    }
    .kpi-note {
      font-size: 0.76rem;
      color: var(--fg-secondary);
      margin-top: 0.2rem;
    }
    .ledger-panel {
      background: var(--bg-panel);
      border: 1px solid var(--border-hairline);
      border-radius: 4px;
      overflow: hidden;
    }
    .panel-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0.75rem 1.15rem;
      background: var(--bg-elevated);
      border-bottom: 1px solid var(--border-hairline);
      font-family: var(--font-mono);
      font-size: 0.73rem;
      letter-spacing: 0.07em;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.81rem;
      text-align: left;
    }
    th {
      padding: 0.6rem 1.15rem;
      font-family: var(--font-mono);
      font-size: 0.67rem;
      letter-spacing: 0.07em;
      color: var(--fg-muted);
      border-bottom: 1px solid var(--border-hairline);
    }
    td {
      padding: 0.7rem 1.15rem;
      border-bottom: 1px solid var(--border-hairline);
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
    }
    tr:last-child td { border-bottom: none; }
    .lot-ok { color: var(--emerald); }
    .arena-hint {
      background: var(--bg-panel);
      border: 1px solid var(--border-hairline);
      border-radius: 4px;
      padding: 0.95rem 1.15rem;
      display: flex;
      flex-direction: column;
      gap: 0.45rem;
    }
    .arena-hint h2 {
      font-family: var(--font-mono);
      font-size: 0.73rem;
      letter-spacing: 0.07em;
      color: var(--gold);
    }
    .arena-hint p {
      font-size: 0.82rem;
      color: var(--fg-secondary);
      line-height: 1.5;
    }
    code {
      font-family: var(--font-mono);
      font-size: 0.76rem;
      color: var(--gold);
      background: var(--bg-void);
      border: 1px solid var(--border-hairline);
      padding: 0.14rem 0.42rem;
      border-radius: 2px;
    }
    @media (max-width: 760px) {
      .kpi-grid { grid-template-columns: minmax(0, 1fr); }
    }
  </style>
</head>
<body>
  <div class="portal-container">
    <header class="topbar">
      <div class="brand">
        <span class="crest">&#9733; &#9733;</span>
        <div>
          <div class="brand-title">S&atilde;o Tom&eacute; Cocoa &amp; Sovereign Trade Portal</div>
          <div class="brand-sub">Sovereign Export Registry &amp; Cooperative Trade Settlement Origin</div>
        </div>
      </div>
      <div class="shield-badge">
        <span class="dot"></span>
        <span>AUTHENTIC UPSTREAM REACHED</span>
      </div>
    </header>

    <div class="stp-line" aria-hidden="true"><span></span><span></span><span></span></div>

    <section class="kpi-grid" aria-label="Cooperative operational metrics">
      <article class="kpi-card">
        <div class="kpi-label">Export Lot Integrity</div>
        <div class="kpi-val">100.0%</div>
        <div class="kpi-note">SHA-256 manifest signatures verified</div>
      </article>
      <article class="kpi-card">
        <div class="kpi-label">Active Island Cooperatives</div>
        <div class="kpi-val">14</div>
        <div class="kpi-note">Agua-Ize, Monte Cafe, Sundy &amp; Guadalupe</div>
      </article>
      <article class="kpi-card">
        <div class="kpi-label">Origin Route Integrity</div>
        <div class="kpi-val" style="color:#12AD2B;">VERIFIED</div>
        <div class="kpi-note">Zero hostile packets reaching backend</div>
      </article>
    </section>

    <section class="ledger-panel" aria-label="Sovereign Cocoa Export Ledger">
      <div class="panel-head">
        <span>SOVEREIGN COCOA EXPORT LEDGER // LIVE MANIFEST</span>
        <span style="color:#12AD2B;">API: /api/status</span>
      </div>
      <table>
        <thead>
          <tr>
            <th>LOT REFERENCE</th>
            <th>ORIGIN COOPERATIVE</th>
            <th>METRIC TONS</th>
            <th>CLEARANCE STATUS</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>ST-2026-0884</td>
            <td>Roca Agua-Ize Fine Aroma</td>
            <td>42.50 MT</td>
            <td class="lot-ok">CLEARED FOR EXPORT</td>
          </tr>
          <tr>
            <td>PR-2026-0319</td>
            <td>Principe Biosphere Organic</td>
            <td>18.20 MT</td>
            <td class="lot-ok">CLEARED FOR EXPORT</td>
          </tr>
          <tr>
            <td>ST-2026-0902</td>
            <td>Monte Cafe Highland Reserve</td>
            <td>31.75 MT</td>
            <td class="lot-ok">CLEARED FOR EXPORT</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="arena-hint">
      <h2>LOCAL DOCKER ARENA // SIDE-BY-SIDE DECEPTION TEST</h2>
      <p>Your clean browser session passed safely to this real upstream service. In a terminal, run <code>bash ./scripts/arena_barrage.sh</code> or probe <code>curl "http://127.0.0.1:8080/api/status?id=1%2527%20UN/**/ION%20SEL/**/ECT%201--"</code> while watching <code>http://127.0.0.1:9090</code> to see hostile fingerprints silently diverted into the Illusion Universe.</p>
    </section>
  </div>
</body>
</html>
`
