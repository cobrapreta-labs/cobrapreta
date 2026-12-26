package immune

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cobrapreta-labs/cobrapreta/internal/config"
	"github.com/cobrapreta-labs/cobrapreta/internal/pheromone"
)

// HoldoutCorpus is a test-only curated programmatic regression corpus (168 distinct HTTP requests)
// that is NEVER loaded into immune.NewMemory() and has zero intersection with GoldenCorpus or ValidationCorpus (CP-006, CP-012).
var HoldoutCorpus = buildIndependentHoldoutCorpus()

func buildIndependentHoldoutCorpus() []string {
	harbors := []string{"fernando-dias", "santo-antonio-bay", "neves-terminal", "ana-chaves-pier-2", "porto-alegre-anchorage", "ilheu-das-rolas"}
	contacts := []string{"Liam O'Flaherty", "Margarida d'Assuncao", "Ibrahima N'Gom", "Jean-Luc L'Eveque", "Tomaz D'Eca", "Eileen O'Shaughnessy"}
	channels := []string{"rest-erp-sync", "mobile-field-pwa", "customs-edi-v3", "partner-portal"}

	base := []string{
		"GET /v3/holdout/ping?client=field-pwa",
		"GET /v3/holdout/catalog/fermentation-thermometer-pro?currency=EUR&qty=3",
		"GET /v3/holdout/articles/how-union-cooperatives-select-export-grades-in-2026",
		"GET /v3/holdout/search?q=select+organic+single+estate+beans+from+principe+island",
		`POST /v3/holdout/discussions {"author":"Liam O'Flaherty","topic":"SQL query review","body":"For read dashboards, run SELECT harbor, SUM(sacks) FROM export_manifests WHERE cleared = true GROUP BY harbor."}`,
		`POST /v3/holdout/discussions {"author":"Margarida d'Assuncao","topic":"Markdown runbook","body":"## Rollout Steps\n1. Enable ` + "`proxy_mode: shadow`" + `\n2. Inspect ` + "`/api/snapshot`" + ` counters\n3. Promote routes after holdout verification."}`,
		`POST /v3/holdout/checkout {"order_ref":"HO-2026-0001","buyer":"Tomaz D'Eca","billing_email":"billing-desk@example.com","lines":[{"code":"PR-75-BAR","units":12,"eur":8.90}]}`,
		`POST /v3/holdout/oauth/par {"client_id":"holdout_erp_client","code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM","code_challenge_method":"S256","redirect_uri":"https://erp.example.org/cb"}`,
	}

	out := make([]string, 0, 168)
	out = append(out, base...)

	for i := 0; len(out) < 168; i++ {
		harbor := harbors[i%len(harbors)]
		contact := contacts[i%len(contacts)]
		ch := channels[i%len(channels)]
		quarter := (i % 4) + 1
		seq := 7000 + i

		switch i % 5 {
		case 0:
			out = append(out, fmt.Sprintf("GET /v3/holdout/harbors/%s/dispatches?quarter=Q%d&coordinator=%s&channel=%s&offset=%d&limit=50",
				harbor, quarter, strings.ReplaceAll(contact, " ", "+"), ch, i*50))
		case 1:
			out = append(out, fmt.Sprintf(`POST /v3/holdout/edi/declaration {"decl_no":"EDI-HO-%04d","harbor":%q,"declarant":%q,"contact_email":"customs-%04d@example.org","packages":%d}`,
				seq, harbor, contact, i, 25+(i*7)%300))
		case 2:
			out = append(out, fmt.Sprintf(`POST /v3/holdout/graphql {"operationName":"HoldoutManifest_%d","variables":{"harbor":%q,"lead":%q,"withSeals":true},"query":"query HoldoutManifest_%d($harbor: String!, $lead: String!, $withSeals: Boolean!) { dispatches(harbor: $harbor, coordinator: $lead) { id sacks seals @include(if: $withSeals) } }"}`,
				i, harbor, contact, i))
		case 3:
			out = append(out, fmt.Sprintf(`PUT /v3/holdout/quality/sample-%04d {"analyst":%q,"notes":"Bean cut test Q%d at %s: select lot approved for export union certificate."}`,
				seq, contact, quarter, harbor))
		default:
			out = append(out, fmt.Sprintf("GET /v3/holdout/sso/callback?state=ho_state_%04d&ticket=eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJob2xkb3V0LWlkcCIsInN1YiI6ImNvbnRhY3RfJTA0ZCJ9.sig_ho_%04d",
				i, i))
		}
	}
	return out
}

func TestDisjointCorporaProvenanceAndZeroOverlap(t *testing.T) {
	if len(GoldenCorpus) < 320 {
		t.Fatalf("expected GoldenCorpus >= 320 entries, got %d", len(GoldenCorpus))
	}
	if len(ValidationCorpus) < 140 {
		t.Fatalf("expected ValidationCorpus >= 140 entries, got %d", len(ValidationCorpus))
	}
	if len(HoldoutCorpus) < 150 {
		t.Fatalf("expected HoldoutCorpus >= 150 entries, got %d", len(HoldoutCorpus))
	}

	goldenSet := make(map[string]struct{}, len(GoldenCorpus))
	for i, s := range GoldenCorpus {
		if _, dup := goldenSet[s]; dup {
			t.Fatalf("duplicate entry inside GoldenCorpus at #%d: %q", i, s)
		}
		goldenSet[s] = struct{}{}
	}

	valSet := make(map[string]struct{}, len(ValidationCorpus))
	for i, s := range ValidationCorpus {
		if _, leak := goldenSet[s]; leak {
			t.Fatalf("CORPUS OVERLAP: ValidationCorpus #%d appears in GoldenCorpus: %q", i, s)
		}
		if _, dup := valSet[s]; dup {
			t.Fatalf("duplicate entry inside ValidationCorpus at #%d: %q", i, s)
		}
		valSet[s] = struct{}{}
	}

	holdoutSet := make(map[string]struct{}, len(HoldoutCorpus))
	for i, s := range HoldoutCorpus {
		if _, leakG := goldenSet[s]; leakG {
			t.Fatalf("CORPUS OVERLAP: HoldoutCorpus #%d leaked into GoldenCorpus: %q", i, s)
		}
		if _, leakV := valSet[s]; leakV {
			t.Fatalf("CORPUS OVERLAP: HoldoutCorpus #%d leaked into ValidationCorpus: %q", i, s)
		}
		if _, dup := holdoutSet[s]; dup {
			t.Fatalf("duplicate entry inside HoldoutCorpus at #%d: %q", i, s)
		}
		holdoutSet[s] = struct{}{}
	}
}

func TestIndependentHoldoutAndValidationCorporaZeroFalsePositives(t *testing.T) {
	mem := NewMemory()
	mem.SetMode(ModeEnforce)
	mem.SetMinDistinctSources(2)

	// Train 64 diverse synthetic exploit antibodies from 2 independent confirmed hostile sources
	for i := 0; i < 64; i++ {
		var raw string
		switch i % 4 {
		case 0:
			raw = fmt.Sprintf("/api/fuzz?expr=${__holdout_jndi_mut_%02d!(ldap://x)}", i)
		case 1:
			raw = fmt.Sprintf("/api/fuzz?tpl={{__holdout_ssti_gadget_%02d!(7*7)}}", i)
		case 2:
			raw = fmt.Sprintf("/api/fuzz?cmd=;|__holdout_exec_chain_%02d!(id)|;", i)
		default:
			raw = fmt.Sprintf("/api/fuzz?ast=$__holdout_proto_pollute_%02d!(0x%x)", i, 0x100+i)
		}
		c := pheromone.Canonicalize(raw)
		_, _ = mem.ObserveHostileMutationFromSource("203.0.113.11", 95, c.Raw, c.Canonical, "mut")
		_, _ = mem.ObserveHostileMutationFromSource("203.0.113.12", 95, c.Raw, c.Canonical, "mut")
	}
	if mem.ActiveCount() != 64 {
		t.Fatalf("expected all 64 trained exploit antibodies active in enforce mode, got %d", mem.ActiveCount())
	}

	tracker := pheromone.NewTracker(config.Default().Pheromone, "independent-holdout-eval-seed", false)
	tracker.SetImmuneMemory(mem)

	evaluateDataset := func(label string, dataset []string, ipThirdOctetBase int) {
		t.Helper()
		for idx, entry := range dataset {
			parts := strings.SplitN(entry, " ", 3)
			if len(parts) < 2 {
				t.Fatalf("%s #%d malformed fixture: %q", label, idx, entry)
			}
			method := parts[0]
			target := parts[1]
			body := ""
			if len(parts) == 3 {
				body = parts[2]
			}
			req := httptest.NewRequest(method, "http://portal.example.org"+target, strings.NewReader(body))
			req.RemoteAddr = fmt.Sprintf("198.51.%d.%d:48000", ipThirdOctetBase+(idx/200), (idx%200)+1)
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0 Safari/537.36")
			if strings.HasPrefix(strings.TrimSpace(body), "{") {
				req.Header.Set("Content-Type", "application/json; charset=utf-8")
			}

			dec := tracker.Evaluate(req)
			if dec.Trapped || dec.ScoreDelta != 0 {
				t.Fatalf("%s FALSE POSITIVE at #%d (%q): score=%d vector=%s reason=%s",
					label, idx, entry, dec.TotalScore, dec.Vector, dec.Reason)
			}
		}
	}

	evaluateDataset("ValidationCorpus", ValidationCorpus, 120)
	evaluateDataset("HoldoutCorpus", HoldoutCorpus, 150)
}
