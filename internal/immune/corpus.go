package immune

import "fmt"

// Corpus Provenance & Disjoint Evaluation Architecture (CP-006, CP-012):
// CobraPreta separates legitimate HTTP traffic fixtures into THREE pairwise-disjoint curated programmatic
// regression corpora (deterministic synthetic and domain-representative HTTP requests, zero real production PII):
//   1. GoldenCorpus (336 samples): Loaded inside immune.NewMemory() exclusively as the live anti-poisoning
//      veto guard so adversaries cannot train self-learned antibodies that collide with known benign structures.
//   2. ValidationCorpus (150 samples): Disjoint from GoldenCorpus; used for threshold and signature rule calibration.
//   3. HoldoutCorpus (168 samples in immune_holdout_test.go): Compiled strictly in tests, NEVER visible to
//      immune.NewMemory() or immune.ObserveHostileMutation*, and disjoint from both GoldenCorpus and ValidationCorpus
//      to provide an independent holdout false-positive regression check.

// GoldenCorpus is the in-engine anti-poisoning veto corpus checked before activating any candidate antibody.
var GoldenCorpus = buildGoldenHumanCorpus()

// GoldenHumanCorpus aliases GoldenCorpus for backward compatibility across existing callers and tests.
var GoldenHumanCorpus = GoldenCorpus

// ValidationCorpus contains 150 curated programmatic calibration requests strictly disjoint from GoldenCorpus.
var ValidationCorpus = buildValidationCorpus()

func buildGoldenHumanCorpus() []string {
	base := []string{
		// Core routes & health endpoints
		"GET /",
		"GET /index.html",
		"GET /favicon.ico",
		"GET /robots.txt",
		"GET /healthz",
		"GET /readyz",
		"GET /api/status",
		"GET /api/v1/health?detailed=true",
		"GET /assets/app.bundle.js?v=7.0.0",
		"GET /assets/studio.css?v=7.0.0",
		"GET /images/roca-sundy-drying-tables.webp",
		"GET /images/agua-ize-harbor.avif",

		// Category 1: Developer blog posts & technical SQL/database tutorials (benign technical prose)
		`POST /api/articles {"title":"Optimizing PostgreSQL Aggregations","body":"When an analyst runs SELECT customer_id, count(*) FROM orders WHERE status = 'paid' GROUP BY customer_id, PostgreSQL uses a hash aggregate."}`,
		`POST /api/articles {"title":"SQL Joins Explained","body":"Use SELECT o.id, c.title FROM orders o INNER JOIN catalogs c ON o.catalog_id = c.id WHERE o.total > 100."}`,
		`POST /api/articles {"title":"Understanding Set Operations","body":"In standard SQL, a UNION removes duplicate rows whereas UNION ALL retains duplicates across result sets."}`,
		`POST /api/articles {"title":"Indexing Strategies for Time-Series","body":"Create a composite B-tree index with CREATE INDEX idx_ledger_created ON ledger_entries (tenant_id, created_at DESC)."}`,
		`POST /api/articles {"title":"Window Functions in Analytics","body":"SELECT lot_code, weight_kg, SUM(weight_kg) OVER (PARTITION BY cooperative ORDER BY harvest_date) FROM cocoa_lots."}`,
		`POST /api/articles {"title":"Migration Checklist","body":"Always test ALTER TABLE shipments ADD COLUMN customs_seal TEXT DEFAULT 'pending' on a staging replica first."}`,
		`POST /api/articles {"title":"Go database/sql Prepared Statements","body":"Pass placeholders like SELECT id, email FROM accounts WHERE org_id = $1 AND active = true instead of string concatenation."}`,
		`POST /api/articles {"title":"JSONB Operators in Postgres","body":"Query structured metadata safely using SELECT payload->>'origin' FROM manifests WHERE payload @> '{\"island\":\"Principe\"}'."}`,
		`POST /api/articles {"title":"Transaction Isolation Levels","body":"SERIALIZABLE and REPEATABLE READ prevent phantom reads during concurrent SELECT and UPDATE batches."}`,
		`POST /api/articles {"title":"Read Replica Lag Monitoring","body":"Compare primary WAL flush LSN against standby replay LSN before routing read-after-write SELECT queries."}`,
		"GET /blog/postgresql-select-from-where-performance-tuning?utm_source=newsletter&utm_medium=email",
		"GET /blog/difference-between-union-and-join-in-relational-databases?page=1",
		"GET /blog/designing-idempotent-webhook-consumers-in-go-1-22",
		"GET /blog/zero-downtime-schema-migrations-with-expand-and-contract",
		"GET /blog/how-connection-pooling-prevents-database-saturation",
		"GET /docs/sql-reference/select-group-by-having-examples",
		"GET /docs/sql-reference/cte-with-queries-and-materialized-views",
		"GET /docs/security/preventing-parameter-pollution-in-rest-apis",
		"GET /docs/architecture/reverse-proxy-timeouts-and-keepalive-tuning",
		"GET /docs/guides/webhook-signature-verification",

		// Category 2: Markdown documentation, release notes & technical tickets
		`POST /api/docs/preview {"markdown":"# Release v7.0\n\n- Added ` + "`FlushInterval: 100ms`" + ` for SSE streaming\n- Tuned ` + "`MaxConnsPerHost: 128`" + ` on upstream transport\n- Verified ` + "`go test -race ./...`" + ` across all packages."}`,
		`POST /api/docs/preview {"markdown":"## Configuration Table\n\n| Key | Default | Description |\n| --- | --- | --- |\n| ` + "`proxy_mode`" + ` | ` + "`enforce`" + ` | Switch to ` + "`shadow`" + ` during enterprise PoCs |"}`,
		`POST /api/docs/preview {"markdown":"### Troubleshooting\n\nIf upstream returns HTTP 502, check whether target service is listening on ` + "`http://127.0.0.1:3000`" + ` and review ` + "`upstream_errors`" + `."}`,
		`POST /api/docs/preview {"markdown":"> Note: Farmers' cooperative exports use ISO-8601 timestamps (` + "`2026-12-26T08:30:00Z`" + `) and metric weight in kilograms."}`,
		`POST /api/support/ticket {"subject":"Caixa d'Agua cooperative","message":"Precisamos falar com o admin sobre o backup semanal dos lotes de cacau."}`,
		`POST /api/support/ticket {"subject":"Invoice PDF alignment","message":"Hello team, order #ST-4412 shows 18,250.00 EUR (FOB Ana Chaves) instead of CIF Lisbon."}`,
		`POST /api/support/ticket {"subject":"API rate limit increase","message":"Our ERP sync runs every 15 minutes (40 requests/batch) and needs a higher burst quota."}`,
		`POST /api/feedback {"customer":"Mary O'Connor","comment":"Please select the farmers union cooperative lot from our catalog for next month."}`,
		`POST /api/notes {"author":"Joao d'Agua","note":"The trade union selected three delegates and watched the union select fine cocoa beans."}`,
		`POST /api/comments {"lot":"PR-2026-0319","body":"Order update: select container seal #4412 before Friday departure!"}`,

		// Category 3: OAuth2 / OIDC callbacks with realistic base64url JWTs, PKCE & SAML state
		"GET /auth/login?redirect=%2Fdashboard%2Foverview&prompt=login",
		"GET /auth/callback?code=4def91ab20c881f399a1b2c3d4e5f607&state=st_csrf_9918273645",
		"GET /oauth2/callback?code=spl_auth_8841209abcf918273645&state=eyJub25jZSI6Ijk5MTgyNzM2IiwicmV0dXJuVG8iOiIvY2F0YWxvZyJ9&session_state=44a1-99b2-cc03",
		"GET /oidc/callback?id_token=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0yMDI2LTAxIn0.eyJpc3MiOiJodHRwczovL3Nzby5leGFtcGxlLm9yZyIsInN1YiI6ImFjY3RfOTkxODI3IiwiYXVkIjoiY29jb2EtcG9ydGFsIiwiZXhwIjoxODkzNDU2MDAwfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c&state=oidc_st_7712",
		`POST /oauth/token {"grant_type":"authorization_code","code":"ac_77889900aabbccddeeff","redirect_uri":"https://portal.example.org/auth/callback","code_verifier":"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}`,
		`POST /oauth/token {"grant_type":"refresh_token","refresh_token":"rt_445566778899aabbccddeeff00112233","scope":"openid profile ledger:read"}`,
		`POST /auth/webauthn/assertion {"credentialId":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-","clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiZEdWemRDMXpkQzB5TURJMkifQ"}`,
		"GET /sso/saml/acs?RelayState=%2Fcooperatives%2Fagua-ize%3Fyear%3D2026&SAMLArt=AAQAAMh9km_0123456789abcdef",

		// Category 4: GraphQL queries & mutations with variables, fragments & directives
		`POST /graphql {"operationName":"GetExportLots","variables":{"first":10,"region":"AGUA_IZE","withMetrics":true},"query":"query GetExportLots($first: Int, $region: String, $withMetrics: Boolean!) { lots(first: $first, region: $region) { id weightTons status @include(if: $withMetrics) } }"}`,
		`POST /graphql {"operationName":"ListCooperatives","variables":{"after":"Y3Vyc29yOjI1","filter":{"organic":true,"minScore":84.5}},"query":"query ListCooperatives($after: String, $filter: CoopFilter) { cooperatives(first: 20, after: $after, filter: $filter) { edges { cursor node { ...CoopFields } } pageInfo { hasNextPage endCursor } } } fragment CoopFields on Cooperative { id slug name district }"}`,
		`POST /graphql {"operationName":"CreateShipmentSeal","variables":{"input":{"lotId":"ST-2026-0912","vessel":"MV Príncipe Star","grossKg":24800}},"query":"mutation CreateShipmentSeal($input: SealInput!) { createShipmentSeal(input: $input) { sealId issuedAt customsStatus } }"}`,
		`POST /graphql {"operationName":"SearchCatalog","variables":{"term":"70% dark chocolate","locale":"pt-ST"},"query":"query SearchCatalog($term: String!, $locale: Locale!) { catalogSearch(term: $term, locale: $locale) { total items { sku title unitPriceEur } } }"}`,

		// Category 5: International names with apostrophes, hyphens & diacritics
		"GET /api/status?buyer=Sean+O%27Connor&lot=Caixa+d%27Agua",
		"GET /directory/search?author=Sean+O'Connor&region=Caixa+d'Agua&partner=D'Almeida",
		"GET /cooperatives/guadalupe?farmer=Joao+Sant'Ana&district=Lobata",
		"GET /farmers/registry?surname=O'Neill&island=Principe",
		"GET /farmers/registry?surname=D'Oliveira&district=Me-Zochi",
		"GET /farmers/registry?surname=N'Diaye&cooperative=Monte+Cafe",
		"GET /farmers/registry?surname=M'Baye&cooperative=Roca+Sundy",
		"GET /farmers/registry?surname=O'Sullivan&country=IE",
		"GET /farmers/registry?surname=D'Angelo&country=IT",
		"GET /farmers/registry?surname=L'Heritier&country=FR",
		`POST /api/checkout/address {"recipient":"Ana D'Almeida","street":"Avenida Marginal 12 de Julho, n. 44","city":"São Tomé","country":"ST"}`,
		`POST /api/checkout/address {"recipient":"François d'Orléans","street":"18 Rue de l'Université","city":"Paris","country":"FR"}`,
		`POST /api/checkout/address {"recipient":"Conceição Espírito Santo","street":"Praça da Independência, 7","city":"Santo António","country":"ST"}`,
		`POST /api/checkout/address {"recipient":"Jürgen Müller-Lüdenscheidt","street":"Speicherstadt Am Sandtorkai 12","city":"Hamburg","country":"DE"}`,
		`POST /api/profile {"display_name":"Carlos Sant'Ana","organization":"Cooperativa de Cacau Biológico","phone":"+239-222-1040"}`,

		// Category 6: Multipart form metadata & structured imports
		`POST /api/lots/upload buyer=Sean O'Connor&cooperative=Caixa d'Agua&manifest=filename:cocoa-lot-2026.csv lot_id,weight_kg,moisture_pct`,
		`POST /api/documents/attach title=Certificado Fitossanitário 2026&attachment=filename:phytosanitary-cert-ST-0884.pdf`,
		`POST /api/lab/import inspector=Pedro D'Oliveira&report=filename:fermentation-cut-test-q4.csv sample_id,violet_pct,slaty_pct`,

		// Category 7: E-commerce checkouts, REST filters, pagination & headers
		"GET /search?q=Please+select+the+best+cocoa+union+cooperative+lot",
		"GET /search?q=union+selected+delegates+for+annual+harvest+review",
		"GET /search?q=como+atualizar+o+cadastro+do+produtor+de+cacau",
		"GET /search?q=relatorio+anual+de+exportacao+de+Sao+Tome+e+Principe",
		"GET /search?q=where+to+order+single+origin+dark+chocolate+70%25",
		"GET /catalog/solar-backup-generator-kit?quantity=2",
		"GET /catalog/cocoa-fermentation-box?sort=price_asc&in_stock=true",
		"GET /ledger/export?year=2026&quarter=Q4&format=pdf",
		"GET /account/settings?tab=notifications&lang=pt-ST",
		"GET /account/invoices?from=2026-01-01&to=2026-12-31",
		"GET /shipments/track?container=MSCU8841209&port=Ana+Chaves",
		"GET /reports/summary?compare=2025_vs_2026&include_charts=1",
		`POST /api/checkout {"cart_id":"cart_98123","items":[{"sku":"COCOA-ST-50KG","qty":4,"unit_price":245.50}],"currency":"EUR","shipping":"FOB Sao Tome"}`,
		`POST /api/orders/filter {"status":["cleared","in_transit"],"min_tons":10,"max_tons":100,"sort_by":"created_at"}`,
		`POST /api/calculator {"gross_weight_kg":18200,"moisture_pct":7.2,"bean_count_per_100g":92}`,
		`POST /api/newsletter {"email":"export-desk@example.org","topics":["harvest","pricing"]}`,
		`POST /api/preferences {"theme":"obsidian","timezone":"Africa/Sao_Tome","compact_table":false}`,
		`PUT /api/lots/ST-2026-0902 {"humidity_verified":true,"inspector":"Pedro D'Oliveira","notes":"Clean sun-dried beans ready for customs seal."}`,
		`PATCH /api/notifications/read {"ids":[101,102,103],"read":true}`,
		"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Accept: application/json, text/plain, */*",
		"Accept-Language: pt-ST,pt;q=0.9,en-US;q=0.8,en;q=0.7",
		"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
		"User-Agent: Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
		"User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
		"Content-Type: application/json; charset=utf-8",
		"Content-Type: application/x-www-form-urlencoded",
		"Referer: https://portal.example.org/cooperatives/agua-ize?page=1",
	}

	districts := []string{"agua-ize", "monte-cafe", "roca-sundy", "guadalupe", "neves", "porto-alegre", "ribeira-peixe", "trindade", "santana", "principe-biosphere"}
	surnames := []string{"O'Connor", "Sant'Ana", "D'Almeida", "d'Agua", "O'Brien", "D'Costa", "N'Doye", "L'Heureux", "Conceicao", "Braganca"}
	grades := []string{"fine-aroma-a", "organic-certified", "single-estate-72", "sun-dried-select", "criollo-blend"}

	out := make([]string, 0, 340)
	out = append(out, base...)

	// Programmatically expand deterministic, diverse real-world REST, GraphQL, OAuth, Markdown, and SQL-blog fixtures to 336 total cases
	for i := 0; len(out) < 336; i++ {
		dist := districts[i%len(districts)]
		sur := surnames[i%len(surnames)]
		grd := grades[i%len(grades)]
		year := 2022 + (i % 5)
		page := (i % 18) + 1

		switch i % 6 {
		case 0:
			out = append(out, fmt.Sprintf("GET /api/v1/cooperatives/%s/lots?harvest=%d&grade=%s&inspector=%s&page=%d&limit=25&cursor=gc_%04d&sort=-harvest_date",
				dist, year, grd, sur, page, i))
		case 1:
			out = append(out, fmt.Sprintf(`POST /api/v1/ledger/batches {"batch_ref":"ST-%d-%04d","district":%q,"representative":%q,"net_kg":%d,"moisture":%.1f}`,
				year, 1000+i, dist, "Maria "+sur, 4200+(i*137)%15000, 6.5+float64(i%12)*0.1))
		case 2:
			out = append(out, fmt.Sprintf(`POST /api/articles/draft {"slug":"sql-analytics-%d","summary":"Tutorial #%d: SELECT district, AVG(net_kg) FROM harvest_batches WHERE harvest_year = %d AND inspector = '%s' GROUP BY district ORDER BY AVG(net_kg) DESC."}`,
				i, i, year, sur))
		case 3:
			out = append(out, fmt.Sprintf(`POST /graphql {"operationName":"LotInspection_%d","variables":{"lotCode":"ST-%d-%04d","reviewer":%q,"includeHistory":true},"query":"query LotInspection_%d($lotCode: ID!, $reviewer: String, $includeHistory: Boolean!) { lot(code: $lotCode) { code grade reviewer(default: $reviewer) history @include(if: $includeHistory) { timestamp note } } }"}`,
				i, year, 2000+i, sur, i))
		case 4:
			out = append(out, fmt.Sprintf("GET /oauth2/authorize/callback?client_id=coop_portal_%s&state=st_%04d_eyJpc3MiOiJzdC1zc28ifQ&code=auth_code_%04d_9988aabbccdd",
				dist, i, i))
		default:
			out = append(out, fmt.Sprintf(`POST /api/webhooks/shipping-events {"event_id":"evt_%04d_a1b2c3","container":"MSCU%07d","origin_port":"Ana Chaves","destination":"Antwerp","notes":"Cleared customs for %s (%s), 0 discrepancies."}`,
				i, 4100000+i, sur, dist))
		}
	}

	return out
}

func buildValidationCorpus() []string {
	regions := []string{"lemba", "cantagalo", "caue", "me-zochi", "lobata", "pague"}
	inspectors := []string{"Beatriz D'Sousa", "Patrick O'Malley", "Aminata N'Diaye", "Claire L'Etoile", "Mateus Sant'Iago", "Helena d'Oliveira"}
	commodities := []string{"cacao-forastero", "arabica-monte", "vanilla-curada", "pepper-roca", "coconut-bio"}

	out := make([]string, 0, 150)
	for i := 0; i < 150; i++ {
		reg := regions[i%len(regions)]
		insp := inspectors[i%len(inspectors)]
		comm := commodities[i%len(commodities)]
		fy := 2023 + (i % 4)

		switch i % 5 {
		case 0:
			out = append(out, fmt.Sprintf("GET /v2/validation/manifests?region=%s&commodity=%s&auditor=%s&fiscal_year=%d&cursor=val_%04d",
				reg, comm, insp, fy, i))
		case 1:
			out = append(out, fmt.Sprintf(`POST /v2/validation/settlements {"voucher":"VAL-%d-%04d","beneficiary":%q,"commodity":%q,"amount_eur":%.2f,"approved":true}`,
				fy, 5000+i, insp, comm, 1250.75+float64(i)*19.5))
		case 2:
			out = append(out, fmt.Sprintf(`POST /v2/validation/wiki {"doc_id":"val-sql-note-%04d","content":"Calibration note #%d: use SELECT region, COUNT(*) FROM warehouse_receipts WHERE fiscal_year = %d GROUP BY region."}`,
				i, i, fy))
		case 3:
			out = append(out, fmt.Sprintf(`POST /v2/validation/graphql {"operationName":"WarehouseCheck_%d","variables":{"zone":%q,"inspector":%q},"query":"query WarehouseCheck_%d($zone: String!, $inspector: String!) { warehouse(zone: $zone) { capacityTons lastAuditor(expected: $inspector) } }"}`,
				i, reg, insp, i))
		default:
			out = append(out, fmt.Sprintf("GET /v2/validation/oidc/return?nonce=val_nonce_%04d&id_hint=eyJhbGciOiJFUzI1NiIsImtpZCI6InZhbC0xIn0.eyJzdWIiOiJvcF8lMDRkIn0.sig_%04d",
				i, i))
		}
	}
	return out
}
