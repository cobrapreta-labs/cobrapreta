package pheromone

import (
	"html"
	"path"
	"strings"
)

const maxCanonicalInputLen = 65536

var mergedKeywordTargets = map[string]struct{}{
	"union": {}, "select": {}, "information_schema": {}, "pg_sleep": {},
	"sleep": {}, "benchmark": {}, "waitfor": {}, "extractvalue": {},
	"updatexml": {}, "xp_cmdshell": {}, "sqlite_master": {}, "script": {},
	"javascript": {}, "onerror": {}, "onload": {}, "order": {},
	"where": {}, "insert": {}, "delete": {}, "update": {},
	"having": {}, "outfile": {}, "load_file": {}, "doctype": {}, "entity": {},
}

// CanonicalResult captures both the attacker's raw wire payload and its de-obfuscated canonical form.
type CanonicalResult struct {
	Raw           string
	Canonical     string
	CompactShadow string
	Obfuscated    bool
	Transforms    []string
}

var standaloneSQLTokens = map[string]struct{}{
	"select": {}, "union": {}, "all": {}, "from": {}, "where": {},
	"and": {}, "or": {}, "not": {}, "null": {}, "true": {}, "false": {},
	"insert": {}, "into": {}, "update": {}, "delete": {}, "drop": {},
	"join": {}, "inner": {}, "left": {}, "right": {}, "having": {},
	"group": {}, "order": {}, "by": {}, "limit": {}, "offset": {},
	"as": {}, "on": {}, "in": {}, "is": {}, "like": {}, "case": {},
	"when": {}, "then": {}, "else": {}, "end": {}, "exec": {},
}

// packageShadowReplacer is hoisted to package scope (immutable and goroutine-safe) to avoid allocating
// a 256-entry Aho-Corasick replacer table on every Canonicalize() invocation.
var packageShadowReplacer = strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "", "+", "")

// Canonicalize applies up to 3 recursive passes of tolerant URL/unicode decoding, HTML entity unescaping,
// null-byte stripping, SQL inline comment collapsing, whitespace folding, and path traversal normalization.
func Canonicalize(raw string) CanonicalResult {
	if len(raw) > maxCanonicalInputLen {
		raw = raw[:maxCanonicalInputLen]
	}
	if raw == "" {
		return CanonicalResult{}
	}

	cur := raw
	var transforms []string
	addTransform := func(name string) {
		for _, existing := range transforms {
			if existing == name {
				return
			}
		}
		if transforms == nil {
			transforms = make([]string, 0, 2)
		}
		transforms = append(transforms, name)
	}

	// Up to 3 passes of tolerant percent-decoding (%HH, %u00HH), '+' query space folding, HTML entity decoding, and null stripping.
	for pass := 0; pass < 3; pass++ {
		changed := false

		if strings.IndexByte(cur, 0) >= 0 {
			cur = strings.ReplaceAll(cur, "\x00", "")
			addTransform("null_byte_strip")
			changed = true
		}

		pctDecoded, didPct := tolerantPercentDecode(cur)
		if didPct {
			cur = pctDecoded
			if pass == 0 {
				addTransform("url_decode")
			} else {
				addTransform("multi_url_decode")
			}
			changed = true
		}

		if strings.IndexByte(cur, 0) >= 0 {
			cur = strings.ReplaceAll(cur, "\x00", "")
			addTransform("null_byte_strip")
			changed = true
		}

		if strings.Contains(cur, "&") && strings.Contains(cur, ";") {
			htmlDecoded := html.UnescapeString(cur)
			if htmlDecoded != cur {
				cur = htmlDecoded
				addTransform("html_entity_decode")
				changed = true
			}
		}

		if !changed {
			break
		}
	}

	// Unwrap MySQL versioned execution comments (e.g. /*!50000UNION*/ -> UNION) and collapse inline SQL block comments (UN/**/ION -> UNION).
	sqlCleaned, didSQL := collapseSQLComments(cur)
	if didSQL {
		cur = sqlCleaned
		addTransform("sql_comment_collapse")
	}

	// Normalize backslashes for traversal detection while preserving "../" evidence before path resolution.
	slashNorm := strings.ReplaceAll(cur, "\\", "/")
	if slashNorm != cur && (strings.Contains(slashNorm, "../") || strings.Contains(strings.ToLower(slashNorm), "/windows/")) {
		cur = slashNorm
		addTransform("backslash_path_norm")
	}
	if strings.Contains(cur, "/./") {
		for strings.Contains(cur, "/./") {
			cur = strings.ReplaceAll(cur, "/./", "/")
		}
		addTransform("dot_segment_collapse")
	}

	// Normalize control whitespace (+ in query context, tabs, CR/LF, vertical tabs) into single spaces.
	wsNorm, didWS := normalizeWhitespace(cur)
	if didWS {
		cur = wsNorm
	}

	lowerCanonical := strings.ToLower(cur)

	// Build a comment-free, space-free compact shadow (e.g. "U/**/N/**/I/**/O/**/N/**/S/**/E/**/L/**/E/**/C/**/T" -> "unionselect")
	var compactShadow string
	if !strings.Contains(cur, "/*") && !hasShadowStripChars(lowerCanonical) {
		compactShadow = lowerCanonical
	} else {
		noCommentsShadow := stripAllBlockComments(cur)
		if hasShadowStripChars(noCommentsShadow) {
			compactShadow = strings.ToLower(packageShadowReplacer.Replace(noCommentsShadow))
		} else {
			compactShadow = strings.ToLower(noCommentsShadow)
		}
	}

	return CanonicalResult{
		Raw:           raw,
		Canonical:     lowerCanonical,
		CompactShadow: compactShadow,
		Obfuscated:    len(transforms) > 1 || hasHighSignalTransform(transforms),
		Transforms:    transforms,
	}
}

// CanonicalizePath resolves obfuscated path segments (e.g. /api/public/%2e%2e/%2e%2e/.env -> /.env) while reporting traversal attempts.
func CanonicalizePath(rawPath string) (cleanPath string, hadTraversal bool, res CanonicalResult) {
	res = Canonicalize(rawPath)
	candidate := strings.ReplaceAll(res.Canonical, "\\", "/")
	if strings.Contains(candidate, "../") || strings.HasSuffix(candidate, "/..") || candidate == ".." {
		hadTraversal = true
	}
	cleanPath = path.Clean("/" + candidate)
	return cleanPath, hadTraversal, res
}

func hasHighSignalTransform(transforms []string) bool {
	for _, tr := range transforms {
		switch tr {
		case "multi_url_decode", "null_byte_strip", "html_entity_decode", "sql_comment_collapse", "backslash_path_norm", "dot_segment_collapse":
			return true
		}
	}
	return false
}

// tolerantPercentDecode decodes valid %HH and %u00HH sequences without aborting when malformed '%' chaff is present.
func tolerantPercentDecode(s string) (string, bool) {
	if !strings.Contains(s, "%") && !strings.Contains(s, "\\x") && !strings.Contains(s, "\\u00") {
		return s, false
	}

	var out strings.Builder
	out.Grow(len(s))
	changed := false

	for i := 0; i < len(s); {
		// Decode %u00HH IIS-style ASCII overlong percent encoding
		if s[i] == '%' && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') && s[i+2] == '0' && s[i+3] == '0' {
			if hi, ok1 := unhex(s[i+4]); ok1 {
				if lo, ok2 := unhex(s[i+5]); ok2 {
					out.WriteByte((hi << 4) | lo)
					i += 6
					changed = true
					continue
				}
			}
		}
		// Decode standard %HH hex byte
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := unhex(s[i+1]); ok1 {
				if lo, ok2 := unhex(s[i+2]); ok2 {
					out.WriteByte((hi << 4) | lo)
					i += 3
					changed = true
					continue
				}
			}
		}
		// Decode JSON/JS hex escapes \xHH and \u00HH
		if s[i] == '\\' && i+3 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X') {
			if hi, ok1 := unhex(s[i+2]); ok1 {
				if lo, ok2 := unhex(s[i+3]); ok2 {
					out.WriteByte((hi << 4) | lo)
					i += 4
					changed = true
					continue
				}
			}
		}
		if s[i] == '\\' && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') && s[i+2] == '0' && s[i+3] == '0' {
			if hi, ok1 := unhex(s[i+4]); ok1 {
				if lo, ok2 := unhex(s[i+5]); ok2 {
					out.WriteByte((hi << 4) | lo)
					i += 6
					changed = true
					continue
				}
			}
		}

		out.WriteByte(s[i])
		i++
	}

	return out.String(), changed
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// collapseSQLComments strips inline /*...*/ comments (joining split keywords like UN/**/ION -> UNION while keeping spaces between complete tokens)
// and unwraps nested MySQL versioned execution blocks (e.g. /*!50000U/**/N/**/I/**/O/**/N*/ -> UNION).
func collapseSQLComments(s string) (string, bool) {
	if !strings.Contains(s, "/*") {
		return s, false
	}

	cur := s
	anyChanged := false

	// Pass A: Strip inner non-versioned /*...*/ comments first so nested /*!50000U/**/N*/ collapses cleanly into /*!50000UN*/.
	if next, ok := stripStandardBlockComments(cur); ok {
		cur = next
		anyChanged = true
	}

	// Pass B: Unwrap MySQL /*!50000...*/ versioned comments and any newly exposed /*...*/ comments (up to 2 passes).
	for pass := 0; pass < 2; pass++ {
		next, changed := unwrapVersionedAndRemainingComments(cur)
		if !changed {
			break
		}
		cur = next
		anyChanged = true
	}

	return cur, anyChanged
}

func stripStandardBlockComments(s string) (string, bool) {
	var out strings.Builder
	out.Grow(len(s))
	changed := false

	for i := 0; i < len(s); {
		if i+2 < len(s) && s[i] == '/' && s[i+1] == '*' && s[i+2] != '!' {
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				out.WriteByte(' ')
				i += 2
				changed = true
				continue
			}
			afterIdx := i + 2 + end + 2
			changed = true

			prevWord := trailingWord(out.String())
			nextWord := leadingWord(s[afterIdx:])
			if prevWord != "" && nextWord != "" {
				merged := strings.ToLower(prevWord + nextWord)
				if _, isKnownMerged := mergedKeywordTargets[merged]; isKnownMerged {
					i = afterIdx
					continue
				}
				_, prevComplete := standaloneSQLTokens[strings.ToLower(prevWord)]
				_, nextComplete := standaloneSQLTokens[strings.ToLower(nextWord)]
				if !prevComplete && !nextComplete {
					i = afterIdx
					continue
				}
			}
			out.WriteByte(' ')
			i = afterIdx
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String(), changed
}

func unwrapVersionedAndRemainingComments(s string) (string, bool) {
	if !strings.Contains(s, "/*") {
		return s, false
	}
	var out strings.Builder
	out.Grow(len(s))
	changed := false

	for i := 0; i < len(s); {
		if i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				out.WriteByte(' ')
				i += 2
				changed = true
				continue
			}
			inner := s[i+2 : i+2+end]
			afterIdx := i + 2 + end + 2
			changed = true

			if strings.HasPrefix(inner, "!") {
				body := inner[1:]
				for len(body) > 0 && body[0] >= '0' && body[0] <= '9' {
					body = body[1:]
				}
				out.WriteByte(' ')
				out.WriteString(body)
				out.WriteByte(' ')
				i = afterIdx
				continue
			}
			out.WriteByte(' ')
			i = afterIdx
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String(), changed
}

func trailingWord(s string) string {
	end := len(s)
	start := end
	for start > 0 && isIdentByte(s[start-1]) {
		start--
	}
	return s[start:end]
}

func leadingWord(s string) string {
	end := 0
	for end < len(s) && isIdentByte(s[end]) {
		end++
	}
	return s[:end]
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func hasShadowStripChars(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\n', '\r', '+':
			return true
		}
	}
	return false
}

func normalizeWhitespace(s string) (string, bool) {
	needsNorm := false
	prevSpace := false
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == ' ' {
			if i == 0 || i == len(s)-1 || prevSpace {
				needsNorm = true
				break
			}
			prevSpace = true
			continue
		}
		if b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f' || b == '+' {
			needsNorm = true
			break
		}
		prevSpace = false
	}
	if !needsNorm {
		return s, false
	}

	var out strings.Builder
	out.Grow(len(s))
	changed := false
	prevSpace = false

	for i := 0; i < len(s); i++ {
		b := s[i]
		isWS := b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f' || b == '+'
		if isWS {
			if b != ' ' {
				changed = true
			}
			if !prevSpace {
				out.WriteByte(' ')
				prevSpace = true
			} else {
				changed = true
			}
			continue
		}
		prevSpace = false
		out.WriteByte(b)
	}

	return strings.TrimSpace(out.String()), changed
}

func stripAllBlockComments(s string) string {
	if !strings.Contains(s, "/*") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				i += 2
				continue
			}
			inner := s[i+2 : i+2+end]
			if strings.HasPrefix(inner, "!") {
				body := inner[1:]
				for len(body) > 0 && body[0] >= '0' && body[0] <= '9' {
					body = body[1:]
				}
				out.WriteString(body)
			}
			i = i + 2 + end + 2
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}
