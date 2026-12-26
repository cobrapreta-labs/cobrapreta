package pheromone

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
)

// extractMultipartFormSurface parses multipart/form-data boundaries from the buffered body sample,
// concatenating field names, filenames, and text values so boundary-split or field-wrapped SQLi/RCE payloads cannot evade canonicalization.
// If the entire body fit within <= 128 KB (!truncatedWindow) yet multipart framing is truncated or malformed, it returns an explicit read error (CP-008).
func extractMultipartFormSurface(r *http.Request, bodyBuf []byte, truncatedWindow bool) (CanonicalResult, bool, error) {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" || !strings.Contains(strings.ToLower(ct), "multipart/") {
		return CanonicalResult{}, false, nil
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return CanonicalResult{}, false, fmt.Errorf("malformed multipart Content-Type: %w", err)
	}
	if !strings.HasPrefix(strings.ToLower(mediaType), "multipart/") {
		return CanonicalResult{}, false, nil
	}
	boundary := params["boundary"]
	if boundary == "" {
		return CanonicalResult{}, false, errors.New("missing multipart boundary parameter")
	}
	if len(bodyBuf) == 0 {
		return CanonicalResult{}, false, nil
	}

	mr := multipart.NewReader(bytes.NewReader(bodyBuf), boundary)
	var extracted strings.Builder
	var valuesJoined strings.Builder
	partsRead := 0

	for partsRead < 32 {
		part, nextErr := mr.NextPart()
		if nextErr != nil {
			if errors.Is(nextErr, io.EOF) {
				break
			}
			if !truncatedWindow {
				return CanonicalResult{}, false, fmt.Errorf("corrupted or truncated multipart stream: %w", nextErr)
			}
			break
		}
		partsRead++
		formName := strings.TrimSpace(part.FormName())
		fileName := strings.TrimSpace(part.FileName())
		partBytes, pErr := io.ReadAll(io.LimitReader(part, 16384))
		_ = part.Close()
		if pErr != nil && !errors.Is(pErr, io.EOF) && !truncatedWindow {
			return CanonicalResult{}, false, fmt.Errorf("truncated multipart part body: %w", pErr)
		}

		valStr := strings.TrimSpace(string(partBytes))
		if extracted.Len() > 0 {
			extracted.WriteByte('&')
		}
		if formName != "" {
			extracted.WriteString(formName)
			extracted.WriteByte('=')
		}
		if fileName != "" {
			extracted.WriteString("filename:")
			extracted.WriteString(fileName)
			extracted.WriteByte(' ')
		}
		extracted.WriteString(valStr)

		if valStr != "" {
			if valuesJoined.Len() > 0 {
				valuesJoined.WriteByte(' ')
			}
			valuesJoined.WriteString(valStr)
		}
	}

	if partsRead == 0 {
		return CanonicalResult{}, false, nil
	}
	combinedRaw := extracted.String()
	if valuesJoined.Len() > 0 {
		combinedRaw = combinedRaw + " | " + valuesJoined.String()
	}
	res := Canonicalize(combinedRaw)
	res.Obfuscated = true
	res.Transforms = append(res.Transforms, "multipart_extract")
	return res, true, nil
}

// inspectWebSocketAndUpgrade detects h2c cleartext smuggling, unsolicited WebSocket tunneling,
// malformed RFC-6455 handshakes, and Cross-Site WebSocket Hijacking (CSWSH) probes.
func inspectWebSocketAndUpgrade(r *http.Request, allowWebSockets bool) (int, string, CanonicalResult) {
	upgradeHdr := strings.TrimSpace(r.Header.Get("Upgrade"))
	connHdr := strings.ToLower(r.Header.Get("Connection"))
	hasConnUpgrade := strings.Contains(connHdr, "upgrade")

	if upgradeHdr == "" && !hasConnUpgrade {
		return 0, "", CanonicalResult{}
	}

	rawSummary := "Upgrade: " + upgradeHdr + " | Connection: " + r.Header.Get("Connection")
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		rawSummary += " | Origin: " + origin
	}
	if subProto := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Protocol")); subProto != "" {
		rawSummary += " | Sec-WebSocket-Protocol: " + subProto
	}
	ev := Canonicalize(rawSummary)

	upLower := strings.ToLower(upgradeHdr)
	// 1. Always trap HTTP/2 cleartext (h2c) upgrade smuggling attempts
	if strings.Contains(upLower, "h2c") {
		return 95, "HTTP/2 cleartext (h2c) upgrade smuggling probe", ev
	}

	// 2. Non-websocket arbitrary protocol upgrade probes (e.g., TLS/1.0, custom tunnel)
	if upgradeHdr != "" && upLower != "websocket" {
		return 85, "Unauthorized HTTP protocol upgrade probe (" + upgradeHdr + ")", ev
	}

	// 3. Connection: Upgrade header dangling without valid Upgrade target
	if upgradeHdr == "" && hasConnUpgrade {
		return 75, "Suspicious Connection: Upgrade probe without protocol target", ev
	}

	// 4. WebSocket upgrade inspection
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	wsVer := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version"))
	if r.Method != http.MethodGet || wsKey == "" || (wsVer != "" && wsVer != "13") {
		return 90, "Malformed RFC-6455 WebSocket upgrade handshake probe", ev
	}

	// 5. Cross-Site WebSocket Hijacking (CSWSH): Origin host does not match target Host
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && r.Host != "" {
		u, err := url.Parse(origin)
		reqHost := stripOptionalPort(strings.ToLower(strings.TrimSpace(r.Host)))
		origHost := ""
		if err == nil && u.Host != "" {
			origHost = stripOptionalPort(strings.ToLower(u.Host))
		}
		if origHost == "" || (reqHost != "" && origHost != reqHost) {
			return 90, "Cross-Site WebSocket Hijacking (CSWSH) cross-origin upgrade probe", ev
		}
	}

	if !allowWebSockets {
		return 85, "Unauthorized WebSocket upgrade tunnel probe", ev
	}

	return 0, "", CanonicalResult{}
}

func stripOptionalPort(hostport string) string {
	if idx := strings.LastIndexByte(hostport, ':'); idx > 0 && !strings.Contains(hostport, "]") {
		return hostport[:idx]
	}
	return hostport
}
