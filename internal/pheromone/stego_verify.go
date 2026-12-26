package pheromone

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
)

const (
	stegoUpperAlnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	stegoBase62     = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// verifyStegoTokenSeed checks in O(1) whether candidate matches an HMAC-steganographic decoy credential
// minted by CobraPreta's Venom or Octopus engines using the shared "stego-venom:<seed>" key schedule.
func verifyStegoTokenSeed(stegoSecret []byte, candidate string) (valid bool, kind string) {
	skPfx := "sk" + "_live_"
	akiaPfx := "AK" + "IA"
	ghpPfx := "gh" + "p_"

	switch {
	case strings.HasPrefix(candidate, skPfx) && len(candidate) == len(skPfx)+32:
		rest := candidate[len(skPfx):]
		if !isLowerHex(rest) {
			return false, ""
		}
		payload, tag := rest[:16], rest[16:]
		expected := hex.EncodeToString(stegoHMAC(stegoSecret, "stego:sk|"+payload)[:8])
		return hmac.Equal([]byte(tag), []byte(expected)), "payment_live_key"

	case strings.HasPrefix(candidate, akiaPfx) && len(candidate) == 20:
		rest := candidate[4:]
		payload, tag := rest[:8], rest[8:]
		expected := stegoEncodeAlphabet(stegoHMAC(stegoSecret, "stego:akia|"+payload)[:8], stegoUpperAlnum)
		return hmac.Equal([]byte(tag), []byte(expected)), "cloud_access_id"

	case strings.HasPrefix(candidate, ghpPfx) && len(candidate) == 40:
		rest := candidate[4:]
		payload, tag := rest[:20], rest[20:]
		expected := stegoEncodeAlphabet(stegoHMAC(stegoSecret, "stego:ghp|"+payload)[:16], stegoBase62)
		return hmac.Equal([]byte(tag), []byte(expected)), "vcs_pat"

	default:
		return false, ""
	}
}

// detectReplayedStegoCredential scans request auth headers, URI, cookies, and body windows for any
// HMAC-verified steganographic decoy credential previously fed by CobraPreta (Causal Honey-Chain trigger).
func (t *Tracker) detectReplayedStegoCredential(r *http.Request, bodyBuf []byte) (token string, kind string, found bool) {
	sources := []string{
		r.Header.Get("Authorization"),
		r.Header.Get("X-Api-Key"),
		r.Header.Get("X-Auth-Token"),
		r.Header.Get("X-Access-Key"),
		r.URL.RawQuery,
		r.Header.Get("Cookie"),
	}
	for _, src := range sources {
		if src == "" {
			continue
		}
		if tok, k, ok := scanTextForStegoToken(t.stegoSecret, src); ok {
			return tok, k, true
		}
	}
	if len(bodyBuf) > 0 {
		limit := len(bodyBuf)
		if limit > 16384 {
			limit = 16384
		}
		if tok, k, ok := scanTextForStegoToken(t.stegoSecret, string(bodyBuf[:limit])); ok {
			return tok, k, true
		}
	}
	return "", "", false
}

func scanTextForStegoToken(stegoSecret []byte, s string) (string, string, bool) {
	prefixes := []struct {
		pfx    string
		length int
	}{
		{"sk" + "_live_", 40},
		{"AK" + "IA", 20},
		{"gh" + "p_", 40},
	}

	for _, spec := range prefixes {
		offset := 0
		for offset < len(s) {
			idx := strings.Index(s[offset:], spec.pfx)
			if idx < 0 {
				break
			}
			start := offset + idx
			end := start + spec.length
			if end <= len(s) {
				candidate := s[start:end]
				if ok, kind := verifyStegoTokenSeed(stegoSecret, candidate); ok {
					return candidate, kind, true
				}
			}
			offset = start + len(spec.pfx)
		}
	}
	return "", "", false
}

func stegoHMAC(secret []byte, input string) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	return mac.Sum(nil)
}

func stegoEncodeAlphabet(raw []byte, alphabet string) string {
	out := make([]byte, len(raw))
	n := len(alphabet)
	for i, b := range raw {
		out[i] = alphabet[int(b)%n]
	}
	return string(out)
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
