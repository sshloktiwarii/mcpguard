package redact

import (
	"bytes"
	"encoding/json"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Redactor deeply scrubs secrets from JSON-RPC frames and raw text lines.
type Redactor struct {
	sensitiveKeys    map[string]bool
	sensitiveSuffixes []string
	sensitiveParams  map[string]bool
	pemBlockRegex    *regexp.Regexp
	pemStartRegex    *regexp.Regexp
	tokenRegex       *regexp.Regexp
	authHeaderRegex  *regexp.Regexp
	urlRegex         *regexp.Regexp
	malformedUserRe  *regexp.Regexp
	kvInlineRegex    *regexp.Regexp
	entropyRegex     *regexp.Regexp
	hexOnlyRegex     *regexp.Regexp
}

// NewRedactor creates a redactor configured for headers, URLs, JSON keys, token formats, and entropy.
func NewRedactor() *Redactor {
	return &Redactor{
		sensitiveKeys: map[string]bool{
			"authorization":        true,
			"auth":                 true,
			"proxy_authorization":  true,
			"www_authenticate":     true,
			"proxy_authenticate":   true,
			"cookie":               true,
			"set_cookie":           true,
			"cookie2":              true,
			"set_cookie2":          true,
			"x_api_key":            true,
			"x_auth_token":         true,
			"x_access_token":       true,
			"x_csrf_token":         true,
			"x_xsrf_token":         true,
			"x_session_token":      true,
			"x_amz_security_token": true,
			"x_vault_token":        true,
			"access_token":         true,
			"refresh_token":        true,
			"id_token":             true,
			"client_secret":        true,
			"code_verifier":        true,
			"private_key":          true,
			"api_key":              true,
			"apikey":               true,
			"session_id":           true,
			"sessionid":            true,
			"password":             true,
			"passwd":               true,
			"passphrase":           true,
			"secret":               true,
			"token":                true,
			"key":                  true,
			"bearer":               true,
			"csrf":                 true,
			"xsrf":                 true,
			"credential":           true,
			"credentials":          true,
		},
		sensitiveSuffixes: []string{
			"_key",
			"_token",
			"_secret",
			"_password",
			"_passwd",
			"_passphrase",
			"_session_id",
			"_credential",
			"_credentials",
		},
		sensitiveParams: map[string]bool{
			"token":                true,
			"access_token":         true,
			"refresh_token":        true,
			"id_token":             true,
			"client_secret":        true,
			"code_verifier":        true,
			"code":                 true,
			"api_key":              true,
			"apikey":               true,
			"secret":               true,
			"password":             true,
			"passwd":               true,
			"passphrase":           true,
			"key":                  true,
			"sig":                  true,
			"signature":            true,
			"x_amz_signature":      true,
			"x_amz_security_token": true,
			"x_goog_signature":     true,
			"auth":                 true,
			"bearer":               true,
			"session":              true,
			"session_id":           true,
			"sessionid":            true,
			"jwt":                  true,
			"pat":                  true,
		},
		pemBlockRegex:   regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		pemStartRegex:   regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*`),
		tokenRegex:      regexp.MustCompile(`(?:eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?|sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}|(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|dop_v1_[a-f0-9]{64}|sntrys_[A-Za-z0-9_=-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}|AC[a-f0-9]{32}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16})`),
		authHeaderRegex: regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}`),
		urlRegex:        regexp.MustCompile(`(?i)(?:https?|wss?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp)://[^\s"'<>\\` + "`" + `]+`),
		malformedUserRe: regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@`),
		kvInlineRegex:   regexp.MustCompile(`(?i)\b(authorization|proxy[-_]authorization|www[-_]authenticate|cookie|set[-_]cookie|x[-_]api[-_]key|x[-_]auth[-_]token|x[-_]access[-_]token|x[-_]csrf[-_]token|access[-_]token|refresh[-_]token|id[-_]token|client[-_]secret|code[-_]verifier|private[-_]key|api[-_]key|session[-_]id|password|passwd|passphrase|secret|token)["']?\s*([:=])\s*("[^"]*"|'[^']*'|[^\s&,;}\]]+)`),
		entropyRegex:    regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}={0,2}`),
		hexOnlyRegex:    regexp.MustCompile(`^[0-9a-fA-F]{32,}$`),
	}
}

func normalizeKey(key string) string {
	trimmed := strings.TrimSpace(key)
	var b strings.Builder
	b.Grow(len(trimmed) + 4)
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c == '-' {
			b.WriteByte('_')
			continue
		}
		if c >= 'A' && c <= 'Z' {
			if i > 0 {
				prev := trimmed[i-1]
				if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') {
					b.WriteByte('_')
				}
			}
			b.WriteByte(c + ('a' - 'A'))
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Redact scrubs secrets from JSON objects, JSON-RPC batch arrays, embedded JSON strings, URLs, and raw text.
func (r *Redactor) Redact(data []byte) []byte {
	if len(data) == 0 {
		return data
	}

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return data
	}

	if trimmed[0] == '{' || trimmed[0] == '[' || trimmed[0] == '"' {
		var v interface{}
		if err := json.Unmarshal(trimmed, &v); err == nil {
			redacted := r.redactValue(v)
			out, err := marshalNoEscape(redacted)
			if err == nil {
				return out
			}
		}
	}

	return r.redactRaw(data)
}

func marshalNoEscape(v interface{}) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (r *Redactor) redactValue(v interface{}) interface{} {
	switch val := v.(type) {
	case map[string]interface{}:
		for k, item := range val {
			if r.isSensitiveKey(k) {
				val[k] = "[REDACTED]"
				continue
			}
			val[k] = r.redactValue(item)
		}
		return val
	case []interface{}:
		for i, item := range val {
			val[i] = r.redactValue(item)
		}
		return val
	case string:
		return r.redactString(val)
	default:
		return v
	}
}

func (r *Redactor) isSensitiveKey(key string) bool {
	norm := normalizeKey(key)
	if r.sensitiveKeys[norm] {
		return true
	}
	for _, suffix := range r.sensitiveSuffixes {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

func (r *Redactor) isSensitiveParam(key string) bool {
	norm := normalizeKey(key)
	if r.sensitiveParams[norm] || r.sensitiveKeys[norm] {
		return true
	}
	for _, suffix := range r.sensitiveSuffixes {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

func (r *Redactor) redactString(s string) string {
	// Parse embedded JSON with optional leading/trailing whitespace.
	trimmed := strings.TrimSpace(s)
	if (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
		(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
		var nested interface{}
		if json.Unmarshal([]byte(trimmed), &nested) == nil {
			redacted := r.redactValue(nested)
			if out, err := marshalNoEscape(redacted); err == nil {
				return string(out)
			}
		}
	}

	s = r.pemBlockRegex.ReplaceAllString(s, "[REDACTED]")
	s = r.pemStartRegex.ReplaceAllString(s, "[REDACTED]")
	s = r.urlRegex.ReplaceAllStringFunc(s, r.redactURLMatch)
	s = r.authHeaderRegex.ReplaceAllString(s, "$1 [REDACTED]")
	s = r.redactInlineKV(s)
	s = r.tokenRegex.ReplaceAllString(s, "[REDACTED]")
	s = r.redactEntropy(s)
	return s
}

func (r *Redactor) redactInlineKV(s string) string {
	return r.kvInlineRegex.ReplaceAllStringFunc(s, func(match string) string {
		parts := r.kvInlineRegex.FindStringSubmatch(match)
		if len(parts) != 4 {
			return match
		}
		key, sep, val := parts[1], parts[2], parts[3]
		if val == "[REDACTED]" || val == `"[REDACTED]"` || val == `'[REDACTED]'` {
			return match
		}
		if strings.HasPrefix(val, `"`) && strings.HasSuffix(val, `"`) {
			return key + sep + `"[REDACTED]"`
		}
		if strings.HasPrefix(val, `'`) && strings.HasSuffix(val, `'`) {
			return key + sep + `'[REDACTED]'`
		}
		return key + sep + "[REDACTED]"
	})
}

func (r *Redactor) redactEntropy(s string) string {
	return r.entropyRegex.ReplaceAllStringFunc(s, func(cand string) string {
		if cand == "[REDACTED]" {
			return cand
		}
		if r.looksLikeHighEntropySecret(cand) {
			return "[REDACTED]"
		}
		return cand
	})
}

func (r *Redactor) redactURLMatch(rawMatch string) string {
	// Preserve trailing sentence punctuation outside URLs.
	end := len(rawMatch)
	for end > 0 {
		ch := rawMatch[end-1]
		if ch == '.' || ch == ',' || ch == ';' || ch == ')' || ch == ']' {
			end--
		} else {
			break
		}
	}
	return r.redactURL(rawMatch[:end]) + rawMatch[end:]
}

func (r *Redactor) redactURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		// Fail closed on malformed URLs containing userinfo, queries, or fragments.
		out := r.malformedUserRe.ReplaceAllString(rawURL, "${1}[REDACTED]:[REDACTED]@")
		if qIdx := strings.IndexByte(out, '?'); qIdx != -1 {
			base := out[:qIdx]
			rest := out[qIdx+1:]
			frag := ""
			if fIdx := strings.IndexByte(rest, '#'); fIdx != -1 {
				frag = "#" + r.redactFragment(rest[fIdx+1:])
				rest = rest[:fIdx]
			}
			return base + "?" + r.redactQueryString(rest) + frag
		}
		if fIdx := strings.IndexByte(out, '#'); fIdx != -1 {
			return out[:fIdx] + "#" + r.redactFragment(out[fIdx+1:])
		}
		return r.redactEntropy(r.tokenRegex.ReplaceAllString(out, "[REDACTED]"))
	}

	rawQuery := r.redactQueryString(parsed.RawQuery)
	rawFrag := r.redactFragment(parsed.Fragment)

	var b strings.Builder
	if parsed.Scheme != "" {
		b.WriteString(parsed.Scheme)
		b.WriteString("://")
	}
	if parsed.User != nil {
		b.WriteString("[REDACTED]:[REDACTED]@")
	}
	b.WriteString(parsed.Host)
	if parsed.Path != "" {
		b.WriteString(r.redactEntropy(r.tokenRegex.ReplaceAllString(parsed.Path, "[REDACTED]")))
	}
	if rawQuery != "" {
		b.WriteByte('?')
		b.WriteString(rawQuery)
	}
	if rawFrag != "" {
		b.WriteByte('#')
		b.WriteString(rawFrag)
	}
	return b.String()
}

func (r *Redactor) redactQueryString(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return r.redactInlineKV(r.redactEntropy(r.tokenRegex.ReplaceAllString(rawQuery, "[REDACTED]")))
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		escapedKey := url.QueryEscape(k)
		if r.isSensitiveParam(k) {
			for range values[k] {
				parts = append(parts, escapedKey+"=[REDACTED]")
			}
			continue
		}
		for _, v := range values[k] {
			if r.urlRegex.MatchString(v) {
				redactedNested := r.urlRegex.ReplaceAllStringFunc(v, r.redactURLMatch)
				parts = append(parts, escapedKey+"="+escapeQueryPreservingRedact(redactedNested))
			} else {
				redactedVal := r.redactEntropy(r.tokenRegex.ReplaceAllString(v, "[REDACTED]"))
				parts = append(parts, escapedKey+"="+escapeQueryPreservingRedact(redactedVal))
			}
		}
	}
	return strings.Join(parts, "&")
}

func escapeQueryPreservingRedact(v string) string {
	if v == "[REDACTED]" {
		return v
	}
	return strings.ReplaceAll(url.QueryEscape(v), "%5BREDACTED%5D", "[REDACTED]")
}

func (r *Redactor) redactFragment(frag string) string {
	if frag == "" {
		return ""
	}
	if strings.Contains(frag, "=") {
		return r.redactQueryString(frag)
	}
	return r.redactEntropy(r.tokenRegex.ReplaceAllString(frag, "[REDACTED]"))
}

func (r *Redactor) redactRaw(data []byte) []byte {
	return []byte(r.redactString(string(data)))
}

// looksLikeHighEntropySecret uses Shannon entropy across hex and base64/base64url/base62 strings.
func (r *Redactor) looksLikeHighEntropySecret(s string) bool {
	if len(s) < 32 {
		return false
	}
	h := shannonEntropy(s)
	if r.hexOnlyRegex.MatchString(s) {
		return h >= 3.2
	}
	hasDigit := false
	hasB64Special := false
	for _, c := range s {
		if c >= '0' && c <= '9' {
			hasDigit = true
		} else if c == '+' || c == '/' || c == '=' {
			hasB64Special = true
		}
	}
	if h >= 4.0 && (hasDigit || hasB64Special) {
		return true
	}
	return h >= 4.35
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}
