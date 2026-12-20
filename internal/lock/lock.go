package lock

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/sergi/go-diff/diffmatchpatch"
	"github.com/sshloktiwarii/mcpguard/internal/redact"
)

// ToolSchema represents all security-relevant fields of an MCP tool definition.
type ToolSchema struct {
	Name         string                 `json:"name"`
	Title        string                 `json:"title,omitempty"`
	Description  string                 `json:"description,omitempty"`
	InputSchema  map[string]interface{} `json:"inputSchema,omitempty"`
	OutputSchema map[string]interface{} `json:"outputSchema,omitempty"`
	Annotations  map[string]interface{} `json:"annotations,omitempty"`
	Meta         map[string]interface{} `json:"_meta,omitempty"`
}

// LockEntry represents a single pinned tool in mcp.lock.
type LockEntry struct {
	Name   string     `json:"name"`
	Hash   string     `json:"hash"`
	Schema ToolSchema `json:"schema"`
}

// LockFile represents the mcp.lock file format.
type LockFile struct {
	Version   string      `json:"version"`
	Server    string      `json:"server,omitempty"`
	Signature string      `json:"signature,omitempty"`
	KeyID     string      `json:"key_id,omitempty"`
	SignedAt  string      `json:"signed_at,omitempty"`
	ExpiresAt string      `json:"expires_at,omitempty"`
	Tools     []LockEntry `json:"tools"`
}

// ToolDiff describes a single added, removed, or mutated tool.
type ToolDiff struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "added", "removed", "modified"
	Diff   string `json:"diff"`
}

// VerifyResult contains structured verification output for text, JSON, and SARIF reporting.
type VerifyResult struct {
	Passed    bool       `json:"passed"`
	LockFile  string     `json:"lockFile"`
	ToolCount int        `json:"toolCount"`
	Diffs     []ToolDiff `json:"diffs"`
	Message   string     `json:"message"`
}

// LockManager manages mcp.lock I/O, canonical hashing, and verification.
type LockManager struct {
	path   string
	server string
}

// NewLockManager creates a new lock manager for path.
func NewLockManager(path string) *LockManager {
	return &LockManager{path: path}
}

// SetServer binds a server identity (redacted URL or command) to mcp.lock operations.
func (m *LockManager) SetServer(server string) {
	m.server = strings.TrimSpace(server)
}

// Path returns the configured lock file path.
func (m *LockManager) Path() string {
	return m.path
}

// DecodeStrictJSON decodes a single JSON value while rejecting duplicate object keys and trailing garbage.
func DecodeStrictJSON(data []byte) (interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	val, err := decodeStrictValue(dec)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("unexpected trailing JSON token %v", tok)
	}
	return val, nil
}

func decodeStrictValue(dec *json.Decoder) (interface{}, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}

	switch delim {
	case '{':
		obj := make(map[string]interface{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, fmt.Errorf("expected string object key, got %T", keyTok)
			}
			if _, exists := obj[key]; exists {
				return nil, fmt.Errorf("duplicate JSON key %q", key)
			}
			val, err := decodeStrictValue(dec)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil

	case '[':
		arr := make([]interface{}, 0)
		for dec.More() {
			val, err := decodeStrictValue(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil

	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

// CanonicalizeJSON implements RFC 8785 (JCS) canonicalization.
func CanonicalizeJSON(v interface{}) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeJCS(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeJCS(buf *bytes.Buffer, v interface{}) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		appendJCSString(buf, val)
		return nil
	case json.Number:
		f, err := val.Float64()
		if err != nil {
			return fmt.Errorf("invalid JSON number %q: %w", val.String(), err)
		}
		return writeJCSNumber(buf, f)
	case float64:
		return writeJCSNumber(buf, val)
	case float32:
		return writeJCSNumber(buf, float64(val))
	case int:
		return writeJCSNumber(buf, float64(val))
	case int64:
		return writeJCSNumber(buf, float64(val))
	case int32:
		return writeJCSNumber(buf, float64(val))
	case uint:
		return writeJCSNumber(buf, float64(val))
	case uint64:
		return writeJCSNumber(buf, float64(val))
	case uint32:
		return writeJCSNumber(buf, float64(val))
	case map[string]interface{}:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUTF16(keys[i], keys[j]) < 0
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			appendJCSString(buf, k)
			buf.WriteByte(':')
			if err := writeJCS(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case []interface{}:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCS(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case []string:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			appendJCSString(buf, item)
		}
		buf.WriteByte(']')
		return nil
	default:
		var tmp bytes.Buffer
		enc := json.NewEncoder(&tmp)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(val); err != nil {
			return err
		}
		decoded, err := DecodeStrictJSON(bytes.TrimSpace(tmp.Bytes()))
		if err != nil {
			return err
		}
		return writeJCS(buf, decoded)
	}
}

// compareUTF16 orders strings by UTF-16 code units as required by RFC 8785 §3.2.3.
func compareUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}

// appendJCSString encodes a JSON string per RFC 8785 §3.2.2.2 without HTML escaping.
func appendJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// writeJCSNumber formats IEEE 754 numbers per RFC 8785 §3.2.2.3 (ECMAScript Number::toString).
func writeJCSNumber(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("non-finite number %v not allowed in JCS", f)
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		buf.WriteString(strconv.FormatFloat(f, 'f', -1, 64))
		return nil
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	// Strip leading zero from exponent (e.g. e-07 -> e-7, e+07 -> e+7).
	if idx := strings.IndexByte(s, 'e'); idx != -1 && idx+3 < len(s) && (s[idx+1] == '+' || s[idx+1] == '-') && s[idx+2] == '0' {
		s = s[:idx+2] + s[idx+3:]
	}
	buf.WriteString(s)
	return nil
}

func toolCanonicalMap(tool ToolSchema) map[string]interface{} {
	m := map[string]interface{}{
		"name":        tool.Name,
		"description": tool.Description,
		"inputSchema": tool.InputSchema,
	}
	if tool.Title != "" {
		m["title"] = tool.Title
	}
	if tool.OutputSchema != nil {
		m["outputSchema"] = tool.OutputSchema
	}
	if tool.Annotations != nil {
		m["annotations"] = tool.Annotations
	}
	if tool.Meta != nil {
		m["_meta"] = tool.Meta
	}
	return m
}

// HashToolSchema computes the SHA-256 hex digest of a tool's RFC 8785 canonical JSON.
func HashToolSchema(tool ToolSchema) (string, error) {
	canonicalBytes, err := CanonicalizeJSON(toolCanonicalMap(tool))
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(canonicalBytes)
	return hex.EncodeToString(hash[:]), nil
}

// ExtractNextCursor returns result.nextCursor from a tools/list response, or "".
func ExtractNextCursor(data []byte) string {
	var msg struct {
		Result struct {
			NextCursor string `json:"nextCursor"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &msg); err != nil {
		return ""
	}
	return msg.Result.NextCursor
}

// ExtractToolsFromResponse extracts and validates tool schemas from a tools/list JSON-RPC response.
func ExtractToolsFromResponse(data []byte) ([]ToolSchema, error) {
	decoded, err := DecodeStrictJSON(data)
	if err != nil {
		return nil, fmt.Errorf("invalid JSON in tools/list response: %w", err)
	}
	msg, ok := decoded.(map[string]interface{})
	if !ok {
		return nil, errors.New("tools/list response must be a JSON object")
	}
	result, ok := msg["result"].(map[string]interface{})
	if !ok {
		return nil, errors.New("no result object in response")
	}
	tools, ok := result["tools"].([]interface{})
	if !ok {
		return nil, errors.New("no tools array in result")
	}

	schemas := make([]ToolSchema, 0, len(tools))
	seen := make(map[string]struct{}, len(tools))

	for i, item := range tools {
		toolMap, ok := item.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("tool entry at index %d is not a JSON object", i)
		}

		name, ok := toolMap["name"].(string)
		if !ok || name == "" {
			return nil, fmt.Errorf("tool entry at index %d missing valid name", i)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("duplicate tool name %q in tools/list", name)
		}
		seen[name] = struct{}{}

		schema := ToolSchema{Name: name}

		if raw, exists := toolMap["title"]; exists && raw != nil {
			s, ok := raw.(string)
			if !ok {
				return nil, fmt.Errorf("tool %q has non-string title", name)
			}
			schema.Title = s
		}
		if raw, exists := toolMap["description"]; exists && raw != nil {
			s, ok := raw.(string)
			if !ok {
				return nil, fmt.Errorf("tool %q has non-string description", name)
			}
			schema.Description = s
		}
		if raw, exists := toolMap["inputSchema"]; exists && raw != nil {
			obj, ok := raw.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("tool %q has non-object inputSchema", name)
			}
			schema.InputSchema = obj
		}
		if raw, exists := toolMap["outputSchema"]; exists && raw != nil {
			obj, ok := raw.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("tool %q has non-object outputSchema", name)
			}
			schema.OutputSchema = obj
		}
		if raw, exists := toolMap["annotations"]; exists && raw != nil {
			obj, ok := raw.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("tool %q has non-object annotations", name)
			}
			schema.Annotations = obj
		}
		if raw, exists := toolMap["_meta"]; exists && raw != nil {
			obj, ok := raw.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("tool %q has non-object _meta", name)
			}
			schema.Meta = obj
		}

		schemas = append(schemas, schema)
	}

	return schemas, nil
}

// LoadLockFile loads mcp.lock; returns os.ErrNotExist if missing so callers decide fail-open vs fail-closed.
func (m *LockManager) LoadLockFile() (*LockFile, error) {
	data, err := os.ReadFile(m.path)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeStrictJSON(data); err != nil {
		return nil, fmt.Errorf("invalid lock file %q: %w", m.path, err)
	}
	var lockFile LockFile
	if err := json.Unmarshal(data, &lockFile); err != nil {
		return nil, fmt.Errorf("parse lock file %q: %w", m.path, err)
	}
	if lockFile.Version == "" {
		lockFile.Version = "1"
	}
	if lockFile.Tools == nil {
		lockFile.Tools = []LockEntry{}
	}
	seen := make(map[string]struct{}, len(lockFile.Tools))
	for _, entry := range lockFile.Tools {
		if entry.Name == "" {
			return nil, fmt.Errorf("lock file %q contains entry with empty tool name", m.path)
		}
		if _, dup := seen[entry.Name]; dup {
			return nil, fmt.Errorf("lock file %q contains duplicate tool %q", m.path, entry.Name)
		}
		seen[entry.Name] = struct{}{}
	}
	return &lockFile, nil
}

// SaveLockFile writes mcp.lock atomically using a temp file, fsync, and rename.
func (m *LockManager) SaveLockFile(lockFile *LockFile) error {
	sort.Slice(lockFile.Tools, func(i, j int) bool {
		return lockFile.Tools[i].Name < lockFile.Tools[j].Name
	})

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(lockFile); err != nil {
		return err
	}

	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mcp.lock.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, m.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func redactToolSchema(s ToolSchema) ToolSchema {
	raw, err := json.Marshal(s)
	if err != nil {
		return s
	}
	redacted := redact.NewRedactor().Redact(raw)
	var out ToolSchema
	if err := json.Unmarshal(redacted, &out); err != nil {
		return s
	}
	return out
}

// Lock creates or replaces mcp.lock from a tools/list response.
func (m *LockManager) Lock(data []byte) (added, modified, removed int, err error) {
	schemas, err := ExtractToolsFromResponse(data)
	if err != nil {
		return 0, 0, 0, err
	}

	lockFile, err := m.LoadLockFile()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return 0, 0, 0, err
		}
		lockFile = &LockFile{Version: "1", Tools: []LockEntry{}}
	}

	existing := make(map[string]LockEntry, len(lockFile.Tools))
	for _, entry := range lockFile.Tools {
		existing[entry.Name] = entry
	}

	newTools := make([]LockEntry, 0, len(schemas))
	for _, schema := range schemas {
		hash, err := HashToolSchema(schema)
		if err != nil {
			return 0, 0, 0, err
		}
		if prev, exists := existing[schema.Name]; exists {
			if prev.Hash != hash {
				modified++
			}
			delete(existing, schema.Name)
		} else {
			added++
		}
		newTools = append(newTools, LockEntry{
			Name:   schema.Name,
			Hash:   hash,
			Schema: redactToolSchema(schema),
		})
	}

	removed = len(existing)
	lockFile.Version = "1"
	if m.server != "" {
		lockFile.Server = m.server
	}
	lockFile.Tools = newTools

	if err := m.SaveLockFile(lockFile); err != nil {
		return 0, 0, 0, err
	}
	return added, modified, removed, nil
}

// LockUpdate updates (or adds) only toolName in an existing mcp.lock.
func (m *LockManager) LockUpdate(data []byte, toolName string) (modified bool, err error) {
	schemas, err := ExtractToolsFromResponse(data)
	if err != nil {
		return false, err
	}
	var target *ToolSchema
	for i := range schemas {
		if schemas[i].Name == toolName {
			target = &schemas[i]
			break
		}
	}
	if target == nil {
		return false, fmt.Errorf("tool %q not found in tools/list response", toolName)
	}

	lockFile, err := m.LoadLockFile()
	if err != nil {
		return false, fmt.Errorf("cannot update %q: %w", toolName, err)
	}

	hash, err := HashToolSchema(*target)
	if err != nil {
		return false, err
	}

	found := false
	for i := range lockFile.Tools {
		if lockFile.Tools[i].Name == toolName {
			modified = lockFile.Tools[i].Hash != hash
			lockFile.Tools[i] = LockEntry{Name: toolName, Hash: hash, Schema: redactToolSchema(*target)}
			found = true
			break
		}
	}
	if !found {
		lockFile.Tools = append(lockFile.Tools, LockEntry{Name: toolName, Hash: hash, Schema: redactToolSchema(*target)})
		modified = true
	}

	if err := m.SaveLockFile(lockFile); err != nil {
		return false, err
	}
	return modified, nil
}

// VerifyDetailed checks a tools/list response against mcp.lock and fails closed if missing or empty.
func (m *LockManager) VerifyDetailed(data []byte) (*VerifyResult, error) {
	schemas, err := ExtractToolsFromResponse(data)
	if err != nil {
		return nil, err
	}

	lockFile, err := m.LoadLockFile()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &VerifyResult{
				Passed:    false,
				LockFile:  m.path,
				ToolCount: len(schemas),
				Message:   fmt.Sprintf("lock file %q not found; run: mcpguard lock -- <cmd>", m.path),
			}, nil
		}
		return nil, err
	}

	if len(lockFile.Tools) == 0 {
		return &VerifyResult{
			Passed:    false,
			LockFile:  m.path,
			ToolCount: len(schemas),
			Message:   fmt.Sprintf("lock file %q has no tool entries; refusing to fail open", m.path),
		}, nil
	}

	if m.server != "" && lockFile.Server != "" && lockFile.Server != m.server {
		return &VerifyResult{
			Passed:    false,
			LockFile:  m.path,
			ToolCount: len(schemas),
			Message:   fmt.Sprintf("server mismatch: lock file is bound to %q, got %q", lockFile.Server, m.server),
		}, nil
	}

	current := make(map[string]ToolSchema, len(schemas))
	for _, s := range schemas {
		current[s.Name] = s
	}

	pinned := make(map[string]LockEntry, len(lockFile.Tools))
	var diffs []ToolDiff

	for _, entry := range lockFile.Tools {
		pinned[entry.Name] = entry
		curr, exists := current[entry.Name]
		if !exists {
			oldPretty := prettyCanonicalJSON(entry.Schema)
			diffs = append(diffs, ToolDiff{
				Name:   entry.Name,
				Status: "removed",
				Diff:   unifiedDiff(entry.Name, oldPretty, ""),
			})
			continue
		}

		hash, err := HashToolSchema(curr)
		if err != nil {
			return nil, err
		}
		if hash != entry.Hash {
			oldPretty := prettyCanonicalJSON(entry.Schema)
			newPretty := prettyCanonicalJSON(curr)
			diffs = append(diffs, ToolDiff{
				Name:   entry.Name,
				Status: "modified",
				Diff:   unifiedDiff(entry.Name, oldPretty, newPretty),
			})
		}
	}

	for name, curr := range current {
		if _, exists := pinned[name]; !exists {
			newPretty := prettyCanonicalJSON(curr)
			diffs = append(diffs, ToolDiff{
				Name:   name,
				Status: "added",
				Diff:   unifiedDiff(name, "", newPretty),
			})
		}
	}

	sort.Slice(diffs, func(i, j int) bool {
		return diffs[i].Name < diffs[j].Name
	})

	res := &VerifyResult{
		Passed:    len(diffs) == 0,
		LockFile:  m.path,
		ToolCount: len(schemas),
		Diffs:     diffs,
	}
	if res.Passed {
		res.Message = "All tools match mcp.lock"
	} else {
		var b strings.Builder
		for i, d := range diffs {
			if i > 0 {
				b.WriteByte('\n')
			}
			fmt.Fprintf(&b, "Tool %q %s:\n%s", d.Name, d.Status, d.Diff)
		}
		res.Message = b.String()
	}
	return res, nil
}

// Verify returns (passed, diffText, err) for a tools/list response against mcp.lock.
func (m *LockManager) Verify(data []byte) (bool, string, error) {
	res, err := m.VerifyDetailed(data)
	if err != nil {
		return false, "", err
	}
	return res.Passed, res.Message, nil
}

func prettyCanonicalJSON(tool ToolSchema) string {
	canon, err := CanonicalizeJSON(toolCanonicalMap(tool))
	if err != nil {
		return ""
	}
	var out bytes.Buffer
	if err := json.Indent(&out, canon, "", "  "); err != nil {
		return string(canon)
	}
	return out.String()
}

// unifiedDiff emits a standard unified diff with 3 lines of context.
func unifiedDiff(toolName, oldText, newText string) string {
	if oldText != "" && !strings.HasSuffix(oldText, "\n") {
		oldText += "\n"
	}
	if newText != "" && !strings.HasSuffix(newText, "\n") {
		newText += "\n"
	}

	dmp := diffmatchpatch.New()
	a, b, lineArray := dmp.DiffLinesToChars(oldText, newText)
	diffs := dmp.DiffMain(a, b, false)
	diffs = dmp.DiffCharsToLines(diffs, lineArray)

	type diffLine struct {
		prefix byte
		text   string
	}
	var lines []diffLine
	oldCount, newCount := 0, 0
	for _, d := range diffs {
		split := strings.Split(d.Text, "\n")
		if len(split) > 0 && split[len(split)-1] == "" {
			split = split[:len(split)-1]
		}
		for _, line := range split {
			switch d.Type {
			case diffmatchpatch.DiffEqual:
				lines = append(lines, diffLine{' ', line})
				oldCount++
				newCount++
			case diffmatchpatch.DiffDelete:
				lines = append(lines, diffLine{'-', line})
				oldCount++
			case diffmatchpatch.DiffInsert:
				lines = append(lines, diffLine{'+', line})
				newCount++
			}
		}
	}

	oldStart := 1
	if oldCount == 0 {
		oldStart = 0
	}
	newStart := 1
	if newCount == 0 {
		newStart = 0
	}

	var buf strings.Builder
	fmt.Fprintf(&buf, "--- a/%s\n+++ b/%s\n@@ -%d,%d +%d,%d @@\n", toolName, toolName, oldStart, oldCount, newStart, newCount)
	for _, l := range lines {
		buf.WriteByte(l.prefix)
		buf.WriteString(l.text)
		buf.WriteByte('\n')
	}
	return strings.TrimSuffix(buf.String(), "\n")
}
