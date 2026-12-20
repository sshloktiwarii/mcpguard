package tokens

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/tiktoken-go/tokenizer"
)

// ToolAudit holds one tool's audit metrics.
type ToolAudit struct {
	Name            string `json:"name"`
	EstimatedTokens int    `json:"estimatedTokens"`
	SHA256          string `json:"sha256,omitempty"`
	Status          string `json:"status"`
}

// AuditReport is the structured output for audit JSON/SARIF formatting.
type AuditReport struct {
	Tokenizer            string      `json:"tokenizer"`
	TotalEstimatedTokens int         `json:"totalEstimatedTokens"`
	ToolCount            int         `json:"toolCount"`
	Tools                []ToolAudit `json:"tools"`
}

// Estimator estimates startup tool-schema token usage using cl100k_base.
type Estimator struct {
	mu           sync.Mutex
	enc          tokenizer.Codec
	toolTokenMap map[string]int
	totalTokens  int
	toolCount    int
}

// NewEstimator creates a new token estimator and returns any tokenizer initialization error.
func NewEstimator() (*Estimator, error) {
	enc, err := tokenizer.Get(tokenizer.Encoding("cl100k_base"))
	if err != nil {
		return nil, fmt.Errorf("init cl100k_base tokenizer: %w", err)
	}
	return &Estimator{
		enc:          enc,
		toolTokenMap: make(map[string]int),
	}, nil
}

// CountBytes returns the estimated cl100k_base token count for raw bytes.
func (e *Estimator) CountBytes(b []byte) (int, error) {
	ids, _, err := e.enc.Encode(string(b))
	if err != nil {
		return 0, err
	}
	return len(ids), nil
}

// ProcessFrame extracts tools from a tools/list response, deduplicating repeated tool names.
func (e *Estimator) ProcessFrame(data []byte) {
	var msg map[string]interface{}
	if err := json.Unmarshal(data, &msg); err != nil {
		return
	}
	result, ok := msg["result"].(map[string]interface{})
	if !ok {
		return
	}
	tools, ok := result["tools"].([]interface{})
	if !ok {
		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	for _, tool := range tools {
		toolMap, ok := tool.(map[string]interface{})
		if !ok {
			continue
		}
		name, ok := toolMap["name"].(string)
		if !ok || name == "" {
			continue
		}
		toolJSON, err := json.Marshal(toolMap)
		if err != nil {
			continue
		}
		toks, _, err := e.enc.Encode(string(toolJSON))
		if err != nil {
			continue
		}
		count := len(toks)
		if prev, exists := e.toolTokenMap[name]; exists {
			e.totalTokens -= prev
		} else {
			e.toolCount++
		}
		e.toolTokenMap[name] = count
		e.totalTokens += count
	}
}

// GetToolTokens returns the estimated token count for name.
func (e *Estimator) GetToolTokens(name string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.toolTokenMap[name]
}

// GetTotalTokens returns the deduplicated total estimated token count.
func (e *Estimator) GetTotalTokens() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.totalTokens
}

// GetToolCount returns the deduplicated number of tools seen.
func (e *Estimator) GetToolCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.toolCount
}

// GetAllToolTokens returns a copy of the per-tool token map.
func (e *Estimator) GetAllToolTokens() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	result := make(map[string]int, len(e.toolTokenMap))
	for k, v := range e.toolTokenMap {
		result[k] = v
	}
	return result
}

// BuildReport produces a sorted AuditReport enriched with optional SHA-256 hashes and lock statuses.
func (e *Estimator) BuildReport(hashes map[string]string, statuses map[string]string) AuditReport {
	e.mu.Lock()
	defer e.mu.Unlock()

	names := make([]string, 0, len(e.toolTokenMap))
	for name := range e.toolTokenMap {
		names = append(names, name)
	}
	sort.Strings(names)

	tools := make([]ToolAudit, 0, len(names))
	for _, name := range names {
		tok := e.toolTokenMap[name]
		status := "OK"
		if tok > 5000 {
			status = "LARGE"
		}
		if s, ok := statuses[name]; ok && s != "" {
			status = s
		}
		tools = append(tools, ToolAudit{
			Name:            name,
			EstimatedTokens: tok,
			SHA256:          hashes[name],
			Status:          status,
		})
	}

	return AuditReport{
		Tokenizer:            "cl100k_base",
		TotalEstimatedTokens: e.totalTokens,
		ToolCount:            e.toolCount,
		Tools:                tools,
	}
}

// FormatTable formats tool estimates without lockfile metadata.
func (e *Estimator) FormatTable() string {
	return e.FormatTableWithLock(nil, nil)
}

// FormatTableWithLock formats a deterministically sorted table with ~, short SHA-256, and lock status.
func (e *Estimator) FormatTableWithLock(hashes map[string]string, statuses map[string]string) string {
	report := e.BuildReport(hashes, statuses)
	if report.ToolCount == 0 {
		return "No tools found"
	}

	nameW := len("TOOL")
	tokW := len("EST. TOKENS (cl100k_base)")
	hashW := len("SHA-256")
	for _, t := range report.Tools {
		if len(t.Name) > nameW {
			nameW = len(t.Name)
		}
		tokStr := "~" + formatNumber(t.EstimatedTokens)
		if len(tokStr) > tokW {
			tokW = len(tokStr)
		}
		sh := shortHash(t.SHA256)
		if len(sh) > hashW {
			hashW = len(sh)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%-*s | %*s | %-*s | %s\n", nameW, "TOOL", tokW, "EST. TOKENS (cl100k_base)", hashW, "SHA-256", "STATUS")
	fmt.Fprintf(&b, "%s-|-%s-|-%s-|-------\n", strings.Repeat("-", nameW), strings.Repeat("-", tokW), strings.Repeat("-", hashW))

	for _, t := range report.Tools {
		tokStr := "~" + formatNumber(t.EstimatedTokens)
		fmt.Fprintf(&b, "%-*s | %*s | %-*s | %s\n", nameW, t.Name, tokW, tokStr, hashW, shortHash(t.SHA256), t.Status)
	}

	fmt.Fprintf(&b, "\nTotal: ~%s tok (est., cl100k_base) across %s tools", formatNumber(report.TotalEstimatedTokens), formatNumber(report.ToolCount))
	return b.String()
}

func shortHash(h string) string {
	if h == "" {
		return "-"
	}
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func formatNumber(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var digits []byte
	for n > 0 {
		digits = append(digits, byte('0'+n%10))
		n /= 10
	}
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	for i := len(digits) - 1; i >= 0; i-- {
		b.WriteByte(digits[i])
		if i > 0 && i%3 == 0 {
			b.WriteByte(',')
		}
	}
	return b.String()
}
