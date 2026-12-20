package transport

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"unicode"
)

// SlimToolsListResponse returns the minimal 2-tool progressive-disclosure catalog (~300 tok).
func SlimToolsListResponse(id interface{}) []byte {
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]interface{}{
			"tools": []map[string]interface{}{
				{
					"name":        "search_tools",
					"description": "Search available upstream MCP tools by keyword and return matching schemas.",
					"inputSchema": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"query": map[string]interface{}{"type": "string", "description": "Substring or keyword to match"},
						},
					},
				},
				{
					"name":        "call_tool",
					"description": "Invoke a discovered upstream MCP tool by exact name and arguments.",
					"inputSchema": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"name":      map[string]interface{}{"type": "string"},
							"arguments": map[string]interface{}{"type": "object"},
						},
						"required": []string{"name"},
					},
				},
			},
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

// slimCatalog stores discovered upstream tool definitions for on-demand search_tools queries.
type slimCatalog struct {
	mu    sync.RWMutex
	tools []map[string]interface{}
}

func (c *slimCatalog) updateFromResponse(data []byte) {
	var msg map[string]interface{}
	if err := json.Unmarshal(data, &msg); err != nil {
		return
	}
	res, ok := msg["result"].(map[string]interface{})
	if !ok {
		return
	}
	rawTools, ok := res["tools"].([]interface{})
	if !ok {
		return
	}
	copied := make([]map[string]interface{}, 0, len(rawTools))
	for _, item := range rawTools {
		if m, ok := item.(map[string]interface{}); ok {
			copied = append(copied, m)
		}
	}
	c.mu.Lock()
	c.tools = copied
	c.mu.Unlock()
}

func (c *slimCatalog) searchResponse(id interface{}, query string) []byte {
	qTokens := tokenizeSlim(query)
	c.mu.RLock()
	tools := make([]map[string]interface{}, len(c.tools))
	copy(tools, c.tools)
	c.mu.RUnlock()

	var matches []map[string]interface{}
	if len(qTokens) == 0 {
		matches = tools
	} else {
		matches = rankToolsBM25(tools, qTokens)
	}
	if matches == nil {
		matches = []map[string]interface{}{}
	}

	textBytes, _ := json.Marshal(matches)
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]interface{}{
			"content": []map[string]string{
				{"type": "text", "text": string(textBytes)},
			},
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

func tokenizeSlim(s string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func toolDocTokens(t map[string]interface{}) []string {
	name, _ := t["name"].(string)
	desc, _ := t["description"].(string)
	// Boost name tokens by repeating them twice.
	nameToks := tokenizeSlim(name)
	doc := make([]string, 0, len(nameToks)*2+16)
	doc = append(doc, nameToks...)
	doc = append(doc, nameToks...)
	doc = append(doc, tokenizeSlim(desc)...)
	if schema, ok := t["inputSchema"].(map[string]interface{}); ok {
		if props, ok := schema["properties"].(map[string]interface{}); ok {
			for param := range props {
				doc = append(doc, tokenizeSlim(param)...)
			}
		}
	}
	return doc
}

func rankToolsBM25(tools []map[string]interface{}, qTokens []string) []map[string]interface{} {
	n := len(tools)
	if n == 0 {
		return nil
	}
	const k1 = 1.2
	const b = 0.75

	docs := make([]map[string]int, n)
	docLens := make([]int, n)
	df := make(map[string]int)
	totalLen := 0
	for i, t := range tools {
		toks := toolDocTokens(t)
		docLens[i] = len(toks)
		totalLen += len(toks)
		tf := make(map[string]int, len(toks))
		for _, tok := range toks {
			tf[tok]++
		}
		docs[i] = tf
		for tok := range tf {
			df[tok]++
		}
	}
	avgDL := float64(totalLen) / float64(n)
	if avgDL == 0 {
		avgDL = 1
	}

	// Deduplicate query terms for scoring.
	seenQ := make(map[string]struct{}, len(qTokens))
	uniqQ := make([]string, 0, len(qTokens))
	for _, qt := range qTokens {
		if _, ok := seenQ[qt]; !ok {
			seenQ[qt] = struct{}{}
			uniqQ = append(uniqQ, qt)
		}
	}

	type scored struct {
		idx   int
		score float64
	}
	var results []scored
	for i := range tools {
		score := 0.0
		dl := float64(docLens[i])
		for _, qt := range uniqQ {
			tf := float64(docs[i][qt])
			if tf == 0 {
				continue
			}
			d := float64(df[qt])
			idf := math.Log(1 + (float64(n)-d+0.5)/(d+0.5))
			score += idf * (tf * (k1 + 1)) / (tf + k1*(1-b+b*(dl/avgDL)))
		}
		if score > 0 {
			results = append(results, scored{idx: i, score: score})
		}
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].score != results[j].score {
			return results[i].score > results[j].score
		}
		return results[i].idx < results[j].idx
	})
	out := make([]map[string]interface{}, len(results))
	for i, r := range results {
		out[i] = tools[r.idx]
	}
	return out
}

func unwrapCallTool(obj map[string]interface{}) ([]byte, bool) {
	params, _ := obj["params"].(map[string]interface{})
	name, _ := params["name"].(string)
	if name != "call_tool" {
		return nil, false
	}
	args, _ := params["arguments"].(map[string]interface{})
	targetName, _ := args["name"].(string)
	if targetName == "" {
		return jsonRPCError(obj["id"], -32602, "call_tool requires arguments.name"), true
	}
	targetArgs, _ := args["arguments"].(map[string]interface{})
	if targetArgs == nil {
		targetArgs = map[string]interface{}{}
	}
	rewritten := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      obj["id"],
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name":      targetName,
			"arguments": targetArgs,
		},
	}
	b, err := json.Marshal(rewritten)
	if err != nil {
		return jsonRPCError(obj["id"], -32603, fmt.Sprintf("marshal call_tool: %v", err)), true
	}
	return b, true
}
