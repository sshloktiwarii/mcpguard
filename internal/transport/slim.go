package transport

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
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
	q := strings.ToLower(strings.TrimSpace(query))
	c.mu.RLock()
	matches := make([]map[string]interface{}, 0)
	for _, t := range c.tools {
		name, _ := t["name"].(string)
		desc, _ := t["description"].(string)
		if q == "" || strings.Contains(strings.ToLower(name), q) || strings.Contains(strings.ToLower(desc), q) {
			matches = append(matches, t)
		}
	}
	c.mu.RUnlock()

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
