package filter

import (
	"encoding/json"
	"strings"
)

// IsAllowed reports whether name is allowed by allowlist (an empty allowlist permits everything).
func IsAllowed(name string, allowlist []string) bool {
	if len(allowlist) == 0 {
		return true
	}
	for _, allowed := range allowlist {
		if strings.TrimSpace(allowed) == name {
			return true
		}
	}
	return false
}

// FilterTools removes non-allowlisted tools from a tools/list JSON-RPC response.
func FilterTools(data []byte, allowlist []string) ([]byte, error) {
	if len(allowlist) == 0 {
		return data, nil
	}

	var msg map[string]interface{}
	if err := json.Unmarshal(data, &msg); err != nil {
		return data, err
	}

	result, ok := msg["result"].(map[string]interface{})
	if !ok {
		return data, nil
	}

	tools, ok := result["tools"].([]interface{})
	if !ok {
		return data, nil
	}

	allowSet := make(map[string]struct{}, len(allowlist))
	for _, name := range allowlist {
		name = strings.TrimSpace(name)
		if name != "" {
			allowSet[name] = struct{}{}
		}
	}

	// Non-nil slice ensures 0 matches marshal as "tools":[], never null.
	filtered := make([]interface{}, 0, len(tools))
	for _, tool := range tools {
		toolMap, ok := tool.(map[string]interface{})
		if !ok {
			continue
		}
		name, _ := toolMap["name"].(string)
		if _, ok := allowSet[name]; ok {
			filtered = append(filtered, tool)
		}
	}

	result["tools"] = filtered
	return json.Marshal(msg)
}
