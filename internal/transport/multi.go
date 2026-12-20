package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

// ServerConfig describes one stdio MCP backend in a multi-server config file.
type ServerConfig struct {
	Command string            `json:"command"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

// MultiServerConfig maps unique server names to stdio backend configurations.
type MultiServerConfig struct {
	Servers map[string]ServerConfig `json:"mcpServers"`
}

// LoadMultiServerConfig reads a multi-server JSON config and fails closed on duplicate server keys.
func LoadMultiServerConfig(path string) (*MultiServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseMultiServerConfig(data)
}

// ParseMultiServerConfig parses a multi-server JSON config while rejecting duplicate server keys.
func ParseMultiServerConfig(data []byte) (*MultiServerConfig, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid multi-server config JSON: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("multi-server config must be a JSON object")
	}

	cfg := &MultiServerConfig{Servers: make(map[string]ServerConfig)}
	foundServers := false
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := kTok.(string)
		if !ok {
			return nil, errors.New("expected string key in multi-server config")
		}
		if key != "mcpServers" {
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return nil, err
			}
			continue
		}
		if foundServers {
			return nil, errors.New("duplicate \"mcpServers\" key in multi-server config")
		}
		foundServers = true
		openTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if delim, ok := openTok.(json.Delim); !ok || delim != '{' {
			return nil, errors.New("\"mcpServers\" must be a JSON object")
		}
		for dec.More() {
			sTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			name, ok := sTok.(string)
			if !ok || strings.TrimSpace(name) == "" {
				return nil, errors.New("server key must be a non-empty string")
			}
			if _, dup := cfg.Servers[name]; dup {
				return nil, fmt.Errorf("duplicate server key %q in multi-server config", name)
			}
			var sc ServerConfig
			if err := dec.Decode(&sc); err != nil {
				return nil, fmt.Errorf("decode server %q: %w", name, err)
			}
			if strings.TrimSpace(sc.Command) == "" {
				return nil, fmt.Errorf("server %q missing required command", name)
			}
			cfg.Servers[name] = sc
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if len(cfg.Servers) == 0 {
		return nil, errors.New("multi-server config contains no servers")
	}
	return cfg, nil
}

// NamespaceTool returns the collision-free "<server>__<tool>" identifier.
func NamespaceTool(server, tool string) string {
	return server + "__" + tool
}

// SplitNamespacedTool splits "<server>__<tool>" back into its server and tool names.
func SplitNamespacedTool(namespaced string) (server, tool string, ok bool) {
	idx := strings.Index(namespaced, "__")
	if idx <= 0 || idx+2 >= len(namespaced) {
		return "", "", false
	}
	return namespaced[:idx], namespaced[idx+2:], true
}

// SortedNames returns the configured server keys in deterministic order.
func (c *MultiServerConfig) SortedNames() []string {
	names := make([]string, 0, len(c.Servers))
	for k := range c.Servers {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
