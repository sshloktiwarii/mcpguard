package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sshloktiwarii/mcpguard/internal/lock"
	"github.com/sshloktiwarii/mcpguard/internal/redact"
	"github.com/sshloktiwarii/mcpguard/internal/transport"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
)

// ServerCatalog holds the tools/list response and optional prompts/list and resources/list responses.
type ServerCatalog struct {
	Tools     []byte
	Prompts   []byte
	Resources []byte
}

func fetchToolsList(urlFlag string, headers http.Header, cmdArgs []string) ([]byte, error) {
	cat, err := fetchServerCatalog(urlFlag, headers, cmdArgs)
	if err != nil {
		return nil, err
	}
	return cat.Tools, nil
}

func fetchServerCatalog(urlFlag string, headers http.Header, cmdArgs []string) (*ServerCatalog, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultRPCTimeout)
	defer cancel()

	if urlFlag != "" {
		return fetchServerCatalogHTTP(ctx, urlFlag, headers)
	}
	if len(cmdArgs) == 0 {
		return nil, errors.New("missing command after -- (or use --url)")
	}
	return fetchServerCatalogStdio(ctx, cmdArgs)
}

func rpcListRequestJSON(id int, method, cursor string) []byte {
	params := map[string]interface{}{}
	if cursor != "" {
		params["cursor"] = cursor
	}
	b, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	return b
}

func extractCapabilities(initResp []byte) (hasPrompts, hasResources bool) {
	var msg struct {
		Result struct {
			Capabilities struct {
				Prompts   json.RawMessage `json:"prompts"`
				Resources json.RawMessage `json:"resources"`
			} `json:"capabilities"`
		} `json:"result"`
	}
	if err := json.Unmarshal(initResp, &msg); err != nil {
		return false, false
	}
	p := strings.TrimSpace(string(msg.Result.Capabilities.Prompts))
	r := strings.TrimSpace(string(msg.Result.Capabilities.Resources))
	return p != "" && p != "null", r != "" && r != "null"
}

func isMethodNotFound(err error) bool {
	return err != nil && strings.Contains(err.Error(), "-32601")
}

func mergeResourceResponses(resourcesResp, templatesResp []byte) []byte {
	if len(resourcesResp) == 0 && len(templatesResp) == 0 {
		return nil
	}
	result := map[string]interface{}{}
	if len(resourcesResp) > 0 {
		if decoded, err := lock.DecodeStrictJSON(resourcesResp); err == nil {
			if msg, ok := decoded.(map[string]interface{}); ok {
				if res, ok := msg["result"].(map[string]interface{}); ok {
					if arr, ok := res["resources"]; ok {
						result["resources"] = arr
					}
					if arr, ok := res["resourceTemplates"]; ok {
						result["resourceTemplates"] = arr
					}
				}
			}
		}
	}
	if len(templatesResp) > 0 {
		if decoded, err := lock.DecodeStrictJSON(templatesResp); err == nil {
			if msg, ok := decoded.(map[string]interface{}); ok {
				if res, ok := msg["result"].(map[string]interface{}); ok {
					if arr, ok := res["resourceTemplates"]; ok {
						result["resourceTemplates"] = arr
					}
				}
			}
		}
	}
	if len(result) == 0 {
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"result":  result,
	})
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func initRequestJSON(id int) []byte {
	b, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "initialize",
		"params": map[string]interface{}{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]interface{}{},
			"clientInfo": map[string]string{
				"name":    "mcpguard",
				"version": "1.0.0",
			},
		},
	})
	return b
}

func initializedNotifJSON() []byte {
	return []byte(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`)
}

func toolsListRequestJSON(id int, cursor string) []byte {
	params := map[string]interface{}{}
	if cursor != "" {
		params["cursor"] = cursor
	}
	b, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/list",
		"params":  params,
	})
	return b
}

func mergeToolsPages(pages [][]byte) ([]byte, error) {
	merged := make([]interface{}, 0)
	for _, page := range pages {
		// Decode strictly so duplicate JSON keys are rejected and large numbers keep exact precision.
		decoded, err := lock.DecodeStrictJSON(page)
		if err != nil {
			return nil, fmt.Errorf("parse tools/list page: %w", err)
		}
		msg, ok := decoded.(map[string]interface{})
		if !ok {
			return nil, errors.New("tools/list response must be a JSON object")
		}
		if errObj, hasErr := msg["error"]; hasErr && errObj != nil {
			return nil, fmt.Errorf("server returned JSON-RPC error: %v", errObj)
		}
		res, ok := msg["result"].(map[string]interface{})
		if !ok {
			return nil, errors.New("tools/list response missing result object")
		}
		tools, ok := res["tools"].([]interface{})
		if !ok {
			return nil, errors.New("tools/list response missing tools array")
		}
		merged = append(merged, tools...)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"result": map[string]interface{}{
			"tools": merged,
		},
	}); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func matchResponseID(line []byte, wantID int) (bool, error) {
	var probe struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return false, nil
	}
	if len(probe.ID) == 0 || (len(probe.Result) == 0 && len(probe.Error) == 0) {
		return false, nil
	}
	var gotID int
	if err := json.Unmarshal(probe.ID, &gotID); err != nil || gotID != wantID {
		return false, nil
	}
	if len(probe.Error) > 0 && string(probe.Error) != "null" {
		return true, fmt.Errorf("server returned JSON-RPC error: %s", string(probe.Error))
	}
	return true, nil
}

func readStdioResponseForID(r *bufio.Reader, wantID int) ([]byte, error) {
	for {
		line, err := transport.ReadLineBounded(r, transport.DefaultMaxFrameBytes)
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		matched, rpcErr := matchResponseID(line, wantID)
		if matched {
			if rpcErr != nil {
				return nil, rpcErr
			}
			cp := make([]byte, len(line))
			copy(cp, line)
			return cp, nil
		}
	}
}

func fetchServerCatalogStdio(ctx context.Context, cmdArgs []string) (*ServerCatalog, error) {
	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	redactor := redact.NewRedactor()

	var stderrBuf bytes.Buffer
	stderrLW := transport.NewLockedWriter(&stderrBuf)
	cmd.Stderr = stderrLW

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	reader := bufio.NewReaderSize(stdout, 64*1024)
	sendLine := func(b []byte) error {
		_, wErr := stdin.Write(append(b, '\n'))
		return wErr
	}
	formatErr := func(op string, err error) error {
		// Copy stderr after process exit to avoid racing with cmd.Stderr writes.
		_ = cmd.Wait()
		if stderrBuf.Len() > 0 {
			return fmt.Errorf("%s: %w (stderr: %s)", op, err, strings.TrimSpace(string(redactor.Redact(stderrBuf.Bytes()))))
		}
		return fmt.Errorf("%s: %w", op, err)
	}

	if err := sendLine(initRequestJSON(1)); err != nil {
		return nil, formatErr("send initialize", err)
	}
	initResp, err := readStdioResponseForID(reader, 1)
	if err != nil {
		return nil, formatErr("read initialize response", err)
	}
	hasPrompts, hasResources := extractCapabilities(initResp)
	if err := sendLine(initializedNotifJSON()); err != nil {
		return nil, formatErr("send notifications/initialized", err)
	}

	var pages [][]byte
	seenCursors := make(map[string]struct{})
	cursor := ""
	nextID := 2

	for page := 0; page < maxPaginationPages; page++ {
		if err := sendLine(toolsListRequestJSON(nextID, cursor)); err != nil {
			return nil, formatErr("send tools/list", err)
		}
		resp, err := readStdioResponseForID(reader, nextID)
		if err != nil {
			return nil, formatErr("read tools/list response", err)
		}
		pages = append(pages, resp)

		nextCursor := lock.ExtractNextCursor(resp)
		if nextCursor == "" {
			break
		}
		if _, dup := seenCursors[nextCursor]; dup {
			return nil, fmt.Errorf("tools/list pagination loop detected for cursor %q", nextCursor)
		}
		seenCursors[nextCursor] = struct{}{}
		cursor = nextCursor
		nextID++
		if page == maxPaginationPages-1 {
			return nil, fmt.Errorf("tools/list exceeded max pagination limit (%d pages)", maxPaginationPages)
		}
	}

	toolsData, err := mergeToolsPages(pages)
	if err != nil {
		return nil, err
	}
	cat := &ServerCatalog{Tools: toolsData}

	callOptional := func(method string) []byte {
		id := nextID
		nextID++
		if err := sendLine(rpcListRequestJSON(id, method, "")); err != nil {
			return nil
		}
		resp, err := readStdioResponseForID(reader, id)
		if err != nil {
			if isMethodNotFound(err) {
				return nil
			}
			return nil
		}
		return resp
	}
	nextID++
	if hasPrompts {
		cat.Prompts = callOptional("prompts/list")
	}
	if hasResources {
		resResp := callOptional("resources/list")
		tmplResp := callOptional("resources/templates/list")
		cat.Resources = mergeResourceResponses(resResp, tmplResp)
	}
	return cat, nil
}

func fetchServerCatalogHTTP(ctx context.Context, rawURL string, headers http.Header) (*ServerCatalog, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (expected http or https)", u.Scheme)
	}

	client := &http.Client{
		Timeout:       defaultRPCTimeout,
		CheckRedirect: transport.SameOriginCheckRedirect(u),
	}
	redactor := redact.NewRedactor()
	sessionID := ""

	postRPC := func(payload []byte, wantID int, allowEmpty bool) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		for k, vals := range headers {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		if sessionID != "" && req.Header.Get("Mcp-Session-Id") == "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()

		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			sessionID = sid
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return nil, fmt.Errorf("HTTP %s: %s", resp.Status, redactor.Redact(snippet))
		}
		if allowEmpty && (resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent) {
			return nil, nil
		}

		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "text/event-stream") {
			var found []byte
			var foundErr error
			err := transport.ReadSSEStream(resp.Body, transport.DefaultMaxFrameBytes, func(_, data string) error {
				if allowEmpty {
					return nil
				}
				matched, rpcErr := matchResponseID([]byte(data), wantID)
				if matched {
					if rpcErr != nil {
						foundErr = rpcErr
					} else {
						found = []byte(data)
					}
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
			if foundErr != nil {
				return nil, foundErr
			}
			if allowEmpty {
				return nil, nil
			}
			if len(found) == 0 {
				return nil, fmt.Errorf("SSE response did not contain JSON-RPC id %d", wantID)
			}
			return found, nil
		}

		body, err := transport.ReadBoundedBody(resp.Body, transport.DefaultMaxFrameBytes)
		if err != nil {
			return nil, err
		}
		if allowEmpty {
			return nil, nil
		}
		matched, rpcErr := matchResponseID(body, wantID)
		if rpcErr != nil {
			return nil, rpcErr
		}
		if !matched {
			return nil, fmt.Errorf("HTTP response missing JSON-RPC result for id %d", wantID)
		}
		return body, nil
	}

	initResp, err := postRPC(initRequestJSON(1), 1, false)
	if err != nil {
		return nil, fmt.Errorf("initialize: %w", err)
	}
	hasPrompts, hasResources := extractCapabilities(initResp)
	if _, err := postRPC(initializedNotifJSON(), 0, true); err != nil {
		return nil, fmt.Errorf("notifications/initialized: %w", err)
	}

	var pages [][]byte
	seenCursors := make(map[string]struct{})
	cursor := ""
	nextID := 2

	for page := 0; page < maxPaginationPages; page++ {
		resp, err := postRPC(toolsListRequestJSON(nextID, cursor), nextID, false)
		if err != nil {
			return nil, fmt.Errorf("tools/list: %w", err)
		}
		pages = append(pages, resp)

		nextCursor := lock.ExtractNextCursor(resp)
		if nextCursor == "" {
			break
		}
		if _, dup := seenCursors[nextCursor]; dup {
			return nil, fmt.Errorf("tools/list pagination loop detected for cursor %q", nextCursor)
		}
		seenCursors[nextCursor] = struct{}{}
		cursor = nextCursor
		nextID++
		if page == maxPaginationPages-1 {
			return nil, fmt.Errorf("tools/list exceeded max pagination limit (%d pages)", maxPaginationPages)
		}
	}

	toolsData, err := mergeToolsPages(pages)
	if err != nil {
		return nil, err
	}
	cat := &ServerCatalog{Tools: toolsData}

	callOptional := func(method string) []byte {
		id := nextID
		nextID++
		resp, err := postRPC(rpcListRequestJSON(id, method, ""), id, false)
		if err != nil {
			if isMethodNotFound(err) {
				return nil
			}
			return nil
		}
		return resp
	}
	nextID++
	if hasPrompts {
		cat.Prompts = callOptional("prompts/list")
	}
	if hasResources {
		resResp := callOptional("resources/list")
		tmplResp := callOptional("resources/templates/list")
		cat.Resources = mergeResourceResponses(resResp, tmplResp)
	}
	return cat, nil
}
