package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"

	"github.com/sshloktiwarii/mcpguard/internal/redact"
	"github.com/sshloktiwarii/mcpguard/internal/sandbox"
	"github.com/sshloktiwarii/mcpguard/internal/transport"
)

type multiBackend struct {
	name   string
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	mu     sync.Mutex
}

func (b *multiBackend) writeLine(line []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, err := b.stdin.Write(line); err != nil {
		return err
	}
	_, err := b.stdin.Write([]byte{'\n'})
	return err
}

func (b *multiBackend) callRPC(req []byte, wantID int) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, err := b.stdin.Write(append(req, '\n')); err != nil {
		return nil, err
	}
	return readStdioResponseForID(b.stdout, wantID)
}

func (b *multiBackend) close() {
	if b.stdin != nil {
		_ = b.stdin.Close()
	}
	if b.cmd != nil && b.cmd.Process != nil {
		_ = b.cmd.Process.Kill()
	}
	if b.cmd != nil {
		_ = b.cmd.Wait()
	}
}

func runMultiWrap(ctx context.Context, cfg *transport.MultiServerConfig, gate *transport.PolicyGate, traceWriter io.Writer, sandboxMode bool, in io.Reader, out io.Writer) int {
	names := cfg.SortedNames()
	backends := make(map[string]*multiBackend, len(names))
	defer func() {
		for _, b := range backends {
			b.close()
		}
	}()

	for _, name := range names {
		sc := cfg.Servers[name]
		args := append([]string{sc.Command}, sc.Args...)
		var cmd *exec.Cmd
		var err error
		if sandboxMode {
			cmd, err = sandbox.WrapCommand(ctx, args)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Sandbox failed for backend %q: %v\n", name, err)
				return ExitConfigOrTransportError
			}
		} else {
			cmd = exec.CommandContext(ctx, args[0], args[1:]...)
		}
		if len(sc.Env) > 0 {
			env := os.Environ()
			for k, v := range sc.Env {
				env = append(env, k+"="+v)
			}
			cmd.Env = env
		}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Backend %q stdin pipe failed: %v\n", name, err)
			return ExitConfigOrTransportError
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Backend %q stdout pipe failed: %v\n", name, err)
			return ExitConfigOrTransportError
		}
		if err := cmd.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "Backend %q start failed: %v\n", name, err)
			return ExitConfigOrTransportError
		}
		backends[name] = &multiBackend{
			name:   name,
			cmd:    cmd,
			stdin:  stdin,
			stdout: bufio.NewReaderSize(stdout, 64*1024),
		}
	}

	redactor := redact.NewRedactor()
	writeOut := func(b []byte) {
		if traceWriter != nil {
			_, _ = fmt.Fprintf(traceWriter, "%s\n", redactor.Redact(b))
		}
		_, _ = fmt.Fprintf(out, "%s\n", b)
	}

	reader := bufio.NewReaderSize(in, 64*1024)
	for {
		line, readErr := transport.ReadLineBounded(reader, transport.DefaultMaxFrameBytes)
		if len(bytes.TrimSpace(line)) > 0 {
			var probe struct {
				ID     interface{}            `json:"id"`
				Method string                 `json:"method"`
				Params map[string]interface{} `json:"params"`
			}
			if err := json.Unmarshal(line, &probe); err == nil {
				switch probe.Method {
				case "initialize":
					var firstResp []byte
					for _, name := range names {
						idNum := jsonIDInt(probe.ID)
						resp, err := backends[name].callRPC(line, idNum)
						if err == nil && len(firstResp) == 0 {
							firstResp = resp
						}
					}
					if len(firstResp) > 0 {
						writeOut(firstResp)
					}
				case "notifications/initialized":
					for _, name := range names {
						_ = backends[name].writeLine(line)
					}
				case "tools/list":
					idNum := jsonIDInt(probe.ID)
					merged := aggregateToolsList(backends, names, probe.ID, idNum)
					_, _, _ = gate.GateFrame(transport.Frame{Data: line, IsClient: true})
					fwd, rej, err := gate.GateFrame(transport.Frame{Data: merged, IsClient: false})
					if err != nil {
						writeOut(multiRPCError(probe.ID, -32000, err.Error()))
					} else if len(rej) > 0 {
						writeOut(rej)
					} else if len(fwd) > 0 {
						writeOut(fwd)
					}
				case "tools/call":
					fwd, rej, err := gate.GateFrame(transport.Frame{Data: line, IsClient: true})
					if err != nil {
						writeOut(multiRPCError(probe.ID, -32000, err.Error()))
						break
					}
					if len(rej) > 0 {
						writeOut(rej)
						break
					}
					var callMsg map[string]interface{}
					if err := json.Unmarshal(fwd, &callMsg); err != nil {
						writeOut(multiRPCError(probe.ID, -32600, "invalid tools/call"))
						break
					}
					params, _ := callMsg["params"].(map[string]interface{})
					nsName, _ := params["name"].(string)
					srvName, toolName, ok := transport.SplitNamespacedTool(nsName)
					if !ok {
						writeOut(multiRPCError(probe.ID, -32602, fmt.Sprintf("invalid namespaced tool %q", nsName)))
						break
					}
					backend, exists := backends[srvName]
					if !exists {
						writeOut(multiRPCError(probe.ID, -32602, fmt.Sprintf("unknown backend %q", srvName)))
						break
					}
					params["name"] = toolName
					rewritten, _ := json.Marshal(callMsg)
					resp, err := backend.callRPC(rewritten, jsonIDInt(callMsg["id"]))
					if err != nil {
						writeOut(multiRPCError(probe.ID, -32603, err.Error()))
						break
					}
					writeOut(resp)
				}
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				return ExitOK
			}
			fmt.Fprintf(os.Stderr, "multi-wrap read error: %v\n", readErr)
			return ExitConfigOrTransportError
		}
	}
}

func jsonIDInt(id interface{}) int {
	if f, ok := id.(float64); ok {
		return int(f)
	}
	return 1
}

func multiRPCError(id interface{}, code int, msg string) []byte {
	b, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]interface{}{"code": code, "message": msg},
	})
	return b
}

func aggregateToolsList(backends map[string]*multiBackend, names []string, id interface{}, idNum int) []byte {
	req, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      idNum,
		"method":  "tools/list",
		"params":  map[string]interface{}{},
	})
	var allTools []map[string]interface{}
	for _, name := range names {
		resp, err := backends[name].callRPC(req, idNum)
		if err != nil {
			continue
		}
		var parsed struct {
			Result struct {
				Tools []map[string]interface{} `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(resp, &parsed); err != nil {
			continue
		}
		for _, t := range parsed.Result.Tools {
			if orig, ok := t["name"].(string); ok && orig != "" {
				t["name"] = transport.NamespaceTool(name, orig)
				allTools = append(allTools, t)
			}
		}
	}
	if allTools == nil {
		allTools = []map[string]interface{}{}
	}
	b, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  map[string]interface{}{"tools": allTools},
	})
	return b
}
