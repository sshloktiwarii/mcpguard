package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

const backupSuffix = ".mcpguard.bak"

// defaultMCPConfigPaths returns common Claude Desktop, Cursor, and VS Code MCP config locations.
func defaultMCPConfigPaths() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	return []string{
		filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, ".cursor", "mcp.json"),
		filepath.Join(home, ".vscode", "mcp.json"),
		filepath.Join(home, ".config", "Code", "User", "mcp.json"),
		filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"),
	}
}

func runInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	configPath := fs.String("config", "", "Path to MCP client JSON config (auto-detects existing configs if omitted)")
	binPath := fs.String("bin", "", "Absolute path to mcpguard binary (defaults to current executable)")
	doLock := fs.Bool("lock", false, "Also pin each newly wrapped server into mcp.lock")
	undo := fs.Bool("undo", false, "Restore config from its .mcpguard.bak backup")
	dryRun := fs.Bool("dry-run", false, "Preview changes without writing files")

	if err := fs.Parse(args); err != nil {
		return ExitConfigOrTransportError
	}

	var targets []string
	if *configPath != "" {
		targets = []string{*configPath}
	} else {
		for _, p := range defaultMCPConfigPaths() {
			if _, err := os.Stat(p); err == nil {
				targets = append(targets, p)
			}
		}
		if len(targets) == 0 {
			fmt.Fprintln(os.Stderr, "init: no MCP client config found; pass --config <path>")
			return ExitConfigOrTransportError
		}
	}

	exe := *binPath
	if exe == "" {
		resolved, err := os.Executable()
		if err != nil {
			exe = "mcpguard"
		} else {
			exe = resolved
		}
	}

	for _, path := range targets {
		if *undo {
			if err := restoreMCPConfig(path, *dryRun); err != nil {
				fmt.Fprintf(os.Stderr, "init --undo %s: %v\n", path, err)
				return ExitConfigOrTransportError
			}
			continue
		}
		n, err := patchMCPConfig(path, exe, *doLock, *dryRun)
		if err != nil {
			fmt.Fprintf(os.Stderr, "init %s: %v\n", path, err)
			return ExitConfigOrTransportError
		}
		if *dryRun {
			fmt.Printf("[dry-run] %s: would wrap %d server(s) with %s\n", path, n, exe)
		} else {
			fmt.Printf("%s: wrapped %d server(s) with %s (backup: %s%s)\n", path, n, exe, path, backupSuffix)
		}
	}
	return ExitOK
}

// patchMCPConfig wraps un-wrapped stdio entries in mcpServers (or VS Code "servers") with mcpguardPath wrap --.
func patchMCPConfig(path, mcpguardPath string, doLock, dryRun bool) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var root map[string]interface{}
	if err := json.Unmarshal(raw, &root); err != nil {
		return 0, fmt.Errorf("parse JSON: %w", err)
	}

	sectionKey := "mcpServers"
	servers, ok := root[sectionKey].(map[string]interface{})
	if !ok {
		sectionKey = "servers"
		servers, ok = root[sectionKey].(map[string]interface{})
	}
	if !ok {
		return 0, errors.New("config has no mcpServers or servers object")
	}

	wrapped := 0
	for name, entry := range servers {
		srv, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}
		cmd, ok := srv["command"].(string)
		if !ok || cmd == "" || cmd == "mcpguard" || filepath.Base(cmd) == "mcpguard" {
			continue
		}
		origArgs := toStringSlice(srv["args"])
		newArgs := make([]string, 0, len(origArgs)+3)
		newArgs = append(newArgs, "wrap", "--", cmd)
		newArgs = append(newArgs, origArgs...)

		srv["command"] = mcpguardPath
		srv["args"] = newArgs
		wrapped++

		if doLock && !dryRun {
			lockArgs := append([]string{"lock", "--"}, cmd)
			lockArgs = append(lockArgs, origArgs...)
			if code := runLock(lockArgs[1:]); code != ExitOK {
				return wrapped, fmt.Errorf("lock server %q exited with code %d", name, code)
			}
		}
	}

	if dryRun || wrapped == 0 {
		return wrapped, nil
	}

	if err := os.WriteFile(path+backupSuffix, raw, 0600); err != nil {
		return 0, fmt.Errorf("write backup: %w", err)
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		return 0, err
	}

	return wrapped, writeAtomic(path, buf.Bytes(), 0600)
}

func restoreMCPConfig(path string, dryRun bool) error {
	bak := path + backupSuffix
	raw, err := os.ReadFile(bak)
	if err != nil {
		return fmt.Errorf("read backup %s: %w", bak, err)
	}
	if dryRun {
		fmt.Printf("[dry-run] would restore %s from %s\n", path, bak)
		return nil
	}
	if err := writeAtomic(path, raw, 0600); err != nil {
		return err
	}
	fmt.Printf("restored %s from %s\n", path, bak)
	return nil
}

func toStringSlice(v interface{}) []string {
	arr, ok := v.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".mcpguard.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
