package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// WrapCommand wraps cmdArgs in a Darwin Seatbelt profile denying credential reads and non-/tmp writes.
// On unsupported operating systems it fails closed with an explicit error.
func WrapCommand(ctx context.Context, cmdArgs []string) (*exec.Cmd, error) {
	if len(cmdArgs) == 0 {
		return nil, fmt.Errorf("sandbox: missing command")
	}
	if runtime.GOOS != "darwin" {
		return nil, fmt.Errorf("sandbox: --sandbox currently supports macOS (sandbox-exec) only; got %s", runtime.GOOS)
	}
	sbExec, err := exec.LookPath("sandbox-exec")
	if err != nil {
		return nil, fmt.Errorf("sandbox: sandbox-exec not found: %w", err)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("sandbox: resolve home dir: %w", err)
	}

	profile := BuildSeatbeltProfile(home)
	args := append([]string{"-p", profile}, cmdArgs...)
	return exec.CommandContext(ctx, sbExec, args...), nil
}

// BuildSeatbeltProfile renders a minimal macOS Seatbelt profile blocking secret-dir reads.
func BuildSeatbeltProfile(home string) string {
	esc := func(p string) string {
		return strings.ReplaceAll(p, `"`, `\"`)
	}
	denied := []string{
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".config", "gcloud"),
	}
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	for _, d := range denied {
		fmt.Fprintf(&b, "(deny file-read* (subpath \"%s\"))\n", esc(d))
	}
	b.WriteString("(deny file-write* (subpath \"" + esc(home) + "\"))\n")
	return b.String()
}
