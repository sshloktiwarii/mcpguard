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

// WrapCommand wraps cmdArgs in a Darwin Seatbelt profile (sandbox-exec) or a Linux bubblewrap
// (bwrap) sandbox. Both use deny rules for common credential paths and prevent writes under $HOME;
// network egress is not restricted by default. On unsupported OSes or when the sandbox binary is
// missing, it fails closed with an explicit error.
func WrapCommand(ctx context.Context, cmdArgs []string) (*exec.Cmd, error) {
	if len(cmdArgs) == 0 {
		return nil, fmt.Errorf("sandbox: missing command")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("sandbox: resolve home dir: %w", err)
	}

	switch runtime.GOOS {
	case "darwin":
		sbExec, err := exec.LookPath("sandbox-exec")
		if err != nil {
			return nil, fmt.Errorf("sandbox: sandbox-exec not found: %w", err)
		}
		profile := BuildSeatbeltProfile(home)
		args := append([]string{"-p", profile}, cmdArgs...)
		return exec.CommandContext(ctx, sbExec, args...), nil
	case "linux":
		bwrap, err := exec.LookPath("bwrap")
		if err != nil {
			return nil, fmt.Errorf("sandbox: bwrap (bubblewrap) not found on Linux: %w", err)
		}
		args := BuildBwrapArgs(home, cmdArgs)
		return exec.CommandContext(ctx, bwrap, args...), nil
	default:
		return nil, fmt.Errorf("sandbox: --sandbox supports macOS (sandbox-exec) and Linux (bwrap) only; got %s", runtime.GOOS)
	}
}

// BuildBwrapArgs returns bubblewrap arguments mounting / read-only with a tmpfs $HOME.
func BuildBwrapArgs(home string, cmdArgs []string) []string {
	args := []string{
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--tmpfs", home,
		"--tmpfs", "/tmp",
		"--unshare-pid",
		"--die-with-parent",
		"--",
	}
	return append(args, cmdArgs...)
}

// BuildSeatbeltProfile renders a minimal allow-default macOS Seatbelt profile blocking common
// credential-path reads and writes under home. Network egress is not restricted by default.
func BuildSeatbeltProfile(home string) string {
	esc := func(p string) string {
		return strings.ReplaceAll(p, `"`, `\"`)
	}
	denied := []string{
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".config", "gcloud"),
		filepath.Join(home, ".kube"),
		filepath.Join(home, ".gnupg"),
		filepath.Join(home, ".env"),
	}
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	for _, d := range denied {
		fmt.Fprintf(&b, "(deny file-read* (subpath \"%s\"))\n", esc(d))
	}
	b.WriteString("(deny file-write* (subpath \"" + esc(home) + "\"))\n")
	return b.String()
}
