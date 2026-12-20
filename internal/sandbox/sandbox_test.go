package sandbox

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestBuildSeatbeltProfile(t *testing.T) {
	p := BuildSeatbeltProfile(`/Users/test"user`)
	for _, want := range []string{
		"(version 1)",
		`(deny file-read* (subpath "/Users/test\"user/.ssh"))`,
		`(deny file-read* (subpath "/Users/test\"user/.aws"))`,
		`(deny file-read* (subpath "/Users/test\"user/.config/gcloud"))`,
		`(deny file-read* (subpath "/Users/test\"user/.kube"))`,
		`(deny file-read* (subpath "/Users/test\"user/.gnupg"))`,
		`(deny file-read* (subpath "/Users/test\"user/.env"))`,
		`(deny file-write* (subpath "/Users/test\"user"))`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("expected %q in profile:\n%s", want, p)
		}
	}
}

func TestBuildBwrapArgs(t *testing.T) {
	args := BuildBwrapArgs("/home/alice", []string{"echo", "hi"})
	joined := strings.Join(args, " ")
	for _, want := range []string{"--ro-bind / /", "--tmpfs /home/alice", "--unshare-pid", "--die-with-parent", "-- echo hi"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected %q in bwrap args: %s", want, joined)
		}
	}
}

func TestWrapCommand_ErrorsAndDarwinExecution(t *testing.T) {
	if _, err := WrapCommand(context.Background(), nil); err == nil {
		t.Fatal("expected error for empty command")
	}
	if runtime.GOOS != "darwin" {
		if runtime.GOOS == "linux" {
			if _, err := exec.LookPath("bwrap"); err != nil {
				if _, werr := WrapCommand(context.Background(), []string{"echo", "hi"}); werr == nil {
					t.Fatal("expected fail-closed error on Linux without bwrap")
				}
				return
			}
			if _, err := WrapCommand(context.Background(), []string{"echo", "hi"}); err != nil {
				t.Fatalf("expected WrapCommand to succeed on Linux with bwrap: %v", err)
			}
			return
		}
		if _, err := WrapCommand(context.Background(), []string{"echo", "hi"}); err == nil {
			t.Fatal("expected fail-closed error on unsupported OS")
		}
		return
	}
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		t.Skip("sandbox-exec not available")
	}
	cmd, err := WrapCommand(context.Background(), []string{"/bin/echo", "sandbox-ok"})
	if err != nil {
		t.Fatalf("WrapCommand: %v", err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "sandbox-ok" {
		t.Fatalf("sandboxed echo failed: out=%q err=%v", string(out), err)
	}
}
