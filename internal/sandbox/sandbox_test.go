package sandbox

import (
	"strings"
	"testing"
)

func TestBuildSeatbeltProfile(t *testing.T) {
	p := BuildSeatbeltProfile("/Users/testuser")
	for _, want := range []string{
		"(version 1)",
		"(deny file-read* (subpath \"/Users/testuser/.ssh\"))",
		"(deny file-read* (subpath \"/Users/testuser/.aws\"))",
		"(deny file-read* (subpath \"/Users/testuser/.config/gcloud\"))",
		"(deny file-write* (subpath \"/Users/testuser\"))",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("expected %q in profile:\n%s", want, p)
		}
	}
}
