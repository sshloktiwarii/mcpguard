package filter

import "regexp"

// destructivePatterns are ported from cipher-sec/scanner.go.
var destructivePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\s+`),
	regexp.MustCompile(`(?i)\bmkfs(\.[a-zA-Z0-9]+)?\s+`),
	regexp.MustCompile(`>\s*/dev/sd[a-z][0-9]?`),
	regexp.MustCompile(`>\s*/dev/nvme[0-9]+n[0-9]+`),
	regexp.MustCompile(`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`),
	regexp.MustCompile(`(?i)\bdd\s+if=/dev/zero`),
	regexp.MustCompile(`(?i)\bchmod\s+(-R\s+)?777\s+/`),
}

// CheckDestructive reports whether data contains a known destructive command pattern.
func CheckDestructive(data []byte) (bool, string) {
	for _, pattern := range destructivePatterns {
		if pattern.Match(data) {
			return true, "destructive command pattern detected: " + pattern.String()
		}
	}
	return false, ""
}
