// Package policy contains the file-content checks used before approving a change.
package policy

import (
	"regexp"
	"strings"
)

var fromDigest = regexp.MustCompile(`^(FROM (?:--platform=\$BUILDPLATFORM )?(?:golang:[0-9][a-zA-Z0-9._-]*|gcr\.io/distroless/(?:static|base)-debian[0-9]+(?::[a-zA-Z0-9._-]+)?)@sha256:)([a-f0-9]{64})( AS [A-Za-z][A-Za-z0-9._-]*)?$`)

// DockerDigest compares complete files from the base and head. Truncated API
// patches cannot prove that a second instruction or a new registry wasn't added.
func DockerDigest(repo, path, baseContent, headContent string) bool {
	allowed := false
	switch repo {
	case "open-policy-agent/gatekeeper":
		allowed = path == "Dockerfile" || path == "gator.Dockerfile" ||
			path == "test/externaldata/dummy-provider/Dockerfile" || path == "test/export/fake-reader/Dockerfile"
	case "open-policy-agent/gatekeeper-library":
		allowed = path == "build/gomplate/Dockerfile"
	}
	if !allowed || baseContent == headContent || len(baseContent) > 256<<10 || len(baseContent) != len(headContent) ||
		strings.ContainsAny(baseContent+headContent, "\r\x00") || strings.Contains(baseContent, "<<") ||
		strings.Contains(strings.ToLower(baseContent), "escape=") {
		return false
	}
	before, after := strings.Split(baseContent, "\n"), strings.Split(headContent, "\n")
	if len(before) != len(after) {
		return false
	}
	var continued bool
	for i, line := range before {
		if line != after[i] {
			a, b := fromDigest.FindStringSubmatch(line), fromDigest.FindStringSubmatch(after[i])
			if continued || a == nil || b == nil || a[1] != b[1] || a[3] != b[3] {
				return false
			}
		}
		// Blank lines and comments do not terminate a Docker continuation.
		trim := strings.TrimSpace(line)
		if trim != "" && !strings.HasPrefix(trim, "#") {
			continued = strings.HasSuffix(trim, "\\")
		}
	}
	return true
}
