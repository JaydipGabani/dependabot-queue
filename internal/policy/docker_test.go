package policy

import (
	"strings"
	"testing"
)

func TestDockerDigest(t *testing.T) {
	ref := "FROM --platform=$BUILDPLATFORM golang:1.27@sha256:"
	before, after := ref+strings.Repeat("a", 64)+" AS builder\n", ref+strings.Repeat("b", 64)+" AS builder\n"
	const repo = "open-policy-agent/gatekeeper"
	for _, tt := range []struct {
		name, path, base, head string
		want                   bool
	}{
		{"digest", "Dockerfile", before, after, true},
		{"unlisted path", "build/Dockerfile", before, after, false},
		{"additional instruction", "Dockerfile", before, after + "RUN test\n", false},
		{"other version", "gator.Dockerfile", before, strings.Replace(after, ":1.27", ":1.28", 1), false},
		{"other stage", "Dockerfile", before, strings.Replace(after, "builder", "install", 1), false},
		{"continued instruction", "Dockerfile", "RUN echo \\\n# comment\n" + before, "RUN echo \\\n# comment\n" + after, false},
		{"heredoc", "Dockerfile", "RUN <<EOF\n" + before + "EOF\n", "RUN <<EOF\n" + after + "EOF\n", false},
		{"unchanged", "Dockerfile", before, before, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := DockerDigest(repo, tt.path, tt.base, tt.head); got != tt.want {
				t.Fatalf("allowed = %v, want %v", got, tt.want)
			}
		})
	}
}
