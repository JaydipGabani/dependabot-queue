package github

import (
	"crypto/sha1" // GitHub's Git blob object IDs are SHA-1.
	"encoding/base64"
	"encoding/hex"
	"path"
	"strconv"
	"strings"

	"github.com/JaydipGabani/dependabot-queue/internal/policy"
)

const maxDockerBytes = 256 << 10

func manifest(repo, name string) bool {
	if path.Base(name) != "go.mod" && path.Base(name) != "go.sum" {
		return false
	}
	dir, _ := path.Split(name)
	switch repo {
	case "open-policy-agent/gatekeeper", "open-policy-agent/cert-controller":
		return dir == ""
	case "open-policy-agent/frameworks":
		return dir == "constraint/"
	case "open-policy-agent/gatekeeper-library":
		return dir == "scripts/artifacthub/" || dir == "scripts/require-sync/" || dir == "scripts/validate/" || dir == "scripts/website/"
	}
	return false
}

// Limit reads as well as writes. DockerDigest independently decides what
// constitutes an allowed change to the complete base/head contents.
func dockerPath(repo, name string) bool {
	switch repo {
	case "open-policy-agent/gatekeeper":
		return name == "Dockerfile" || name == "gator.Dockerfile" ||
			name == "test/externaldata/dummy-provider/Dockerfile" || name == "test/export/fake-reader/Dockerfile"
	case "open-policy-agent/gatekeeper-library":
		return name == "build/gomplate/Dockerfile"
	}
	return false
}

type entry struct {
	Path, Mode, Type, SHA string
	Size                  *int
}

// Use Git trees, not the Contents API: Contents may dereference a symlink
// and report its target as a file. Only cache immutable objects in this inspect.
type trees struct {
	reader
	bySHA map[string][]entry
}

func (t trees) file(rev, name string) (entry, bool, error) {
	parts := strings.Split(name, "/")
	for i, part := range parts {
		entries, ok := t.bySHA[rev]
		if !ok {
			var tree struct {
				SHA       string
				Truncated *bool
				Tree      []entry
			}
			if _, err := t.get("/git/trees/"+rev, &tree); err != nil {
				return entry{}, false, err
			}
			if tree.SHA != rev || tree.Truncated == nil || *tree.Truncated || tree.Tree == nil {
				return entry{}, false, errInvalid
			}
			entries = tree.Tree
			t.bySHA[rev] = entries
		}
		var e entry
		for _, item := range entries {
			if item.Path == part {
				if e.Path != "" {
					return entry{}, false, errInvalid
				}
				e = item
			}
		}
		if !shaPattern.MatchString(e.SHA) {
			return entry{}, false, nil
		}
		if i == len(parts)-1 {
			return e, e.Mode == "100644" && e.Type == "blob" && e.Size != nil && *e.Size > 0, nil
		}
		if e.Mode != "040000" || e.Type != "tree" {
			return entry{}, false, nil
		}
		rev = e.SHA
	}
	return entry{}, false, nil
}

func (r reader) blob(e entry) (string, error) {
	if e.Size == nil || *e.Size < 1 || *e.Size > maxDockerBytes {
		return "", errInvalid
	}
	var b struct {
		Encoding, SHA, Content string
		Size                   *int
		Truncated              bool
	}
	if _, err := r.get("/git/blobs/"+e.SHA, &b); err != nil {
		return "", err
	}
	if b.Truncated || b.Encoding != "base64" || b.SHA != e.SHA || b.Size == nil || *b.Size != *e.Size ||
		len(b.Content) > 2*maxDockerBytes {
		return "", errInvalid
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(b.Content)
	if err != nil || len(raw) != *b.Size {
		return "", errInvalid
	}
	h := sha1.New()
	h.Write([]byte("blob " + strconv.Itoa(len(raw)) + "\x00"))
	h.Write(raw)
	if hex.EncodeToString(h.Sum(nil)) != e.SHA {
		return "", errInvalid
	}
	return string(raw), nil
}

type changedFile struct {
	Filename, Status, SHA string
	PreviousFilename      string `json:"previous_filename"`
}

func (r reader) safeFiles(p pull, base string, files []changedFile) (bool, error) {
	if p.Files < 1 || p.Files > 16 { // More than the entire per-repo allowlist.
		return false, nil
	}
	if len(files) != p.Files {
		return false, errInvalid
	}
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f.Filename] || f.PreviousFilename != "" || f.Status != "modified" || !shaPattern.MatchString(f.SHA) ||
			(!manifest(r.repo, f.Filename) && !dockerPath(r.repo, f.Filename)) {
			return false, nil
		}
		seen[f.Filename] = true
	}
	t := trees{r, make(map[string][]entry)}
	for _, f := range files {
		before, ok, err := t.file(base, f.Filename)
		if err != nil || !ok {
			return false, err
		}
		after, ok, err := t.file(p.Head.SHA, f.Filename)
		if err != nil || !ok || after.SHA != f.SHA {
			return false, err
		}
		if dockerPath(r.repo, f.Filename) {
			a, err := r.blob(before)
			if err != nil {
				return false, err
			}
			b, err := r.blob(after)
			if err != nil || !policy.DockerDigest(r.repo, f.Filename, a, b) {
				return false, err
			}
		}
	}
	return true, nil
}
