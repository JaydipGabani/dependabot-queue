package github

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/JaydipGabani/dependabot-queue/internal/queue"
)

type dispatchTransport func(*http.Request) (*http.Response, error)

func (f dispatchTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func openFixtureQueue(t *testing.T, dir string, c *Client, mode string) *queue.Engine {
	t.Helper()
	e, err := queue.Open(dir, c, mode, nil, map[string]map[int]bool{testRepo: {7: true}}, queue.RetryPerPR)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	return e
}

func TestHandOffApprovedHeadToGitHubAutoMerge(t *testing.T) {
	for _, method := range []string{"SQUASH", "MERGE", "REBASE"} {
		t.Run(method, func(t *testing.T) {
			f := newFixture()
			f.needsReview()
			f.routes["/pulls"] = []obj{f.pr}
			f.prDecision["autoMergeRequest"] = obj{"mergeMethod": method}
			c := f.client(t, true, "build")
			c.policy.AllowAutoMergeApproval = true
			dir := filepath.Join(t.TempDir(), "journal")
			e := openFixtureQueue(t, dir, c, "merge")
			if err := e.Pass(t.Context()); err != nil || f.writes.Load() != 1 || f.reviewerRequests.Load() != 1 {
				t.Fatalf("expected one head-bound approval: %v, writes=%d", err, f.writes.Load())
			}
			if err := e.Close(); err != nil {
				t.Fatal(err)
			}
			f.pr["mergeable_state"], f.prDecision["mergeStateStatus"], f.prDecision["reviewDecision"] = "clean", "CLEAN", "APPROVED"
			f.prDecision["reviews"] = obj{"totalCount": 1, "nodes": []obj{f.opinion}}
			if err := openFixtureQueue(t, dir, c, "merge").Pass(t.Context()); err != nil || f.writes.Load() != 1 {
				t.Fatalf("must leave the existing %s auto-merge to GitHub: %v, writes=%d", method, err, f.writes.Load())
			}
			s, err := c.Inspect(t.Context(), testRepo, 7)
			if err != nil || s.AutoMergeMethod != method || !s.OwnApproval || !s.MergeReady {
				t.Fatalf("expected the counted review and the native method: %+v, %v", s, err)
			}
			if err := c.Merge(t.Context(), testRepo, s, unexpectedReservation(t)); err == nil || f.writes.Load() != 1 {
				t.Fatal("adapter tried to take over an existing auto-merge")
			}
		})
	}
}

func TestRetryAfterPreflightCredentialFailure(t *testing.T) {
	f := newFixture()
	f.runnerOutage()
	f.routes["/pulls"] = []obj{f.pr}
	c := f.client(t, true, "build")
	transport, installation := c.http.Transport, c.installation
	var snapshots int
	c.http.Transport = dispatchTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/graphql" {
			snapshots++
		}
		return transport.RoundTrip(req)
	})
	fail := true
	c.installation = func(ctx context.Context) (string, error) {
		// The engine's inspection and the adapter's final preflight both
		// finished. Only the credential for the actual rerun is unavailable.
		if snapshots == 2 && fail {
			fail = false
			return "", errors.New("fixture credential unavailable")
		}
		return installation(ctx)
	}

	dir := filepath.Join(t.TempDir(), "state")
	journal := func() []byte {
		raw, err := os.ReadFile(filepath.Join(dir, "gatekeeper.json"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	e := openFixtureQueue(t, dir, c, "merge")
	before := journal()
	if err := e.Pass(t.Context()); err == nil || fail || f.writes.Load() != 0 {
		t.Fatalf("expected a pre-dispatch credential failure, got %v, writes=%d", err, f.writes.Load())
	}
	if !bytes.Equal(before, journal()) {
		t.Error("preflight consumed a durable retry intent")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := openFixtureQueue(t, dir, c, "merge").Pass(t.Context()); err != nil || f.writes.Load() != 1 {
		t.Fatalf("same run/attempt did not progress after restart: %v, writes=%d", err, f.writes.Load())
	}
}

func TestReservationRechecksMarkerAndSiblingJournal(t *testing.T) {
	for _, file := range []string{".queue-initialized", "frameworks.json"} {
		t.Run(file, func(t *testing.T) {
			f := newFixture()
			f.needsReview()
			f.routes["/pulls"] = []obj{f.pr}
			c := f.client(t, true, "build")
			dir := filepath.Join(t.TempDir(), "state")
			e := openFixtureQueue(t, dir, c, "approve")
			path := filepath.Join(dir, file)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			reviewer := c.reviewer
			c.reviewer = func(ctx context.Context) (string, error) {
				// After all GitHub reads, change even a non-pilot journal
				// without invalidating the checksum inside its JSON envelope.
				if err := os.WriteFile(path, append(raw, ' '), 0600); err != nil {
					t.Error(err)
					return "", err
				}
				return reviewer(ctx)
			}
			if err := e.Pass(t.Context()); err == nil || f.reviewerRequests.Load() != 1 || f.writes.Load() != 0 {
				t.Fatalf("corruption during final authorization: %v, writes=%d", err, f.writes.Load())
			}
			c.reviewer = reviewer
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := e.Pass(t.Context()); err == nil || f.reviewerRequests.Load() != 1 || f.writes.Load() != 0 {
				t.Fatalf("repair cleared the writer's failure latch: %v, writes=%d", err, f.writes.Load())
			}
		})
	}
}
