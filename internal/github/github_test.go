package github

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/JaydipGabani/dependabot-queue/internal/queue"
)

func prior() queue.State {
	// Intentionally optimistic: none of these prior decisions authorize a write.
	return queue.State{Number: 7, Head: head, Base: base, CI: "green", RunID: 42, RunAttempt: 2,
		Eligible: true, OwnApproval: true, ReviewDecision: "APPROVED", MergeReady: true}
}

func allowWrite() error { return nil }

func unexpectedReservation(t *testing.T) func() error {
	return func() error {
		t.Error("reserved before detecting a preflight failure")
		return errors.New("unexpected reservation")
	}
}

func TestAnonymous(t *testing.T) {
	f := newFixture()
	c := f.client(t, false, "build", "DCO", "CodeQL")
	s, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || !s.Eligible || s.CI != "green" || s.Head != head || s.Base != base ||
		s.OwnApproval || s.MergeReady || s.ReviewDecision != "" || !strings.Contains(s.Reason, "anonymous") {
		t.Fatalf("anonymous observation: %+v, %v", s, err)
	}
	for _, op := range []func(context.Context, string, queue.State, func() error) error{c.Approve, c.Merge, c.Retry, c.Rebase} {
		if err := op(t.Context(), testRepo, prior(), unexpectedReservation(t)); !errors.Is(err, errReadOnly) {
			t.Fatalf("anonymous mutation: %v", err)
		}
	}
	if f.writes.Load() != 0 || f.reviewerRequests.Load() != 0 {
		t.Fatal("observation attempted a mutation")
	}
}

func TestGuardedOperations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(*fixture)
		op      func(*Client, context.Context, string, queue.State, func() error) error
	}{
		{"approve", (*fixture).needsReview, (*Client).Approve},
		{"merge", func(*fixture) {}, (*Client).Merge},
		{"rebase", (*fixture).diverged, (*Client).Rebase},
		{"retry", (*fixture).runnerOutage, (*Client).Retry},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			tc.prepare(f)
			c := f.client(t, true, "build", "DCO", "CodeQL")
			s, err := c.Inspect(t.Context(), testRepo, 7)
			if err != nil || !s.Eligible || f.writes.Load() != 0 || f.reviewerRequests.Load() != 0 {
				t.Fatalf("observation: %+v, %v", s, err)
			}
			switch tc.name {
			case "approve":
				if s.ReviewDecision != "REVIEW_REQUIRED" || s.MergeReady || s.OwnApproval {
					t.Fatal(s)
				}
			case "merge":
				if s.CI != "green" || !s.MergeReady || !s.OwnApproval || s.ReviewDecision != "APPROVED" {
					t.Fatal(s)
				}
			case "rebase":
				if s.CI == "green" || !s.Behind || s.MergeReady {
					t.Fatal(s)
				}
			case "retry":
				if s.CI != "transient" || s.RunID != 42 || s.RunAttempt != 2 || s.MergeReady {
					t.Fatal(s)
				}
			}
			var events []string
			traceAuth := func(token source) source {
				return func(ctx context.Context) (string, error) {
					events = append(events, "credential")
					return token(ctx)
				}
			}
			c.installation, c.reviewer = traceAuth(c.installation), traceAuth(c.reviewer)
			transport := c.http.Transport
			c.http.Transport = dispatchTransport(func(r *http.Request) (*http.Response, error) {
				event := "dispatch"
				if r.Method == http.MethodGet || r.URL.Path == "/graphql" {
					event = r.Method + " " + r.URL.Path
				}
				events = append(events, event)
				return transport.RoundTrip(r)
			})
			if err := tc.op(c, t.Context(), testRepo, s, func() error {
				events = append(events, "reserve")
				return nil
			}); err != nil {
				t.Fatalf("mutation: %v", err)
			}
			if f.writes.Load() != 1 || (f.reviewerRequests.Load() == 1) != (tc.name == "approve") {
				t.Fatal("incorrect write or reviewer callback count")
			}
			// Only the final HTTP dispatch may follow a single reservation.
			n := len(events)
			if n < 4 || slices.Index(events, "reserve") != n-2 || !slices.Equal(events[n-4:], []string{"POST /graphql", "credential", "reserve", "dispatch"}) {
				t.Fatalf("unexpected dispatch order: %v", events)
			}
			if err := tc.op(c, t.Context(), testRepo, s, nil); !errors.Is(err, errReservation) || len(events) != n {
				t.Fatalf("missing reservation reached the API: %v", err)
			}
			denied := errors.New("journal unavailable")
			err = tc.op(c, t.Context(), testRepo, s, func() error {
				events = append(events, "denied")
				return denied
			})
			if !errors.Is(err, denied) || events[len(events)-1] != "denied" || f.writes.Load() != 1 {
				t.Fatalf("failed reservation did not stop final HTTP: %v, writes=%d", err, f.writes.Load())
			}
		})
	}
}

func TestMutationsDoNotTrustPriorState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fixture)
	}{
		{"closed", func(f *fixture) { f.pr["state"] = "closed" }},
		{"draft", func(f *fixture) { f.pr["draft"] = true }},
		{"missing draft", func(f *fixture) { delete(f.pr, "draft") }},
		{"impersonating login", func(f *fixture) { f.pr["user"].(obj)["id"] = 999 }},
		{"not a bot", func(f *fixture) { f.pr["user"].(obj)["type"] = "User" }},
		{"fork", func(f *fixture) { f.pr["head"].(obj)["repo"] = obj{"id": 7, "full_name": testRepo} }},
		{"nonmaster", func(f *fixture) { f.pr["base"].(obj)["ref"] = "release" }},
		{"not bot ref", func(f *fixture) { f.pr["head"].(obj)["ref"] = "master" }},
		{"human committer", func(f *fixture) { f.commit["committer"].(obj)["id"] = 999 }},
		{"missing verification", func(f *fixture) { delete(f.commit["commit"].(obj), "verification") }},
		{"unsigned", func(f *fixture) { f.commit["commit"].(obj)["verification"].(obj)["verified"] = false }},
		{"human coauthor", func(f *fixture) {
			f.commit["commit"].(obj)["message"] = "bump\n\n  Co-AUTHORED-by: another <another@example.test>"
		}},
		{"wrong parent", func(f *fixture) { f.commit["parents"] = []obj{{"sha": ancestor}} }},
		{"wrong end of chain", func(f *fixture) { f.commit["sha"] = ancestor }},
		{"truncated commits", func(f *fixture) { f.routes["/pulls/7/commits"] = []obj{} }},
		{"workflow file", func(f *fixture) { f.comparison["files"].([]obj)[0]["filename"] = ".github/workflows/test.yaml" }},
		{"vendor", func(f *fixture) { f.comparison["files"].([]obj)[0]["filename"] = "vendor/example/go.mod" }},
		{"unknown module", func(f *fixture) { f.comparison["files"].([]obj)[0]["filename"] = "new/module/go.mod" }},
		{"renamed workflow", func(f *fixture) {
			f.comparison["files"].([]obj)[0]["previous_filename"] = ".github/workflows/test.yaml"
		}},
		{"incomplete files", func(f *fixture) { f.pr["changed_files"] = 2 }},
		{"tip advanced", func(f *fixture) { f.graphRepo["ref"].(obj)["target"] = obj{"oid": ancestor} }},
		{"head moved", func(f *fixture) { f.prDecision["headRefOid"] = ancestor }},
		{"partial GraphQL error", func(f *fixture) {
			f.routes["/graphql"].(obj)["errors"] = []obj{{"message": "private fixture diagnostic"}}
		}},
		{"forbidden", func(f *fixture) { f.routes[compare] = 403 }},
		{"queue only", func(f *fixture) { f.prDecision["isMergeQueueEnabled"] = true }},
		{"unknown queue status", func(f *fixture) { delete(f.prDecision, "isMergeQueueEnabled") }},
		{"queued", func(f *fixture) { f.prDecision["isInMergeQueue"] = true }},
		{"bypass capable installation", func(f *fixture) { f.prDecision["viewerCanMergeAsAdmin"] = true }},
		{"withdrawn", func(f *fixture) { f.opinion["state"] = "DISMISSED" }},
		{"latest review not approval", func(f *fixture) { f.opinion["state"] = "COMMENTED" }},
		{"manual review", func(f *fixture) { f.opinion["body"] = "Approved manually." }},
		{"requested changes", func(f *fixture) { f.prDecision["reviewDecision"] = "CHANGES_REQUESTED" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			tc.change(f)
			c := f.client(t, true, "build")
			for _, op := range []func(context.Context, string, queue.State, func() error) error{c.Merge, c.Approve, c.Rebase, c.Retry} {
				if err := op(t.Context(), testRepo, prior(), unexpectedReservation(t)); err == nil || strings.Contains(err.Error(), "private fixture diagnostic") {
					t.Fatalf("expected redacted denial, got %v", err)
				}
			}
			if f.writes.Load() != 0 || f.reviewerRequests.Load() != 0 {
				t.Fatal("fresh precondition failure did not prevent a write")
			}
		})
	}
}

func TestApproveRechecksGitHubAutoMerge(t *testing.T) {
	for _, missing := range []bool{false, true} {
		f := newFixture()
		f.needsReview()
		f.prDecision["autoMergeRequest"] = nil
		c := f.client(t, true, "build")
		s, err := c.Inspect(t.Context(), testRepo, 7)
		if err != nil || !s.Eligible || s.CI != "green" {
			t.Fatalf("expected a reviewable head: %+v, %v", s, err)
		}
		if missing {
			delete(f.prDecision, "autoMergeRequest")
		} else {
			f.prDecision["autoMergeRequest"] = obj{"enabledAt": "2026-01-01T00:00:00Z"}
		}
		if err := c.Approve(t.Context(), testRepo, s, allowWrite); err == nil || f.writes.Load() != 0 || f.reviewerRequests.Load() != 0 {
			t.Fatalf("review could trigger auto-merge; missing=%v, error=%v", missing, err)
		}
	}
}

func TestMergeRequiresEffectiveApprovalAndCleanState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fixture)
	}{
		{"old head", func(f *fixture) { f.opinion["commit"] = obj{"oid": ancestor} }},
		{"different login", func(f *fixture) { f.opinion["author"] = obj{"login": "someone-else"} }},
		{"unknown decision", func(f *fixture) { f.prDecision["reviewDecision"] = nil }},
		{"required", func(f *fixture) { f.prDecision["reviewDecision"] = "REVIEW_REQUIRED" }},
		{"non clean", func(f *fixture) { f.prDecision["mergeStateStatus"] = "BLOCKED" }},
		{"mergeability unknown", func(f *fixture) { f.pr["mergeable"] = nil }},
		{"graph rollup red", func(f *fixture) { f.rollup["state"] = "ERROR" }},
		{"graph rollup pending", func(f *fixture) { f.rollup["state"] = "EXPECTED" }},
		{"missing latest review", func(f *fixture) { f.prDecision["reviews"] = obj{"nodes": []obj{}, "totalCount": 1} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			tc.change(f)
			c := f.client(t, true, "build")
			if err := c.Merge(t.Context(), testRepo, prior(), unexpectedReservation(t)); err == nil || f.writes.Load() != 0 {
				t.Fatal("merge allowed")
			}
		})
	}
	f := newFixture()
	c := f.client(t, true, "build")
	for _, s := range []queue.State{{Number: 7, Head: ancestor, Base: base}, {Number: 7, Head: head, Base: ancestor}} {
		if err := c.Merge(t.Context(), testRepo, s, unexpectedReservation(t)); err == nil || f.writes.Load() != 0 {
			t.Fatal("allowed changed revision")
		}
	}
}

func TestUnconfiguredRepoCannotRebase(t *testing.T) {
	f := newFixture()
	f.diverged()
	c := f.client(t, true)
	if err := c.Rebase(t.Context(), testRepo, prior(), unexpectedReservation(t)); err == nil || f.writes.Load() != 0 {
		t.Fatal("unconfigured repository allowed a comment write")
	}
}

func TestExistingAutomationReviewIsNotResubmitted(t *testing.T) {
	f := newFixture()
	f.opinion["body"] = "<!-- dependabot-queue:automated-approval:v1 -->"
	c := f.client(t, true, "build")
	s, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || !s.OwnApproval || c.Approve(t.Context(), testRepo, s, unexpectedReservation(t)) == nil || f.writes.Load() != 0 {
		t.Fatalf("existing automated vote: %+v, %v", s, err)
	}
}

func TestStrictMasterPolicyIsAMergeGate(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule any
	}{
		{"no classic rule", nil},
		{"missing strict flag", obj{"requiresStatusChecks": true}},
		{"strict disabled", obj{"requiresStatusChecks": true, "requiresStrictStatusChecks": false}},
		{"checks disabled", obj{"requiresStatusChecks": false, "requiresStrictStatusChecks": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			c := f.client(t, true, "build")
			s, err := c.Inspect(t.Context(), testRepo, 7)
			if err != nil || !s.OwnApproval || !s.MergeReady {
				t.Fatalf("expected approved, strict master: %+v, %v", s, err)
			}
			f.graphRepo["ref"].(obj)["branchProtectionRule"] = tc.rule
			if err := c.Merge(t.Context(), testRepo, s, unexpectedReservation(t)); err == nil || f.writes.Load() != 0 {
				t.Fatal("merge trusted stale master protection")
			}
			// Another reviewer approved, so this PR is CLEAN. Posting our own
			// explicit review must not grant, or require, permission to merge.
			f.prDecision["reviews"] = obj{"totalCount": 0, "nodes": []obj{}}
			s, err = c.Inspect(t.Context(), testRepo, 7)
			if err != nil || s.MergeReady || s.OwnApproval || !s.Eligible || s.CI != "green" {
				t.Fatalf("expected reviewable but not mergeable: %+v, %v", s, err)
			}
			if err := c.Approve(t.Context(), testRepo, s, allowWrite); err != nil || f.writes.Load() != 1 || f.reviewerRequests.Load() != 1 {
				t.Fatalf("review unexpectedly blocked: %v", err)
			}
		})
	}
}

func TestUnavailableStrictRulePreventsMergeButDoesNotEraseCI(t *testing.T) {
	f := newFixture()
	c := f.client(t, true, "build")
	problem := obj{"type": "FORBIDDEN", "path": []string{"repository", "ref", "branchProtectionRule"}}
	f.routes["/graphql"].(obj)["errors"] = []obj{problem}
	s, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || !s.Eligible || s.CI != "green" || s.MergeReady {
		t.Fatalf("unavailable strict rule should disable only merging: %+v, %v", s, err)
	}
	if err := c.Merge(t.Context(), testRepo, s, unexpectedReservation(t)); err == nil {
		t.Fatal("merge without visible strict rule")
	}
	problem["path"] = []string{"repository", "pullRequest", "reviewDecision"}
	if _, err := c.Inspect(t.Context(), testRepo, 7); err == nil {
		t.Fatal("permission denial on review evidence must fail closed")
	}
}

func TestRebaseRechecksMissingExpectedContext(t *testing.T) {
	for _, tc := range []struct {
		name     string
		prepare  func(*fixture)
		expected []string
		rebase   bool
	}{
		{"trusted job absent", func(*fixture) {}, []string{"build", "test"}, true},
		{"expected but not started", func(f *fixture) { f.rollup["state"] = "EXPECTED" }, []string{"build", "test"}, true},
		{"rollup pending", func(f *fixture) { f.rollup["state"] = "PENDING" }, []string{"build", "test"}, false},
		{"mergeability unknown", func(f *fixture) { f.pr["mergeable"] = nil }, []string{"build", "test"}, false},
		{"now green", func(*fixture) {}, []string{"build"}, false},
		{"other job pending", func(f *fixture) { f.check["status"] = "queued" }, []string{"build", "test"}, false},
		{"incomplete check page", func(f *fixture) { f.routes[checks].(obj)["total_count"] = 4 }, []string{"build", "test"}, false},
		{"rollup absent but jobs present", func(f *fixture) {
			f.prDecision["commits"].(obj)["nodes"].([]obj)[0]["commit"].(obj)["statusCheckRollup"] = nil
		}, []string{"build"}, false},
		{"incomplete GraphQL response", func(f *fixture) {
			delete(f.prDecision["commits"].(obj)["nodes"].([]obj)[0]["commit"].(obj), "statusCheckRollup")
		}, []string{"build", "test"}, false},
		{"job present but skipped", func(f *fixture) { f.check["conclusion"] = "skipped" }, []string{"build"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			tc.prepare(f)
			c := f.client(t, true, tc.expected...)
			s := prior()
			s.CI = "missing"
			beforeWrite := allowWrite
			if !tc.rebase {
				beforeWrite = unexpectedReservation(t)
			}
			err := c.Rebase(t.Context(), testRepo, s, beforeWrite)
			if (err == nil) != tc.rebase || (f.writes.Load() == 1) != tc.rebase {
				t.Fatalf("rebase = %v, writes = %d", err, f.writes.Load())
			}
		})
	}
}

func TestFailedCIWinsOverStaleHead(t *testing.T) {
	for _, tc := range []struct {
		name          string
		authenticated bool
		prepare       func(*fixture)
	}{
		{"anonymous behind", false, func(f *fixture) { f.diverged(); f.check["conclusion"] = "timed_out" }},
		{"behind and REST red", true, func(f *fixture) {
			f.diverged()
			f.check["conclusion"], f.rollup["state"] = "timed_out", "PENDING"
		}},
		{"behind with no rollup and REST red", true, func(f *fixture) {
			f.diverged()
			f.check["conclusion"] = "timed_out"
			f.prDecision["commits"].(obj)["nodes"].([]obj)[0]["commit"].(obj)["statusCheckRollup"] = nil
		}},
		{"conflicting and GraphQL red", true, func(f *fixture) {
			f.pr["mergeable"], f.pr["mergeable_state"] = false, "dirty"
			f.prDecision["mergeable"], f.prDecision["mergeStateStatus"] = "CONFLICTING", "DIRTY"
			f.rollup["state"] = "FAILURE"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			tc.prepare(f)
			c := f.client(t, tc.authenticated, "build")
			s, err := c.Inspect(t.Context(), testRepo, 7)
			if err != nil || !s.Eligible || s.CI != "failed" || (!s.Behind && !s.Conflict) {
				t.Fatalf("expected manual intervention: %+v, %v", s, err)
			}
			if err := c.Rebase(t.Context(), testRepo, prior(), unexpectedReservation(t)); err == nil || f.writes.Load() != 0 {
				t.Fatal("tried to rebase despite a genuine CI failure")
			}
		})
	}
}

func TestCIRequiresEveryExpectedProviderAndObservedRollup(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		names      []string
		change     func(*fixture)
	}{
		{"no config", "missing", nil, func(*fixture) {}},
		{"no Actions job", "missing", []string{"DCO", "CodeQL"}, func(*fixture) {}},
		{"one job missing", "missing", []string{"build", "test"}, func(*fixture) {}},
		{"same name legacy status", "missing", []string{"build", "test"}, func(f *fixture) {
			f.routes[statuses] = obj{"sha": head, "state": "success", "total_count": 1, "statuses": []obj{{"context": "test", "state": "success"}}}
		}},
		{"lookalike build", "missing", []string{"build"}, func(f *fixture) { f.check["app"] = obj{"id": 777} }},
		{"lookalike DCO", "missing", []string{"build", "DCO"}, func(f *fixture) { f.routes[checks].(obj)["check_runs"].([]obj)[1]["app"] = obj{"id": 15368} }},
		{"lookalike CodeQL", "missing", []string{"build", "CodeQL"}, func(f *fixture) { f.routes[checks].(obj)["check_runs"].([]obj)[2]["app"] = obj{"id": 15368} }},
		{"skipped required", "failed", []string{"build"}, func(f *fixture) { f.check["conclusion"] = "skipped" }},
		{"pending other", "pending", []string{"build"}, func(f *fixture) { f.routes[checks].(obj)["check_runs"].([]obj)[1]["status"] = "queued" }},
		{"red other", "failed", []string{"build"}, func(f *fixture) { f.routes[checks].(obj)["check_runs"].([]obj)[1]["conclusion"] = "failure" }},
		{"legacy red", "failed", []string{"build"}, func(f *fixture) {
			f.routes[statuses] = obj{"sha": head, "state": "failure", "total_count": 1, "statuses": []obj{{"context": "cla", "state": "failure"}}}
		}},
		{"timed out", "failed", []string{"build"}, func(f *fixture) { f.check["conclusion"] = "timed_out" }},
		{"cancelled", "failed", []string{"build"}, func(f *fixture) {
			f.runnerOutage()
			f.check["conclusion"], f.job["conclusion"], f.job["runner_id"] = "cancelled", "cancelled", 6
		}},
		{"wrong head", "error", []string{"build"}, func(f *fixture) { f.check["head_sha"] = ancestor }},
		{"truncated check page", "error", []string{"build"}, func(f *fixture) { f.routes[checks].(obj)["total_count"] = 4 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			tc.change(f)
			s, err := f.client(t, true, tc.names...).Inspect(t.Context(), testRepo, 7)
			if tc.want == "error" {
				if err == nil || s.Eligible || s.CI == "green" {
					t.Fatalf("expected failed observation, got %+v, %v", s, err)
				}
			} else if err != nil || s.CI != tc.want || s.MergeReady {
				t.Fatalf("want %s, got %+v, %v", tc.want, s, err)
			}
		})
	}
}

func TestRetryRejectsUnprovenInfrastructureFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fixture)
	}{
		{"bad URL", func(f *fixture) { f.check["details_url"] = "https://elsewhere.invalid/actions/runs/42/job/3" }},
		{"old run head", func(f *fixture) { f.routes["/actions/runs/42"].(obj)["head_sha"] = ancestor }},
		{"different repo", func(f *fixture) {
			f.routes["/actions/runs/42"].(obj)["head_repository"] = obj{"id": 99, "full_name": testRepo}
		}},
		{"different suite", func(f *fixture) { f.routes["/actions/runs/42"].(obj)["check_suite_id"] = 123 }},
		{"wrong event", func(f *fixture) { f.routes["/actions/runs/42"].(obj)["event"] = "pull_request_target" }},
		{"assigned runner", func(f *fixture) { f.job["runner_id"] = 5 }},
		{"old job attempt", func(f *fixture) { f.job["run_attempt"] = 1 }},
		{"executed a step", func(f *fixture) { f.job["steps"] = []obj{{"conclusion": "failure"}} }},
		{"unobserved failed sibling", func(f *fixture) {
			f.routes[jobs] = obj{"total_count": 2, "jobs": []obj{f.job, {"id": 9, "run_id": 42, "run_attempt": 2, "head_sha": head, "status": "completed", "conclusion": "failure"}}}
		}},
		{"startup without infrastructure evidence", func(f *fixture) {
			f.routes["/actions/runs/42"].(obj)["conclusion"] = "startup_failure"
			f.routes["/check-runs/3/annotations"] = []obj{{"annotation_level": "failure", "message": "invalid workflow"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			f.runnerOutage()
			tc.change(f)
			c := f.client(t, true, "build")
			s, err := c.Inspect(t.Context(), testRepo, 7)
			if err != nil || s.CI != "failed" || s.RunID != 0 || c.Retry(t.Context(), testRepo, prior(), unexpectedReservation(t)) == nil || f.writes.Load() != 0 {
				t.Fatalf("unproven failure: %+v, %v", s, err)
			}
		})
	}
	f := newFixture()
	f.runnerOutage()
	c := f.client(t, true, "build")
	stale := prior()
	stale.RunAttempt--
	if c.Retry(t.Context(), testRepo, stale, unexpectedReservation(t)) == nil || f.writes.Load() != 0 {
		t.Fatal("retried a later run attempt")
	}
}
