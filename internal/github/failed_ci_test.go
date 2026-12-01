package github

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/JaydipGabani/dependabot-queue/internal/queue"
)

// Project the public attempt-jobs shape, not individual check-run annotations.
// In particular, a cancelled job can have only successful steps (frameworks #804).
func attemptJob(run, attempt, id int, name, conclusion string) obj {
	return obj{"id": id, "name": name, "run_id": run, "run_attempt": attempt, "head_sha": head, "head_branch": ref,
		"status": "completed", "conclusion": conclusion, "runner_id": 88,
		"check_run_url": fmt.Sprintf("https://api.github.com/repos/%s/check-runs/%d", testRepo, id),
		"steps":         []obj{{"name": "Codecov Upload", "status": "completed", "conclusion": "success"}}}
}

func (f *fixture) failedWorkflow(id, suite, attempt int, event, conclusion string, failed ...obj) {
	runPath := fmt.Sprintf("/actions/runs/%d", id)
	repo := f.pr["base"].(obj)["repo"]
	// Embedded workflow-run PR refs have repo.id, name and url, NOT full_name.
	prRef := func(branch, sha string) obj {
		return obj{"ref": branch, "sha": sha, "repo": obj{"id": 154894457, "name": "gatekeeper"}}
	}
	f.routes[runPath] = obj{"id": id, "check_suite_id": suite, "head_sha": head, "head_branch": ref,
		"event": event, "status": "completed", "conclusion": conclusion, "run_attempt": attempt,
		"repository": repo, "head_repository": repo, "created_at": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		"pull_requests": []obj{{"number": 7, "head": prRef(ref, head), "base": prRef("master", base)}}}
	f.routes[fmt.Sprintf("%s/attempts/%d/jobs", runPath, attempt)] = obj{"total_count": len(failed), "jobs": failed}
	list := f.routes[checks].(obj)
	for _, job := range failed {
		list["check_runs"] = append(list["check_runs"].([]obj), obj{"id": job["id"], "name": job["name"], "app": obj{"id": 15368},
			"check_suite": obj{"id": suite}, "head_sha": head, "status": "completed", "conclusion": job["conclusion"],
			"details_url": fmt.Sprintf("https://github.com/%s%s/job/%d", testRepo, runPath, job["id"])})
	}
	list["total_count"] = len(list["check_runs"].([]obj))
	f.rollup["state"] = "FAILURE"
	f.pr["mergeable_state"], f.prDecision["mergeStateStatus"] = "unstable", "UNSTABLE"
}

func retryClient(t *testing.T, f *fixture, names ...string) *Client {
	t.Helper()
	c := f.client(t, true, names...)
	c.policy.RetryFailedCI = true
	return c
}

func TestFailedWorkflowRound(t *testing.T) {
	for _, tc := range []struct {
		name, event, conclusion, secondName string
	}{
		{"frameworks-804", "push", "cancelled", "Unit test"},
		{"gatekeeper-4942", "pull_request", "failure", "[VAP Scope] Build and Test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			first := attemptJob(42, 1, 142, "Unit test", tc.conclusion)
			first["steps"].([]obj)[0]["conclusion"] = tc.conclusion
			f.failedWorkflow(42, 420, 1, "pull_request", tc.conclusion, first)
			f.failedWorkflow(17, 170, 1, tc.event, tc.conclusion, attemptJob(17, 1, 117, tc.secondName, tc.conclusion))
			c := retryClient(t, f, "Unit test", "DCO")
			seen := map[string]int{}
			baseTransport := c.http.Transport
			c.http.Transport = dispatchTransport(func(r *http.Request) (*http.Response, error) {
				seen[r.Method+" "+r.URL.Path]++
				return baseTransport.RoundTrip(r)
			})
			s, err := c.Inspect(t.Context(), testRepo, 7)
			plan := []queue.RunAttempt{{ID: 17, Attempt: 1}, {ID: 42, Attempt: 1}}
			if err != nil || !s.Eligible || s.CI != "retryable" || !slices.Equal(s.FailedRuns, plan) || s.MergeReady || s.RunID != 0 {
				t.Fatalf("want two ordered attempts, got %+v, %v", s, err)
			}
			s.RunID, s.RunAttempt = 17, 1
			// The first reservation freezes the entire plan, not just run 17.
			outdated := s
			outdated.FailedRuns = plan[:1]
			if c.Retry(t.Context(), testRepo, outdated, unexpectedReservation(t)) == nil {
				t.Fatal("reserved a partial round")
			}
			f.rollup["state"] = "PENDING"
			if c.Retry(t.Context(), testRepo, s, unexpectedReservation(t)) == nil {
				t.Fatal("started a round during newly pending CI")
			}
			f.rollup["state"] = "FAILURE"
			if err := c.Retry(t.Context(), testRepo, s, allowWrite); err != nil {
				t.Fatal(err)
			}
			// Rerun accepted: REST can advance before the check listing or GraphQL.
			run := f.routes["/actions/runs/17"].(obj)
			run["run_attempt"], run["status"], run["conclusion"] = 2, "in_progress", nil
			if observed, err := c.Inspect(t.Context(), testRepo, 7); err != nil || observed.CI != "pending" || !slices.Equal(observed.FailedRuns, plan[1:]) {
				t.Fatalf("rollup lag resurrected an attempt: %+v, %v", observed, err)
			}
			pending := f.routes[checks].(obj)["check_runs"].([]obj)[4]
			pending["id"], pending["status"], pending["conclusion"] = 217, "in_progress", nil
			pending["details_url"] = fmt.Sprintf("https://github.com/%s/actions/runs/17/job/217", testRepo)
			for _, rollup := range []string{"FAILURE", "PENDING"} {
				f.rollup["state"] = rollup
				remaining, err := c.Inspect(t.Context(), testRepo, 7)
				if err != nil || remaining.CI != "pending" || !slices.Equal(remaining.FailedRuns, plan[1:]) || remaining.MergeReady {
					t.Fatalf("pending sibling (%s) lost frozen target: %+v, %v", rollup, remaining, err)
				}
				s = remaining
			}
			s.RunID, s.RunAttempt = 42, 1
			if c.Retry(t.Context(), testRepo, s, unexpectedReservation(t)) == nil {
				t.Fatal("pending evidence started a new round")
			}
			s.RetryContinuation = true
			if err := c.Retry(t.Context(), testRepo, s, allowWrite); err != nil {
				t.Fatal(err)
			}
			for _, id := range []int{17, 42} {
				if seen[fmt.Sprintf("POST /repos/%s/actions/runs/%d/rerun-failed-jobs", testRepo, id)] != 1 {
					t.Fatalf("wrong retry dispatch: %v", seen)
				}
			}
			if f.writes.Load() != 2 || f.reviewerRequests.Load() != 0 {
				t.Fatal("expected precisely two installation-authenticated failed-jobs reruns")
			}
			// All jobs now pass; a red or pending GraphQL rollup still blocks green.
			for _, check := range f.routes[checks].(obj)["check_runs"].([]obj) {
				check["status"], check["conclusion"] = "completed", "success"
			}
			f.pr["mergeable_state"], f.prDecision["mergeStateStatus"] = "clean", "CLEAN"
			for _, rollup := range []string{"FAILURE", "PENDING", "SUCCESS"} {
				f.rollup["state"] = rollup
				now, err := c.Inspect(t.Context(), testRepo, 7)
				if err != nil || (now.CI == "green") != (rollup == "SUCCESS") || len(now.FailedRuns) != 0 {
					t.Fatalf("reconvergence (%s): %+v, %v", rollup, now, err)
				}
			}
		})
	}
}

func TestFailedWorkflowDeduplicatesAndBindsAttempt(t *testing.T) {
	f := newFixture()
	first, second := attemptJob(42, 2, 31, "Unit test", "failure"), attemptJob(42, 2, 32, "Coverage", "timed_out")
	f.failedWorkflow(42, 4, 2, "pull_request", "failure", first, second)
	f.routes[jobs] = obj{"total_count": 3, "jobs": []obj{second, attemptJob(42, 2, 33, "Untouched", "success"), first}}
	c := retryClient(t, f, "build", "Coverage")
	s, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || s.CI != "retryable" || !slices.Equal(s.FailedRuns, []queue.RunAttempt{{ID: 42, Attempt: 2}}) {
		t.Fatalf("jobs from the same run were not grouped: %+v, %v", s, err)
	}
	for _, target := range []queue.RunAttempt{{ID: 17, Attempt: 2}, {ID: 42, Attempt: 1}, {ID: 42, Attempt: 3}} {
		s.RunID, s.RunAttempt = target.ID, target.Attempt
		s.FailedRuns = []queue.RunAttempt{target} // Caller-supplied evidence isn't authority.
		if c.Retry(t.Context(), testRepo, s, unexpectedReservation(t)) == nil {
			t.Errorf("accepted absent target %+v", target)
		}
	}
	s.RunID, s.RunAttempt = 42, 2
	run := f.routes["/actions/runs/42"].(obj)
	run["run_attempt"] = 3
	newer := maps.Clone(first)
	newer["run_attempt"], newer["id"] = 3, 34
	f.routes["/actions/runs/42/attempts/3/jobs"] = obj{"total_count": 1, "jobs": []obj{newer}}
	if fresh, err := c.Inspect(t.Context(), testRepo, 7); err != nil || len(fresh.FailedRuns) != 0 || fresh.CI != "pending" {
		t.Fatalf("stale checks on newer run: %+v, %v", fresh, err)
	}
	if c.Retry(t.Context(), testRepo, s, unexpectedReservation(t)) == nil || f.writes.Load() != 0 {
		t.Fatal("retried a newer attempt")
	}
}

type failureFixture struct {
	*fixture
	run, job, visible, link obj
}

func currentFailure(conclusion string) failureFixture {
	f := newFixture()
	job := attemptJob(42, 2, 31, "Unit test", conclusion)
	f.failedWorkflow(42, 4, 2, "pull_request", conclusion, job)
	run := f.routes["/actions/runs/42"].(obj)
	return failureFixture{f, run, job, f.routes[checks].(obj)["check_runs"].([]obj)[3], run["pull_requests"].([]obj)[0]}
}

func TestFailedWorkflowRefusesWholeRound(t *testing.T) {
	tests := map[string]func(failureFixture){
		"wrong run id":         func(f failureFixture) { f.run["id"] = 99 },
		"wrong run head":       func(f failureFixture) { f.run["head_sha"] = ancestor },
		"wrong run branch":     func(f failureFixture) { f.run["head_branch"] = "master" },
		"wrong run repository": func(f failureFixture) { f.run["repository"] = obj{"id": 99, "full_name": testRepo} },
		"fork head repository": func(f failureFixture) { f.run["head_repository"] = obj{"id": 154894457, "full_name": "other/repo"} },
		"absent run attempt":   func(f failureFixture) { delete(f.run, "run_attempt") },
		"mismatched suite":     func(f failureFixture) { f.visible["check_suite"] = obj{"id": 999} },
		"foreign details url":  func(f failureFixture) { f.visible["details_url"] = "https://example.test/actions/runs/42/job/31" },
		"another job's url": func(f failureFixture) {
			f.visible["details_url"] = fmt.Sprintf("https://github.com/%s/actions/runs/42/job/99", testRepo)
		},
		"wrong job source": func(f failureFixture) {
			f.job["check_run_url"] = fmt.Sprintf("https://api.github.com/repos/%s/check-runs/99", testRepo)
		},
		"wrong job head":        func(f failureFixture) { f.job["head_sha"] = ancestor },
		"wrong job branch":      func(f failureFixture) { f.job["head_branch"] = "master" },
		"another run's job":     func(f failureFixture) { f.job["run_id"] = 17 },
		"mismatched job name":   func(f failureFixture) { f.job["name"] = "Different job" },
		"mismatched conclusion": func(f failureFixture) { f.job["conclusion"] = "success" },
		"unknown job attempt":   func(f failureFixture) { delete(f.job, "run_attempt") },
		"another PR":            func(f failureFixture) { f.link["number"] = 8 },
		"no PR link":            func(f failureFixture) { f.run["pull_requests"] = []obj{} },
		"ambiguous PR links":    func(f failureFixture) { f.run["pull_requests"] = []obj{f.link, f.link} },
		"old base revision":     func(f failureFixture) { f.link["base"].(obj)["sha"] = ancestor },
		"wrong base branch":     func(f failureFixture) { f.link["base"].(obj)["ref"] = "release" },
		"foreign base repo":     func(f failureFixture) { f.link["base"].(obj)["repo"] = obj{"id": 42} },
		"old linked head":       func(f failureFixture) { f.link["head"].(obj)["sha"] = ancestor },
		"wrong linked branch":   func(f failureFixture) { f.link["head"].(obj)["ref"] = "other" },
		"missing provider":      func(f failureFixture) { f.check["name"] = "unrelated" },
		"spoofed provider":      func(f failureFixture) { f.check["app"] = obj{"id": 777} },
		"spoofed required job":  func(f failureFixture) { f.check["details_url"] = "https://example.test/green" },
		"failed external check": func(f failureFixture) { f.visible["app"] = obj{"id": 57789} },
		"external status red": func(f failureFixture) {
			f.routes[statuses] = obj{"sha": head, "state": "failure", "total_count": 1, "statuses": []obj{{"context": "EasyCLA", "state": "failure"}}}
		},
		"external status pending": func(f failureFixture) {
			f.routes[statuses] = obj{"sha": head, "state": "pending", "total_count": 1, "statuses": []obj{{"context": "EasyCLA", "state": "pending"}}}
		},
		"approval required":          func(f failureFixture) { f.run["conclusion"] = "action_required" },
		"action required check":      func(f failureFixture) { f.visible["conclusion"] = "action_required" },
		"startup on assigned runner": func(f failureFixture) { f.run["conclusion"] = "startup_failure" },
		"no evidence of execution":   func(f failureFixture) { f.job["steps"] = []obj{} },
		"no runner reported":         func(f failureFixture) { delete(f.job, "runner_id") },
		"unassigned invalid workflow": func(f failureFixture) {
			f.job["runner_id"], f.job["steps"] = 0, []obj{}
			f.routes["/check-runs/31/annotations"] = []obj{{"annotation_level": "failure", "message": "invalid workflow"}}
		},
		"expired original run": func(f failureFixture) {
			f.run["created_at"] = time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
		},
		"unknown run age": func(f failureFixture) { delete(f.run, "created_at") },
		"unlisted failed job": func(f failureFixture) {
			f.routes[jobs] = obj{"total_count": 2, "jobs": []obj{f.job, attemptJob(42, 2, 55, "Other", "failure")}}
		},
		"two checks claiming different suites for one run": func(f failureFixture) {
			c := maps.Clone(f.visible)
			c["id"], c["check_suite"], c["details_url"] = 99, obj{"id": 10}, fmt.Sprintf("https://github.com/%s/actions/runs/42/job/99", testRepo)
			list := f.routes[checks].(obj)
			list["check_runs"] = append(list["check_runs"].([]obj), c)
			list["total_count"] = len(list["check_runs"].([]obj))
		},
		"behind": func(f failureFixture) { f.diverged() },
		"conflicting": func(f failureFixture) {
			f.prDecision["mergeable"], f.prDecision["mergeStateStatus"] = "CONFLICTING", "DIRTY"
		},
		"unknown merge state": func(f failureFixture) { f.prDecision["mergeStateStatus"] = "UNKNOWN" },
		"unknown mergeable":   func(f failureFixture) { f.pr["mergeable"] = nil },
		"graph error":         func(f failureFixture) { f.rollup["state"] = "ERROR" },
		"graph success":       func(f failureFixture) { f.rollup["state"] = "SUCCESS" },
		"graph null": func(f failureFixture) {
			f.prDecision["commits"].(obj)["nodes"].([]obj)[0]["commit"].(obj)["statusCheckRollup"] = nil
		},
		"changes requested": func(f failureFixture) { f.prDecision["reviewDecision"] = "CHANGES_REQUESTED" },
	}
	for _, event := range []string{"pull_request_target", "workflow_run", "workflow_dispatch", "merge_group", ""} {
		tests["event "+event] = func(f failureFixture) { f.run["event"] = event }
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			f := currentFailure("failure")
			// A second, fully proven failure must not leak a partial plan when
			// anything about the first run, required contexts or PR is unsafe.
			f.failedWorkflow(17, 170, 1, "push", "failure", attemptJob(17, 1, 117, "Other", "failure"))
			c := retryClient(t, f.fixture, "build", "Unit test", "DCO")
			target, err := c.Inspect(t.Context(), testRepo, 7)
			if err != nil || len(target.FailedRuns) != 2 || target.CI != "retryable" {
				t.Fatalf("missing initial proof: %+v, %v", target, err)
			}
			change(f)
			s, err := c.Inspect(t.Context(), testRepo, 7)
			if err != nil || len(s.FailedRuns) != 0 || s.CI == "retryable" || s.CI == "green" || s.MergeReady {
				t.Fatalf("unsafe workflow evidence: %+v, %v", s, err)
			}
			target.RunID, target.RunAttempt = 17, 1
			if err := c.Retry(t.Context(), testRepo, target, unexpectedReservation(t)); !errors.Is(err, errPolicy) || f.writes.Load() != 0 {
				t.Fatalf("unsafe input authorized dispatch: %v, %d writes", err, f.writes.Load())
			}
		})
	}
}

func TestFailedWorkflowOptInAndFallback(t *testing.T) {
	for _, tc := range []struct {
		name, conclusion string
		change           func(failureFixture)
	}{
		{"timed out", "timed_out", func(failureFixture) {}},
		{"cancelled in queue", "cancelled", func(f failureFixture) {
			f.job["runner_id"], f.job["steps"] = 0, []obj{}
			f.routes["/check-runs/31/annotations"] = []obj{}
		}},
		{"cancelled before first step", "cancelled", func(f failureFixture) { f.job["steps"] = []obj{} }},
		{"push before PR creation", "failure", func(f failureFixture) { f.run["event"], f.run["pull_requests"] = "push", []obj{} }},
		{"hosted runner unavailable", "startup_failure", func(f failureFixture) {
			f.job["runner_id"], f.job["steps"] = 0, []obj{}
			f.routes["/check-runs/31/annotations"] = []obj{{"annotation_level": "failure", "message": "The job was not acquired by Runner of type hosted even after multiple attempts."}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := currentFailure(tc.conclusion)
			tc.change(f)
			c := f.client(t, true, "build", "Unit test")
			old, err := c.Inspect(t.Context(), testRepo, 7)
			want := "failed"
			if tc.conclusion == "startup_failure" {
				want = "transient"
			}
			if err != nil || old.CI != want || len(old.FailedRuns) != 0 {
				t.Fatalf("unexpected default-mode behavior: %+v, %v", old, err)
			}
			c.policy.RetryFailedCI = true
			s, err := c.Inspect(t.Context(), testRepo, 7)
			if err != nil || s.CI != "retryable" || !slices.Equal(s.FailedRuns, []queue.RunAttempt{{ID: 42, Attempt: 2}}) {
				t.Fatalf("trusted failure: %+v, %v", s, err)
			}
		})
	}
}

func TestFailedWorkflowBounds(t *testing.T) {
	for _, n := range []int{queue.MaxRetryRuns - 1, queue.MaxRetryRuns, queue.MaxRetryRuns + 1} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			f := newFixture()
			for i := n; i > 0; i-- {
				f.failedWorkflow(i+100, i+200, 1, "pull_request", "failure", attemptJob(i+100, 1, i+300, "Unit test", "failure"))
			}
			c := retryClient(t, f, "build", "Unit test")
			proofReads := countProofReads(c)
			s, err := c.Inspect(t.Context(), testRepo, 7)
			if err != nil {
				t.Fatal(err)
			}
			if n > queue.MaxRetryRuns {
				if len(s.FailedRuns) != 0 || s.CI != "failed" || *proofReads != 0 {
					t.Fatalf("unbounded/partial plan: %+v, %d proof reads", s, *proofReads)
				}
			} else if s.CI != "retryable" || len(s.FailedRuns) != n || *proofReads != 2*n ||
				s.FailedRuns[0].ID != 101 || s.FailedRuns[n-1].ID != int64(100+n) {
				t.Fatalf("wrong plan or duplicate reads: %+v, %d proof reads", s, *proofReads)
			}
		})
	}
	t.Run("bound across annotations and jobs", func(t *testing.T) {
		f := newFixture()
		for i := 1; i <= queue.MaxRetryRuns; i++ {
			// Two unassigned jobs per run require four proof GETs, not two.
			var failed []obj
			for j := 0; j < 2; j++ {
				id := 1000 + 2*i + j
				job := attemptJob(i+100, 1, id, "Unit test", "failure")
				job["runner_id"], job["steps"] = 0, []obj{}
				failed = append(failed, job)
				f.routes[fmt.Sprintf("/check-runs/%d/annotations", id)] = []obj{{"annotation_level": "failure", "message": "The job was not acquired by Runner of type hosted even after multiple attempts."}}
			}
			f.failedWorkflow(i+100, i+200, 1, "pull_request", "failure", failed...)
		}
		c := retryClient(t, f, "Unit test")
		proofReads := countProofReads(c)
		s, err := c.Inspect(t.Context(), testRepo, 7)
		if err != nil || s.CI != "failed" || len(s.FailedRuns) != 0 || *proofReads != 96 {
			t.Fatalf("proof budget wasn't all-or-nothing: %+v, %d reads, %v", s, *proofReads, err)
		}
	})
}

func countProofReads(c *Client) *int {
	n := 0
	base := c.http.Transport
	c.http.Transport = dispatchTransport(func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "/actions/runs/") || strings.HasSuffix(req.URL.Path, "/annotations") {
			n++
		}
		return base.RoundTrip(req)
	})
	return &n
}

func TestFailedWorkflowRechecksSelectedRunAfterGraphQL(t *testing.T) {
	f := currentFailure("failure")
	c := retryClient(t, f.fixture, "Unit test")
	s, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || len(s.FailedRuns) != 1 {
		t.Fatalf("no initial target: %+v, %v", s, err)
	}
	s.RunID, s.RunAttempt = 42, 2
	base := c.http.Transport
	c.http.Transport = dispatchTransport(func(req *http.Request) (*http.Response, error) {
		resp, err := base.RoundTrip(req)
		if req.URL.Path == "/graphql" {
			// A human reran this target during the preflight. Attempt 2's
			// historical job listing is still valid, but no longer current.
			f.run["run_attempt"], f.run["status"], f.run["conclusion"] = 3, "queued", nil
		}
		return resp, err
	})
	if err := c.Retry(t.Context(), testRepo, s, unexpectedReservation(t)); !errors.Is(err, errPolicy) || f.writes.Load() != 0 {
		t.Fatalf("retried superseded target: %v, %d writes", err, f.writes.Load())
	}
}

func TestRoundDrainsWhenSiblingStartsBetweenSnapshotAndPreflight(t *testing.T) {
	f := newFixture()
	f.failedWorkflow(17, 170, 1, "push", "cancelled", attemptJob(17, 1, 117, "Unit test", "cancelled"))
	f.failedWorkflow(42, 420, 1, "pull_request", "cancelled", attemptJob(42, 1, 142, "Unit test", "cancelled"))
	f.routes["/pulls"] = []obj{f.pr}
	c := retryClient(t, f, "Unit test", "DCO")
	transport := c.http.Transport
	var posts []string
	advanced := false
	c.http.Transport = dispatchTransport(func(req *http.Request) (*http.Response, error) {
		resp, err := transport.RoundTrip(req)
		if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/rerun-failed-jobs") {
			posts = append(posts, req.URL.Path)
		} else if len(posts) == 1 && !advanced && req.URL.Path == "/graphql" {
			// The engine still sees the settled snapshot; its next preflight sees run 17 start.
			run := f.routes["/actions/runs/17"].(obj)
			run["run_attempt"], run["status"], run["conclusion"] = 2, "queued", nil
			advanced = true
		}
		return resp, err
	})
	e := openFixtureQueue(t, filepath.Join(t.TempDir(), "journal"), c, "merge")
	if err := e.Pass(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !advanced || !slices.Equal(posts, []string{
		"/repos/" + testRepo + "/actions/runs/17/rerun-failed-jobs",
		"/repos/" + testRepo + "/actions/runs/42/rerun-failed-jobs",
	}) || f.reviewerRequests.Load() != 0 {
		t.Fatalf("same-round POSTs: %v", posts)
	}
}

func TestStaleVerifiedFailedHeadNeedsRebaseNotOldWorkflowRetry(t *testing.T) {
	f := currentFailure("failure")
	f.diverged()
	// Another PR landed while this check was red; its workflow used the previous base.
	f.link["base"].(obj)["sha"] = ancestor
	f.routes["/pulls"] = []obj{f.pr}
	c := retryClient(t, f.fixture, "Unit test", "DCO")
	s, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || !s.Behind || s.CI != "stale" || len(s.FailedRuns) != 0 || s.MergeReady {
		t.Fatalf("unexpected stale snapshot: %+v, %v", s, err)
	}
	e := openFixtureQueue(t, filepath.Join(t.TempDir(), "journal"), c, "merge")
	if err := e.Pass(t.Context()); err != nil || f.writes.Load() != 1 || f.reviewerRequests.Load() != 0 {
		t.Fatalf("expected one installation rebase, not manual forever: writes=%d, err=%v", f.writes.Load(), err)
	}
	s.RunID, s.RunAttempt = 42, 2
	if err := c.Retry(t.Context(), testRepo, s, unexpectedReservation(t)); err == nil {
		t.Fatal("retried the stale workflow instead of waiting for a rebased head")
	}
}
