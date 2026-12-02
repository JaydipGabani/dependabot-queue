package github

import (
	"testing"

	"github.com/JaydipGabani/dependabot-queue/internal/queue"
)

func websiteCI() *fixture {
	f := newFixture()
	f.needsReview()
	f.check["name"] = "deploy"
	f.routes["/branches/master"] = obj{
		"name": "master", "protected": true, "commit": obj{"sha": base},
		"protection": obj{"enabled": true, "required_status_checks": obj{
			"enforcement_level": "everyone", "contexts": []string{"DCO"},
			"checks": []obj{{"context": "DCO", "app_id": nil}},
		}},
	}
	f.routes["/rules/branches/master"] = []obj{{"type": "pull_request"}}
	return f
}

func requireOnBase(f *fixture, name string, app any) {
	f.routes["/rules/branches/master"] = []obj{{"type": "required_status_checks", "parameters": obj{
		"required_status_checks": []obj{{"context": name, "integration_id": app}},
	}}}
}

func TestRepositoryCIUsesApplicableJobsAndRechecksNativeRequirements(t *testing.T) {
	f := websiteCI()
	c := f.client(t, true)
	c.policy.RepositoryCI = true
	s, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || s.CI != "green" || !s.Eligible {
		t.Fatalf("website deploy passed and DCO is present; coverage never ran: %+v, %v", s, err)
	}
	if err := c.Approve(t.Context(), testRepo, s, allowWrite); err != nil || f.writes.Load() != 1 {
		t.Fatalf("expected one current-head approval: %v", err)
	}
	requireOnBase(f, "new required check", actionsApp)
	if err := c.Approve(t.Context(), testRepo, s, unexpectedReservation(t)); err == nil || f.writes.Load() != 1 {
		t.Fatal("stale policy allowed a review after repository requirements changed")
	}
	next, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || next.CI != "pending" || c.Rebase(t.Context(), testRepo, next, unexpectedReservation(t)) == nil {
		t.Fatalf("missing required job must wait, not prompt a no-op rebase: %+v, %v", next, err)
	}
}

func TestRepositoryCIRequiresPositiveHeadEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fixture)
	}{
		{"no checks", func(f *fixture) { f.routes[checks] = obj{"total_count": 0, "check_runs": []obj{}} }},
		{"only policy bots", func(f *fixture) { f.check["app"] = obj{"id": 999} }},
		{"only skipped Actions job", func(f *fixture) { f.check["conclusion"] = "skipped" }},
		{"pending job", func(f *fixture) { f.check["status"], f.check["conclusion"] = "queued", nil }},
		{"other publisher does not satisfy a pinned requirement", func(f *fixture) {
			requireOnBase(f, "DCO", 123456)
			f.routes[statuses] = obj{"sha": head, "state": "success", "total_count": 1, "statuses": []obj{{"context": "DCO", "state": "success"}}}
		}},
		{"expected rollup", func(f *fixture) { f.rollup["state"] = "EXPECTED" }},
		{"failed optional check", func(f *fixture) {
			f.rollup["state"] = "FAILURE"
			f.routes[checks].(obj)["check_runs"].([]obj)[2]["conclusion"] = "failure"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := websiteCI()
			tc.change(f)
			c := f.client(t, true)
			c.policy.RepositoryCI = true
			s, err := c.Inspect(t.Context(), testRepo, 7)
			if err != nil || (s.CI != "pending" && s.CI != "failed") || s.MergeReady {
				t.Fatalf("expected a non-green head: %+v, %v", s, err)
			}
			if err := c.Approve(t.Context(), testRepo, s, unexpectedReservation(t)); err == nil || f.writes.Load() != 0 {
				t.Fatal("insufficient CI evidence reached approval")
			}
		})
	}
}

func TestRepositoryCIUsesRepositoryPublisherNotJobName(t *testing.T) {
	f := websiteCI()
	f.check["app"] = obj{"id": 123456}
	requireOnBase(f, "deploy", 123456)
	c := f.client(t, true)
	c.policy.RepositoryCI = true
	s, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || s.CI != "green" {
		t.Fatalf("repo-selected external CI did not count: %+v, %v", s, err)
	}
}

func TestRepositoryCIRefusesUnverifiablePolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fixture)
	}{
		{"unreadable rules", func(f *fixture) { f.routes["/rules/branches/master"] = 403 }},
		{"unknown required workflow", func(f *fixture) { f.routes["/rules/branches/master"] = []obj{{"type": "workflows"}} }},
		{"branch advanced", func(f *fixture) { f.routes["/branches/master"].(obj)["commit"] = obj{"sha": ancestor} }},
		{"incomplete branch summary", func(f *fixture) { delete(f.routes["/branches/master"].(obj), "protection") }},
		{"missing ruleset parameters", func(f *fixture) { f.routes["/rules/branches/master"] = []obj{{"type": "required_status_checks"}} }},
		{"missing classic source information", func(f *fixture) {
			classic := f.routes["/branches/master"].(obj)["protection"].(obj)["required_status_checks"].(obj)
			delete(classic["checks"].([]obj)[0], "app_id")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := websiteCI()
			c := f.client(t, true)
			c.policy.RepositoryCI = true
			s, err := c.Inspect(t.Context(), testRepo, 7)
			if err != nil || s.CI != "green" {
				t.Fatalf("initial evidence: %+v, %v", s, err)
			}
			tc.change(f)
			if err := c.Approve(t.Context(), testRepo, s, unexpectedReservation(t)); err == nil || f.writes.Load() != 0 {
				t.Fatal("incomplete or stale repository policy authorized a review")
			}
		})
	}
}

func TestRepositoryCIRecognizesNativeStatusAndSkippedCheck(t *testing.T) {
	f := websiteCI()
	requireOnBase(f, "native status", nil)
	f.routes[statuses] = obj{"sha": head, "state": "success", "total_count": 1, "statuses": []obj{{"context": "native status", "state": "success"}}}
	// GitHub counts a skipped/neutral required check; deploy still provides executed CI.
	f.routes[checks].(obj)["check_runs"].([]obj)[1]["conclusion"] = "skipped"
	c := f.client(t, true)
	c.policy.RepositoryCI = true
	s, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || s.CI != "green" {
		t.Fatalf("repo-native status handling: %+v, %v", s, err)
	}
	requireOnBase(f, "native status", 123456)
	s, err = c.Inspect(t.Context(), testRepo, 7)
	if err != nil || s.CI != "pending" {
		t.Fatalf("legacy status incorrectly attested to an app ID: %+v, %v", s, err)
	}
}

func TestRepositoryCIRetainsFailedJobRetries(t *testing.T) {
	f := websiteCI()
	f.failedWorkflow(42, 420, 1, "pull_request", "failure", attemptJob(42, 1, 142, "site tests", "failure"))
	c := retryClient(t, f)
	c.policy.RepositoryCI = true
	s, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || s.CI != "retryable" || len(s.FailedRuns) != 1 || s.FailedRuns[0] != (queue.RunAttempt{ID: 42, Attempt: 1}) || s.MergeReady {
		t.Fatalf("expected verified failed run only: %+v, %v", s, err)
	}
}
