package github

import (
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/JaydipGabani/dependabot-queue/internal/queue"
)

type check struct {
	ID                       int64
	Name, Status, Conclusion string
	Head                     string `json:"head_sha"`
	Details                  string `json:"details_url"`
	App                      struct{ ID int64 }
	Suite                    struct{ ID int64 } `json:"check_suite"`
}

const actionsApp = 15368

func provider(name string) int64 {
	switch name {
	case "DCO":
		return 974774
	case "CodeQL":
		return 57789
	default:
		return actionsApp
	}
}

func validName(name string) bool {
	return name != "" && len(name) <= 255 && strings.TrimSpace(name) == name && strings.IndexFunc(name, unicode.IsControl) < 0
}

// ValidRequiredChecks validates one repository's complete required-check policy.
func ValidRequiredChecks(names []string) bool {
	if len(names) == 0 || len(names) > 256 {
		return false
	}
	seen, actions := map[string]bool{}, false
	for _, name := range names {
		if seen[name] || !validName(name) {
			return false
		}
		seen[name] = true
		actions = actions || provider(name) == actionsApp
	}
	return actions
}

type status struct{ Context, State string }

func (r reader) statuses(head string) ([]status, string, error) {
	var summary string
	items, err := pages(r, "/commits/"+head+"/status", nil, func(path string) ([]status, int, http.Header, error) {
		var response struct {
			SHA, State string
			Total      *int `json:"total_count"`
			Statuses   []status
		}
		h, err := r.get(path, &response)
		if err != nil {
			return nil, 0, nil, err
		}
		if response.SHA != head || response.Total == nil || *response.Total < 0 || response.State == "" ||
			(summary != "" && summary != response.State) {
			return nil, 0, nil, errInvalid
		}
		summary = response.State
		return response.Statuses, *response.Total, h, nil
	})
	return items, summary, err
}

func (r reader) checks(head string) ([]check, error) {
	return pages(r, "/commits/"+head+"/check-runs", url.Values{"filter": {"latest"}}, func(path string) ([]check, int, http.Header, error) {
		var response struct {
			Total *int    `json:"total_count"`
			Runs  []check `json:"check_runs"`
		}
		h, err := r.get(path, &response)
		if err != nil {
			return nil, 0, nil, err
		}
		if response.Total == nil || *response.Total < 0 {
			return nil, 0, nil, errInvalid
		}
		return response.Runs, *response.Total, h, nil
	})
}

type runKey struct{ id, suite int64 }

// Extract only a positive integer. Never request details_url itself.
func (c check) run(repo string) runKey {
	s, ok := strings.CutPrefix(c.Details, "https://github.com/"+repo+"/actions/runs/")
	if !ok || c.App.ID != actionsApp || c.Suite.ID < 1 {
		return runKey{}
	}
	id, ok := strings.CutSuffix(s, "/job/"+strconv.FormatInt(c.ID, 10))
	n, err := strconv.ParseInt(id, 10, 64)
	if !ok || err != nil || n < 1 || strconv.FormatInt(n, 10) != id {
		return runKey{}
	}
	return runKey{n, c.Suite.ID}
}

func (r reader) checkCI(p pull, s *snapshot, ancestor string) error {
	required := map[string]bool{}
	missing, unsuitable := len(r.required[r.repo]) == 0, false
	for _, name := range r.required[r.repo] {
		required[name] = false
	}
	pending, hardFailure := false, false
	statuses, summary, err := r.statuses(p.Head.SHA)
	if err != nil {
		return err
	}
	switch summary {
	case "success":
	case "pending":
		// GitHub returns "pending" even when there are zero legacy statuses.
		pending = len(statuses) != 0
	case "error", "failure":
		hardFailure = true
	default:
		return errInvalid
	}
	contexts := map[string]bool{}
	for _, status := range statuses {
		if !validName(status.Context) || contexts[status.Context] {
			return errInvalid
		}
		contexts[status.Context] = true
		switch status.State {
		case "success":
		case "pending", "expected":
			pending = true
		case "error", "failure":
			hardFailure = true
		default:
			return errInvalid
		}
	}
	// A pending legacy status is not evidence of a trusted Actions rerun.
	// Wait, but do not use it to release a frozen sibling target.
	untrustedPending := pending
	checks, err := r.checks(p.Head.SHA)
	if err != nil {
		return err
	}
	positive := true
	if r.policy.RepositoryCI {
		native, err := r.requiredOnMaster(s.Base)
		if err != nil {
			return err
		}
		missing, positive = native.evidence(r.repo, statuses, checks)
	}
	ids := map[int64]bool{}
	groups := map[int64][]check{}
	for _, c := range checks {
		if c.Head != p.Head.SHA || c.ID <= 0 || ids[c.ID] || !validName(c.Name) || c.App.ID <= 0 {
			return errInvalid
		}
		ids[c.ID] = true
		if _, expected := required[c.Name]; expected {
			if c.App.ID != provider(c.Name) || (r.policy.RetryFailedCI && c.App.ID == actionsApp && c.run(r.repo).id == 0) {
				unsuitable = true // A look-alike check cannot vouch for this job.
			} else {
				required[c.Name] = true
				if c.Conclusion == "skipped" || c.Conclusion == "neutral" {
					unsuitable = true
				}
			}
		}
		switch {
		case active(c.Status):
			pending = true
			if r.policy.RetryFailedCI && (c.Conclusion != "" || c.run(r.repo).id == 0) {
				untrustedPending = true
			}
		case c.Status == "completed":
			switch c.Conclusion {
			case "success", "neutral", "skipped":
			case "failure", "startup_failure", "cancelled", "timed_out":
				k := c.run(r.repo)
				group := groups[k.id]
				if k.id == 0 || (!r.policy.RetryFailedCI && c.Conclusion == "timed_out") ||
					(len(group) > 0 && group[0].Suite.ID != k.suite) || (len(group) == 0 && len(groups) == queue.MaxRetryRuns) {
					hardFailure = true
				} else {
					groups[k.id] = append(group, c)
				}
			default:
				hardFailure = true
			}
		default:
			return errInvalid
		}
	}
	for _, observed := range required {
		missing = missing || !observed
	}
	switch {
	// A present but unsuitable check is not evidence that a check is absent.
	// With no missing expected jobs, yield instead of requesting a rebase.
	case hardFailure || (unsuitable && (!missing || r.policy.RetryFailedCI)) || (len(groups) != 0 && missing):
		s.CI = "failed"
	case len(groups) != 0:
		s.CI = "failed"
		proof := workflowProof{reader: r, readsLeft: maxRetryProofReads}
		if !r.policy.RetryFailedCI {
			if pending || len(groups) != 1 {
				return nil
			}
			// Preserve the runner-only one-run/eight-failed-jobs policy and its
			// original pagination limits (jobs plus each job's annotations).
			proof.readsLeft = 1 + (1+8)*maxPages
		} else if s.Behind || s.Conflict {
			// A proven failure on the old base can justify a rebase, never a rerun.
			proof.historicalBase = ancestor
		}
		var verified []queue.RunAttempt
		runs := map[int64]workflowRun{}
		for _, id := range slices.Sorted(maps.Keys(groups)) {
			group := groups[id]
			if !r.policy.RetryFailedCI && len(group) > 8 {
				return nil
			}
			evidence, err := proof.attempt(p, runKey{id, group[0].Suite.ID}, group)
			if errors.Is(err, errProofLimit) {
				return nil // Never publish a partial round.
			}
			if err != nil {
				return err
			}
			if evidence.active || evidence.lagging {
				pending = true
				untrustedPending = untrustedPending || evidence.lagging
				continue
			}
			if evidence.run.RunAttempt == 0 {
				return nil
			}
			verified = append(verified, queue.RunAttempt{ID: id, Attempt: evidence.run.RunAttempt})
			runs[id] = evidence.run
		}
		if !r.policy.RetryFailedCI {
			s.CI, s.RunID, s.RunAttempt = "transient", verified[0].ID, verified[0].Attempt
		} else {
			s.CI, s.FailedRuns = "retryable", verified
			if pending {
				s.CI = "pending"
			}
			if untrustedPending {
				s.FailedRuns = nil
			} else {
				s.failedRuns = runs
			}
		}
	case pending:
		s.CI = "pending"
	case r.policy.RepositoryCI && missing:
		s.CI, s.Reason = "pending", "waiting for a repository-required status check on the current head"
	case r.policy.RepositoryCI && !positive:
		s.CI, s.Reason = "pending", "no successful CI job from a verified provider on the current head"
	case missing:
		s.CI = "missing"
	default:
		s.CI = "green"
	}
	return nil
}
