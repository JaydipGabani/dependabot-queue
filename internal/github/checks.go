package github

import (
	"net/http"
	"net/url"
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

// Even startup_failure can mean an invalid workflow. Require an unassigned,
// step-less job and the platform's hosted-runner acquisition diagnostic; a
// failed step cannot turn its own logs or annotations into a reason to retry.
func (r reader) startupAttempt(p pull, key runKey, failed []int64) (int, error) {
	var run struct {
		ID                        int64
		CheckSuiteID              int64  `json:"check_suite_id"`
		HeadSHA                   string `json:"head_sha"`
		HeadBranch                string `json:"head_branch"`
		Status, Conclusion, Event string
		RunAttempt                int `json:"run_attempt"`
		Repository                repository
		HeadRepository            repository `json:"head_repository"`
	}
	if _, err := r.get("/actions/runs/"+strconv.FormatInt(key.id, 10), &run); err != nil {
		return 0, err
	}
	if run.ID != key.id || run.CheckSuiteID != key.suite || run.HeadSHA != p.Head.SHA || run.HeadBranch != p.Head.Ref ||
		!run.Repository.matches(r.repo) || !run.HeadRepository.matches(r.repo) || (run.Event != "pull_request" && run.Event != "push") ||
		run.Status != "completed" || !possiblyUnassigned(run.Conclusion) || run.RunAttempt < 1 {
		return 0, nil
	}
	// rerun-failed-jobs operates on the entire run, not one check. Account for
	// every job on this exact attempt, including jobs absent from the rollup.
	path := "/actions/runs/" + strconv.FormatInt(run.ID, 10) + "/attempts/" + strconv.Itoa(run.RunAttempt) + "/jobs"
	jobs, err := pages(r, path, nil, func(path string) ([]workflowJob, int, http.Header, error) {
		var response struct {
			Total *int `json:"total_count"`
			Jobs  []workflowJob
		}
		h, err := r.get(path, &response)
		if err != nil {
			return nil, 0, nil, err
		}
		if response.Total == nil || *response.Total < 0 {
			return nil, 0, nil, errInvalid
		}
		return response.Jobs, *response.Total, h, nil
	})
	if err != nil {
		return 0, err
	}
	expected := make(map[int64]bool, len(failed))
	for _, id := range failed {
		expected[id] = true
	}
	seen := map[int64]bool{}
	for _, job := range jobs {
		if job.ID < 1 || seen[job.ID] || job.RunID != run.ID || job.RunAttempt != run.RunAttempt || job.HeadSHA != p.Head.SHA || job.Status != "completed" {
			return 0, nil
		}
		seen[job.ID] = true
		if !expected[job.ID] {
			if job.Conclusion != "success" && job.Conclusion != "skipped" && job.Conclusion != "neutral" {
				return 0, nil
			}
			continue
		}
		if !possiblyUnassigned(job.Conclusion) || job.RunnerID == nil || *job.RunnerID != 0 || job.Steps == nil || len(job.Steps) != 0 {
			return 0, nil
		}
		ok, err := r.runnerUnavailable(job.ID)
		if err != nil || !ok {
			return 0, err
		}
		delete(expected, job.ID)
	}
	if len(expected) != 0 {
		return 0, nil
	}
	return run.RunAttempt, nil
}

type workflowJob struct {
	ID                 int64
	RunID              int64  `json:"run_id"`
	RunAttempt         int    `json:"run_attempt"`
	HeadSHA            string `json:"head_sha"`
	Status, Conclusion string
	RunnerID           *int64 `json:"runner_id"`
	Steps              []struct{}
}

func possiblyUnassigned(conclusion string) bool {
	return conclusion == "failure" || conclusion == "startup_failure" || conclusion == "cancelled"
}

func (r reader) runnerUnavailable(id int64) (bool, error) {
	type annotation struct {
		Level   string `json:"annotation_level"`
		Message string
	}
	annotations, err := list[annotation](r, "/check-runs/"+strconv.FormatInt(id, 10)+"/annotations", nil)
	if err != nil {
		return false, err
	}
	const unavailable = "The job was not acquired by Runner of type hosted even after multiple attempts"
	proven := false
	for _, a := range annotations {
		switch a.Level {
		case "warning", "notice":
		case "failure":
			if strings.TrimSuffix(a.Message, ".") != unavailable {
				return false, nil
			}
			proven = true
		default:
			return false, nil
		}
	}
	return proven, nil
}

func (r reader) checkCI(p pull, s *queue.State) error {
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
	checks, err := r.checks(p.Head.SHA)
	if err != nil {
		return err
	}
	ids := map[int64]bool{}
	var retry runKey
	var failedJobs []int64
	for _, c := range checks {
		if c.Head != p.Head.SHA || c.ID <= 0 || ids[c.ID] || !validName(c.Name) || c.App.ID <= 0 {
			return errInvalid
		}
		ids[c.ID] = true
		if _, expected := required[c.Name]; expected {
			if c.App.ID != provider(c.Name) {
				unsuitable = true // A look-alike check cannot vouch for this job.
			} else {
				required[c.Name] = true
				if c.Conclusion == "skipped" || c.Conclusion == "neutral" {
					unsuitable = true
				}
			}
		}
		switch c.Status {
		case "queued", "in_progress", "pending", "waiting", "requested":
			pending = true
		case "completed":
			switch c.Conclusion {
			case "success", "neutral", "skipped":
			case "failure", "startup_failure", "cancelled":
				k := c.run(r.repo)
				if k.id == 0 || (retry.id != 0 && retry != k) {
					hardFailure = true
				} else {
					retry = k
					failedJobs = append(failedJobs, c.ID)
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
	case hardFailure || (unsuitable && !missing) || (retry.id != 0 && (pending || missing || len(failedJobs) > 8)):
		s.CI = "failed"
	case retry.id != 0:
		s.CI = "failed"
		attempt, err := r.startupAttempt(p, retry, failedJobs)
		if err != nil {
			return err
		}
		if attempt > 0 {
			s.CI, s.RunID, s.RunAttempt = "transient", retry.id, attempt
		}
	case pending:
		s.CI = "pending"
	case missing:
		s.CI = "missing"
	default:
		s.CI = "green"
	}
	return nil
}
