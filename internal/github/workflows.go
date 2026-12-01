package github

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/JaydipGabani/dependabot-queue/internal/queue"
)

// Each run normally needs two GETs. Bound all extra job and annotation pages
// across the whole inspection, including when a single workflow fans out.
const maxRetryProofReads = 3 * queue.MaxRetryRuns

var errProofLimit = errors.New("workflow proof read limit exceeded")

type workflowProof struct {
	reader
	readsLeft      int
	historicalBase string // Only for classifying failures on an already-stale branch.
}

func (r *workflowProof) get(path string, out any) (http.Header, error) {
	if r.readsLeft == 0 {
		return nil, errProofLimit
	}
	r.readsLeft--
	return r.reader.get(path, out)
}

type runMetadata struct {
	ID                        int64
	CheckSuiteID              int64  `json:"check_suite_id"`
	HeadSHA                   string `json:"head_sha"`
	HeadBranch                string `json:"head_branch"`
	Status, Conclusion, Event string
	RunAttempt                int `json:"run_attempt"`
	Repository                repository
	HeadRepository            repository `json:"head_repository"`
	CreatedAt                 string     `json:"created_at"`
}

type workflowRun struct {
	runMetadata
	PullRequests []struct {
		Number     int
		Base, Head branch
	} `json:"pull_requests"`
}

func (run workflowRun) currentPR(p pull, now time.Time, historicalBase string) bool {
	created, err := time.Parse(time.RFC3339, run.CreatedAt)
	if err != nil || now.Before(created) || now.Sub(created) >= 30*24*time.Hour {
		return false // GitHub's rerun window starts at the original run.
	}
	// A push can precede PR creation: it has no base of its own. Its repo,
	// branch and head SHA were already matched against the verified open PR.
	if run.Event == "push" && run.PullRequests != nil && len(run.PullRequests) == 0 {
		return true
	}
	if len(run.PullRequests) != 1 {
		return false
	}
	pr := run.PullRequests[0]
	// Embedded PR refs expose repo.id but not repo.full_name.
	return pr.Number == p.Number && pr.Head.Repo.ID == p.Head.Repo.ID && pr.Head.Ref == p.Head.Ref && pr.Head.SHA == p.Head.SHA &&
		pr.Base.Repo.ID == p.Base.Repo.ID && pr.Base.Ref == p.Base.Ref &&
		(pr.Base.SHA == p.Base.SHA || (historicalBase != "" && pr.Base.SHA == historicalBase))
}

type workflowJob struct {
	ID                       int64
	RunID                    int64  `json:"run_id"`
	RunAttempt               int    `json:"run_attempt"`
	HeadSHA                  string `json:"head_sha"`
	HeadBranch               string `json:"head_branch"`
	CheckRunURL              string `json:"check_run_url"`
	Name, Status, Conclusion string
	RunnerID                 *int64 `json:"runner_id"`
	Steps                    []struct{}
}

func ordinaryFailure(conclusion string) bool {
	return conclusion == "failure" || conclusion == "cancelled" || conclusion == "timed_out"
}

func possiblyUnassigned(conclusion string) bool {
	return conclusion == "failure" || conclusion == "startup_failure" || conclusion == "cancelled"
}

func passing(conclusion string) bool {
	return conclusion == "success" || conclusion == "skipped" || conclusion == "neutral"
}

func active(status string) bool {
	switch status {
	case "queued", "in_progress", "pending", "waiting", "requested":
		return true
	}
	return false
}

type attemptEvidence struct {
	run     workflowRun // Populated only for a complete failed-jobs proof.
	active  bool        // The trusted run is still executing; other frozen targets may proceed.
	lagging bool        // Inconsistent snapshots; publish no targets until the listings catch up.
}

func (r *workflowProof) attempt(p pull, key runKey, failed []check) (attemptEvidence, error) {
	var run workflowRun
	path := "/actions/runs/" + strconv.FormatInt(key.id, 10)
	if _, err := r.get(path, &run); err != nil {
		return attemptEvidence{}, err
	}
	if run.ID != key.id || run.CheckSuiteID != key.suite || run.HeadSHA != p.Head.SHA || run.HeadBranch != p.Head.Ref ||
		!run.Repository.matches(r.repo) || !run.HeadRepository.matches(r.repo) || (run.Event != "pull_request" && run.Event != "push") ||
		run.RunAttempt < 1 {
		return attemptEvidence{}, nil
	}
	broader := r.policy.RetryFailedCI
	if broader {
		if !run.currentPR(p, time.Now(), r.historicalBase) {
			return attemptEvidence{}, nil
		}
		if active(run.Status) && run.Conclusion == "" {
			return attemptEvidence{active: true}, nil
		}
		if run.Status == "completed" && passing(run.Conclusion) {
			return attemptEvidence{lagging: true}, nil
		}
	}
	if run.Status != "completed" || (!possiblyUnassigned(run.Conclusion) && !(broader && run.Conclusion == "timed_out")) {
		return attemptEvidence{}, nil
	}
	// rerun-failed-jobs operates on a run, not one check. Account for all
	// non-passing jobs on its exact attempt, including jobs omitted by the rollup.
	path += "/attempts/" + strconv.Itoa(run.RunAttempt) + "/jobs"
	jobs, err := pages(r.reader, path, nil, func(path string) ([]workflowJob, int, http.Header, error) {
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
		return attemptEvidence{}, err
	}
	expected := make(map[int64]check, len(failed))
	for _, c := range failed {
		expected[c.ID] = c
	}
	seen := map[int64]bool{}
	unobservedFailure := false
	for _, job := range jobs {
		if job.ID < 1 || seen[job.ID] || job.RunID != run.ID || job.HeadSHA != p.Head.SHA || job.RunAttempt < 1 {
			return attemptEvidence{}, nil
		}
		if job.RunAttempt != run.RunAttempt || job.Status != "completed" {
			if broader && (job.RunAttempt != run.RunAttempt || active(job.Status)) {
				return attemptEvidence{lagging: true}, nil
			}
			return attemptEvidence{}, nil
		}
		seen[job.ID] = true
		c, ok := expected[job.ID]
		if !ok {
			if !passing(job.Conclusion) {
				if !broader || !ordinaryFailure(job.Conclusion) {
					return attemptEvidence{}, nil
				}
				unobservedFailure = true
			}
			continue
		}
		delete(expected, job.ID)
		if broader {
			if job.Name != c.Name || job.Conclusion != c.Conclusion || job.HeadBranch != p.Head.Ref ||
				job.CheckRunURL != "https://api.github.com/repos/"+r.repo+"/check-runs/"+strconv.FormatInt(c.ID, 10) {
				return attemptEvidence{}, nil
			}
			if ordinaryFailure(run.Conclusion) && ordinaryFailure(job.Conclusion) {
				// A verified cancellation can happen in the queue, before a runner starts any steps.
				if job.Conclusion == "cancelled" || (job.RunnerID != nil && *job.RunnerID > 0 && len(job.Steps) > 0) {
					continue
				}
			}
		}
		// Even startup_failure can mean invalid configuration. An unassigned,
		// step-less job needs GitHub's hosted-runner acquisition diagnostic.
		if !possiblyUnassigned(job.Conclusion) || job.RunnerID == nil || *job.RunnerID != 0 || job.Steps == nil || len(job.Steps) != 0 {
			return attemptEvidence{}, nil
		}
		if ok, err := r.runnerUnavailable(job.ID); err != nil || !ok {
			return attemptEvidence{}, err
		}
	}
	// Checks from the preceding attempt can linger after a rerun finishes.
	// Never retry the newer attempt using those IDs, nor treat active CI as
	// manual/green. A successful old sibling need not occur in this jobs list.
	if broader && run.RunAttempt > 1 && len(expected) != 0 {
		return attemptEvidence{lagging: true}, nil
	}
	if len(expected) != 0 || unobservedFailure {
		return attemptEvidence{}, nil
	}
	return attemptEvidence{run: run}, nil
}

func (r *workflowProof) runnerUnavailable(id int64) (bool, error) {
	type annotation struct {
		Level   string `json:"annotation_level"`
		Message string
	}
	annotations, err := pages(r.reader, "/check-runs/"+strconv.FormatInt(id, 10)+"/annotations", nil, func(path string) ([]annotation, int, http.Header, error) {
		var items []annotation
		h, err := r.get(path, &items)
		return items, -1, h, err
	})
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
