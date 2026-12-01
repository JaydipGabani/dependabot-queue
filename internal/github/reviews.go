package github

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

const (
	reviewMarker = "<!-- dependabot-queue:automated-approval:v1 -->"
	reviewBody   = "Automated dependency-policy approval.\n\n" + reviewMarker
)

var loginPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}(\[bot\])?$`)

// Do not filter reviews by APPROVED: doing so resurrects a vote that the
// reviewer has withdrawn. Fetch the last review, decision, tip, rollup and
// queue/merge gates together. This query is also the authenticated bookend.
const decisionQuery = `query Inspect($owner:String!, $repo:String!, $number:Int!, $login:String!, $withReview:Boolean!) {
  repository(owner:$owner, name:$repo) {
    databaseId nameWithOwner
    ref(qualifiedName:"refs/heads/master") { target { oid } }
    pullRequest(number:$number) {
      number state isDraft isCrossRepository baseRefName baseRefOid headRefName headRefOid
      mergeable mergeStateStatus isInMergeQueue isMergeQueueEnabled viewerCanMergeAsAdmin reviewDecision
      autoMergeRequest { mergeMethod }
      commits(last:1) { nodes { commit { oid statusCheckRollup { state } } } }
      reviews(author:$login, last:1) @include(if:$withReview) {
        totalCount nodes { author { login } state body commit { oid } }
      }
    }
  }
}`

type opinion struct {
	Author      struct{ Login string }
	State, Body string
	Commit      struct{ OID string }
}

type decision struct {
	Number                                     int
	State, BaseRefName, BaseRefOid             string
	HeadRefName, HeadRefOid, Mergeable         string
	MergeStateStatus                           string
	IsDraft, IsCrossRepository, IsInMergeQueue *bool
	IsMergeQueueEnabled, ViewerCanMergeAsAdmin *bool
	ReviewDecision                             json.RawMessage
	AutoMergeRequest                           json.RawMessage
	Reviews                                    *struct {
		TotalCount *int
		Nodes      []opinion
	}
	Commits struct {
		Nodes []struct {
			Commit struct {
				OID               string
				StatusCheckRollup json.RawMessage
			}
		}
	}
}

func (r reader) reviewState(p pull, s *snapshot) error {
	owner, name, _ := strings.Cut(r.repo, "/")
	withReview := loginPattern.MatchString(r.reviewerLogin)
	var resp struct {
		Errors []struct {
			Type string
			Path []any
		}
		Data struct {
			Repository struct {
				DatabaseID    int64
				NameWithOwner string
				Ref           struct{ Target struct{ OID string } }
				PullRequest   decision
			}
		}
	}
	payload := map[string]any{"query": decisionQuery, "variables": map[string]any{
		"owner": owner, "repo": name, "number": p.Number, "login": r.reviewerLogin, "withReview": withReview,
	}}
	if _, err := r.request(r.ctx, http.MethodPost, "/graphql", r.installation, payload, &resp, http.StatusOK, nil); err != nil {
		return err
	}
	repo := resp.Data.Repository
	d := repo.PullRequest
	if len(resp.Errors) != 0 {
		issue := resp.Errors[0]
		// Avoid echoing raw API messages, query arguments or PR-controlled text.
		field := "unknown"
		for _, v := range issue.Path {
			if key, ok := v.(string); ok {
				switch key {
				case "pullRequest", "ref", "target", "isMergeQueueEnabled", "viewerCanMergeAsAdmin", "isInMergeQueue", "autoMergeRequest", "statusCheckRollup", "reviews", "reviewDecision", "commits":
					field = key
				}
			}
		}
		return fmt.Errorf("GitHub rejected review evidence for %s (forbidden=%t)", field, issue.Type == "FORBIDDEN")
	}
	if repo.DatabaseID != repoIDs[r.repo] || repo.NameWithOwner != r.repo || d.IsMergeQueueEnabled == nil ||
		d.ReviewDecision == nil || d.AutoMergeRequest == nil || d.IsDraft == nil || d.IsCrossRepository == nil || d.IsInMergeQueue == nil || d.ViewerCanMergeAsAdmin == nil {
		return errors.New("incomplete repository identity or review/merge capability fields")
	}
	if repo.Ref.Target.OID != s.Base || d.Number != p.Number || d.State != "OPEN" || *d.IsDraft || *d.IsCrossRepository ||
		d.HeadRefName != p.Head.Ref || d.HeadRefOid != s.Head || d.BaseRefName != "master" || d.BaseRefOid != p.Base.SHA ||
		len(d.Commits.Nodes) != 1 || d.Commits.Nodes[0].Commit.OID != s.Head {
		return errChanged
	}
	if err := json.Unmarshal(d.ReviewDecision, &s.ReviewDecision); err != nil {
		return errInvalid
	}
	switch s.ReviewDecision {
	case "", "REVIEW_REQUIRED", "APPROVED", "CHANGES_REQUESTED":
	default:
		return errInvalid
	}
	if withReview {
		if d.Reviews == nil || d.Reviews.Nodes == nil || d.Reviews.TotalCount == nil || *d.Reviews.TotalCount < 0 ||
			len(d.Reviews.Nodes) != min(*d.Reviews.TotalCount, 1) {
			return errInvalid
		}
		if len(d.Reviews.Nodes) == 1 {
			last := d.Reviews.Nodes[0]
			if last.Author.Login != r.reviewerLogin || !shaPattern.MatchString(last.Commit.OID) || last.State == "" {
				return errInvalid
			}
			if last.Commit.OID == s.Head {
				// A v1 marker-only review already submitted by us is still our
				// vote. Only the exact visible body is valid for a new submission.
				s.OwnApproval = last.State == "APPROVED" && (last.Body == reviewBody || last.Body == reviewMarker)
				if !s.OwnApproval {
					s.Eligible, s.Reason = false, "latest reviewer action is not the automated approval; manual review"
				}
			}
			if last.State == "CHANGES_REQUESTED" {
				s.Eligible, s.Reason = false, "reviewer requested changes"
			}
		}
	}
	if *d.IsMergeQueueEnabled || *d.IsInMergeQueue {
		s.Eligible, s.Reason = false, "base requires a merge queue or pull request is queued"
	}
	if string(d.AutoMergeRequest) != "null" {
		var native struct{ MergeMethod string }
		if err := json.Unmarshal(d.AutoMergeRequest, &native); err != nil {
			return errInvalid
		}
		switch native.MergeMethod {
		case "SQUASH", "MERGE", "REBASE":
			s.AutoMergeMethod = native.MergeMethod
		default:
			return errInvalid
		}
	}
	if *d.ViewerCanMergeAsAdmin {
		s.Eligible, s.Reason = false, "installation can bypass branch protections"
	}
	if s.ReviewDecision == "CHANGES_REQUESTED" {
		s.Eligible, s.Reason = false, "changes requested"
	}

	var rollup *struct{ State string }
	if err := json.Unmarshal(d.Commits.Nodes[0].Commit.StatusCheckRollup, &rollup); err != nil {
		return errInvalid
	}
	s.Behind = s.Behind || d.MergeStateStatus == "BEHIND"
	s.Conflict = s.Conflict || d.MergeStateStatus == "DIRTY" || d.Mergeable == "CONFLICTING"
	switch {
	case rollup == nil:
		// A null rollup does not prove an expected job absent (or clear a
		// red REST check). Only a complete head-bound check listing can.
		if s.CI == "green" || s.CI == "transient" || len(s.FailedRuns) != 0 {
			s.CI, s.FailedRuns = "pending", nil
		}
	case rollup.State == "PENDING" || rollup.State == "EXPECTED":
		if s.CI != "failed" && !(rollup.State == "EXPECTED" && s.CI == "missing") {
			s.CI = "pending"
		}
		if rollup.State == "EXPECTED" {
			s.FailedRuns = nil
		}
	case rollup.State == "ERROR" || rollup.State == "FAILURE":
		// FAILURE may describe precisely the REST-proven jobs, even while
		// their siblings are rerunning. ERROR is not an ordinary job failure.
		verifiedFailure := s.CI == "stale" || s.CI == "retryable" ||
			(s.CI == "pending" && (len(s.FailedRuns) != 0 || (!s.Behind && !s.Conflict)))
		if s.CI != "transient" && !(rollup.State == "FAILURE" && r.policy.RetryFailedCI && verifiedFailure) {
			s.CI, s.FailedRuns = "failed", nil
		}
	case rollup.State != "SUCCESS":
		return errInvalid
	case len(s.FailedRuns) != 0:
		s.CI, s.FailedRuns = "pending", nil // Contradictory snapshots; wait for convergence.
	}
	known := d.Mergeable == "MERGEABLE"
	if len(s.FailedRuns) != 0 {
		known = known && (d.MergeStateStatus == "CLEAN" || d.MergeStateStatus == "BLOCKED" || d.MergeStateStatus == "UNSTABLE" || d.MergeStateStatus == "HAS_HOOKS")
		if !s.Eligible {
			s.CI, s.FailedRuns = "failed", nil
		}
	}
	s.gateCI(known, d.MergeStateStatus == "CLEAN" || d.MergeStateStatus == "BLOCKED")
	if s.CI != "transient" {
		s.RunID, s.RunAttempt = 0, 0
	}
	current := s.Eligible && !s.Behind && !s.Conflict && s.CI == "green" && p.Mergeable != nil && *p.Mergeable && d.Mergeable == "MERGEABLE"
	clean := current && d.MergeStateStatus == "CLEAN" && p.MergeState == "clean" && s.ReviewDecision != ""
	s.MergeReady = clean && s.ReviewDecision == "APPROVED"
	// BLOCKED is normal while the required approval itself is outstanding.
	// It is never sufficient to merge.
	s.canApprove = withReview && (clean || (current && d.MergeStateStatus == "BLOCKED" && s.ReviewDecision == "REVIEW_REQUIRED" && p.MergeState == "blocked"))
	return nil
}
