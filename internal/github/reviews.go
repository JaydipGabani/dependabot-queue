package github

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

const reviewMarker = "<!-- dependabot-queue:automated-approval:v1 -->"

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
	Reviews                                    *struct {
		TotalCount *int
		Nodes      []opinion
	}
	Commits struct {
		Nodes []struct {
			Commit struct {
				OID               string
				StatusCheckRollup *struct{ State string }
			}
		}
	}
}

func (r reader) reviewState(p pull, s *snapshot) error {
	owner, name, _ := strings.Cut(r.repo, "/")
	withReview := loginPattern.MatchString(r.reviewerLogin)
	var resp struct {
		Errors []json.RawMessage
		Data   struct {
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
	if _, err := r.request(r.ctx, http.MethodPost, "/graphql", r.installation, payload, &resp, http.StatusOK); err != nil {
		return err
	}
	repo := resp.Data.Repository
	d := repo.PullRequest
	if len(resp.Errors) != 0 || repo.DatabaseID != repoIDs[r.repo] || repo.NameWithOwner != r.repo || d.IsMergeQueueEnabled == nil ||
		d.ReviewDecision == nil || d.IsDraft == nil || d.IsCrossRepository == nil || d.IsInMergeQueue == nil || d.ViewerCanMergeAsAdmin == nil {
		return errInvalid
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
				s.OwnApproval = last.State == "APPROVED" && last.Body == reviewMarker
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
	if *d.ViewerCanMergeAsAdmin {
		s.Eligible, s.Reason = false, "installation can bypass branch protections"
	}
	if s.ReviewDecision == "CHANGES_REQUESTED" {
		s.Eligible, s.Reason = false, "changes requested"
	}

	rollup := d.Commits.Nodes[0].Commit.StatusCheckRollup
	switch {
	case rollup == nil:
		s.CI = "missing"
	case rollup.State == "PENDING" || rollup.State == "EXPECTED":
		if s.CI != "failed" {
			s.CI = "pending"
		}
	case rollup.State == "ERROR" || rollup.State == "FAILURE":
		if s.CI != "transient" {
			s.CI = "failed"
		}
	case rollup.State != "SUCCESS":
		return errInvalid
	}
	s.Behind = s.Behind || d.MergeStateStatus == "BEHIND"
	s.Conflict = s.Conflict || d.MergeStateStatus == "DIRTY" || d.Mergeable == "CONFLICTING"
	if s.Behind || s.Conflict || d.Mergeable != "MERGEABLE" ||
		(s.CI == "green" && d.MergeStateStatus != "CLEAN" && d.MergeStateStatus != "BLOCKED") {
		s.CI = "pending"
	}
	if s.CI != "transient" {
		s.RunID, s.RunAttempt = 0, 0
	}
	current := s.Eligible && !s.Behind && !s.Conflict && s.CI == "green" && p.Mergeable != nil && *p.Mergeable && d.Mergeable == "MERGEABLE"
	s.MergeReady = current && d.MergeStateStatus == "CLEAN" && p.MergeState == "clean" && s.ReviewDecision != ""
	// BLOCKED is normal while the required approval itself is outstanding.
	// It is never sufficient to merge.
	s.canApprove = current && withReview && (s.MergeReady || (d.MergeStateStatus == "BLOCKED" && s.ReviewDecision == "REVIEW_REQUIRED" && p.MergeState == "blocked"))
	return nil
}
