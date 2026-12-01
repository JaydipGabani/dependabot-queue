package github

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/JaydipGabani/dependabot-queue/internal/queue"
)

var errReservation = errors.New("GitHub mutation requires a write reservation")

// The caller's State is an observation, not a capability. All four mutation
// paths redo provenance, file policy, CI, and the final GraphQL read.
func (c *Client) preflight(ctx context.Context, repo string, prior queue.State, beforeWrite func() error) (snapshot, error) {
	if beforeWrite == nil {
		return snapshot{}, errReservation
	}
	if c.installation == nil {
		return snapshot{}, errReadOnly
	}
	if len(c.required[repo]) == 0 || !shaPattern.MatchString(prior.Head) || !shaPattern.MatchString(prior.Base) {
		return snapshot{}, errPolicy
	}
	s, err := c.inspect(ctx, repo, prior.Number)
	if err != nil {
		return snapshot{}, err
	}
	if !s.Eligible || s.Head != prior.Head || s.Base != prior.Base || s.AutoMergeMethod != prior.AutoMergeMethod {
		return snapshot{}, errPolicy
	}
	return s, nil
}

func (c *Client) Rebase(ctx context.Context, repo string, prior queue.State, beforeWrite func() error) error {
	s, err := c.preflight(ctx, repo, prior, beforeWrite)
	if err != nil {
		return err
	}
	if s.MaintainerRebase != prior.MaintainerRebase || s.CI == "failed" || (!s.Behind && !s.Conflict && s.CI != "missing") {
		return errPolicy
	}
	commenter := c.installation
	var maintainer account
	if c.policy.MaintainerRebase {
		if c.reviewer == nil || c.reviewerLogin == "" {
			return errors.New("maintainer rebase requires a configured delegated identity")
		}
		var grant struct {
			Permission string
			User       account
		}
		_, err := c.request(ctx, http.MethodGet, "/repos/"+repo+"/collaborators/"+c.reviewerLogin+"/permission",
			c.installation, nil, &grant, http.StatusOK, nil)
		if err != nil {
			return err
		}
		if grant.User.ID <= 0 || grant.User.Login != c.reviewerLogin || grant.User.Type != "User" ||
			(grant.Permission != "write" && grant.Permission != "maintain" && grant.Permission != "admin") {
			return errors.New("maintainer rebase requires verified push access on the target repository")
		}
		maintainer, commenter = grant.User, c.reviewer
	}
	const command = "@dependabot rebase"
	var result struct {
		ID   int64
		Body string
		User account
	}
	_, err = c.request(ctx, http.MethodPost, "/repos/"+repo+"/issues/"+strconv.Itoa(s.Number)+"/comments", commenter,
		map[string]string{"body": command}, &result, http.StatusCreated, beforeWrite)
	if err == nil && (result.ID <= 0 || result.Body != command || (c.policy.MaintainerRebase && result.User != maintainer)) {
		return errInvalid
	}
	return err
}

func (c *Client) Retry(ctx context.Context, repo string, prior queue.State, beforeWrite func() error) error {
	s, err := c.preflight(ctx, repo, prior, beforeWrite)
	if err != nil {
		return err
	}
	if s.Behind || s.Conflict || prior.RunID <= 0 || prior.RunAttempt <= 0 {
		return errPolicy
	}
	path := "/repos/" + repo + "/actions/runs/" + strconv.FormatInt(prior.RunID, 10)
	if c.policy.RetryFailedCI {
		target := queue.RunAttempt{ID: prior.RunID, Attempt: prior.RunAttempt}
		if !slices.Contains(prior.FailedRuns, target) || !slices.Contains(s.FailedRuns, target) {
			return errPolicy
		}
		switch prior.CI {
		case "retryable":
			// The reservation can freeze this whole plan. Nothing may have
			// joined, disappeared, advanced an attempt, or started running.
			if s.CI != "retryable" || !slices.Equal(prior.FailedRuns, s.FailedRuns) {
				return errPolicy
			}
		case "pending":
			// Only the queue can select a frozen member during pending CI.
			// Other members can progress without invalidating this exact one.
			if s.CI != "pending" && s.CI != "retryable" {
				return errPolicy
			}
		default:
			return errPolicy
		}
		// Completing the other proofs and the GraphQL bookend can take many
		// reads. Recheck the selected run's mutable position last: GitHub's
		// failed-jobs POST has no atomic expected-attempt parameter.
		var latest workflowRun
		if _, err := c.request(ctx, http.MethodGet, path, c.installation, nil, &latest, http.StatusOK, nil); err != nil {
			return err
		}
		proven := s.failedRuns[target.ID]
		if latest.runMetadata != proven.runMetadata || latest.PullRequests == nil || !slices.Equal(latest.PullRequests, proven.PullRequests) {
			return errPolicy
		}
	} else if s.CI != "transient" || s.RunID != prior.RunID || s.RunAttempt != prior.RunAttempt {
		return errPolicy
	}
	_, err = c.request(ctx, http.MethodPost, path+"/rerun-failed-jobs",
		c.installation, nil, nil, http.StatusCreated, beforeWrite)
	return err
}

func (c *Client) Approve(ctx context.Context, repo string, prior queue.State, beforeWrite func() error) error {
	s, err := c.preflight(ctx, repo, prior, beforeWrite)
	if err != nil {
		return err
	}
	if !s.canApprove || s.OwnApproval || c.reviewer == nil || (s.AutoMergeMethod != "" && !c.policy.AllowAutoMergeApproval) {
		return errPolicy
	}
	var result struct {
		ID       int64
		User     account
		State    string
		Body     string
		CommitID string `json:"commit_id"`
	}
	_, err = c.request(ctx, http.MethodPost, "/repos/"+repo+pullPath(s.Number)+"/reviews", c.reviewer,
		map[string]string{"event": "APPROVE", "commit_id": s.Head, "body": reviewBody}, &result, http.StatusOK, beforeWrite)
	if err == nil && (result.ID <= 0 || result.User.Login != c.reviewerLogin || result.CommitID != s.Head || result.State != "APPROVED" || result.Body != reviewBody) {
		return errInvalid
	}
	return err
}

func (c *Client) Merge(ctx context.Context, repo string, prior queue.State, beforeWrite func() error) error {
	s, err := c.preflight(ctx, repo, prior, beforeWrite)
	if err != nil {
		return err
	}
	if s.AutoMergeMethod != "" || !s.MergeReady || !s.OwnApproval || s.ReviewDecision != "APPROVED" {
		return errPolicy
	}
	var result struct {
		Merged bool
		SHA    string
	}
	_, err = c.request(ctx, http.MethodPut, "/repos/"+repo+pullPath(s.Number)+"/merge", c.installation,
		map[string]string{"merge_method": "squash", "sha": s.Head}, &result, http.StatusOK, beforeWrite)
	if err == nil && (!result.Merged || !shaPattern.MatchString(result.SHA)) {
		return errInvalid
	}
	return err
}
