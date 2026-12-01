// Package queue defines the polling contract. The single writer never checks out PR code.
package queue

import (
	"context"
	"time"
)

var Repositories = [...]string{
	"open-policy-agent/gatekeeper", "open-policy-agent/gatekeeper-library",
	"open-policy-agent/cert-controller", "open-policy-agent/frameworks",
}

type Candidate struct {
	Number  int
	Created time.Time
}

// RunAttempt identifies the exact GitHub Actions attempt observed on the PR head.
type RunAttempt struct {
	ID      int64 `json:"id"`
	Attempt int   `json:"attempt"`
}

// MaxRetryRuns bounds a single round; never silently truncate a retry plan.
const MaxRetryRuns = 32

// State must be a fresh, internally consistent snapshot for this head and base.
// Policy and provenance failures set Eligible=false; unknowns never imply green.
type State struct {
	Number            int
	Head, Base        string
	Eligible          bool
	Reason            string
	Behind, Conflict  bool
	CI                string // green, pending, missing, failed, stale, transient or retryable
	RunID             int64
	RunAttempt        int
	FailedRuns        []RunAttempt // Proven failed attempts, including while sibling checks are pending.
	RetryContinuation bool         // Set only by the scheduler for an unsent member of a durable round.
	ReviewDecision    string       // APPROVED, REVIEW_REQUIRED, CHANGES_REQUESTED or empty
	AutoMergeMethod   string       // GitHub's existing SQUASH, MERGE or REBASE request; empty if unset.
	MaintainerRebase  bool         // Configured rebase commenter, never derived from PR content.
	OwnApproval       bool         // currently effective automated review on this head by expected user
	MergeReady        bool         // GitHub reports a clean PR; never bypass rules or a merge queue
}

type GitHub interface {
	List(context.Context, string) ([]Candidate, error)
	Inspect(context.Context, string, int) (State, error)
	// Mutations finish all validation, credential acquisition and request
	// construction first. Then call the non-nil beforeWrite synchronously,
	// exactly once, immediately before dispatch. On error, do not dispatch.
	// Errors before reservation are retryable; errors after it are ambiguous.
	Rebase(ctx context.Context, repo string, prior State, beforeWrite func() error) error
	Retry(ctx context.Context, repo string, prior State, beforeWrite func() error) error
	Approve(ctx context.Context, repo string, prior State, beforeWrite func() error) error
	Merge(ctx context.Context, repo string, prior State, beforeWrite func() error) error
}
