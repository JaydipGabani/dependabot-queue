package queue

import (
	"cmp"
	"errors"
	"slices"
	"time"
)

const (
	maxRetryRounds        = 2
	retryRound     action = "retry-round"  // first POST; freezes all members
	retryMember    action = "retry-member" // another POST in the last frozen round
)

type RetryScope string

const (
	RetryPerPR     RetryScope = "pr"
	RetryPerCommit RetryScope = "commit"
)

func (scope RetryScope) limitReason() string {
	if scope == RetryPerCommit {
		return "PR head commit retry limit reached"
	}
	return "PR lifetime retry limit reached"
}

func canonicalRuns(runs []RunAttempt) ([]RunAttempt, error) {
	if len(runs) > MaxRetryRuns {
		return nil, errors.New("too many failed runs; refusing a partial round")
	}
	runs = slices.Clone(runs)
	slices.SortFunc(runs, func(a, b RunAttempt) int { return cmp.Compare(a.ID, b.ID) })
	runs = slices.Compact(runs)
	for i, run := range runs {
		if run.ID <= 0 || run.Attempt <= 0 || (i > 0 && runs[i-1].ID == run.ID) {
			return nil, errors.New("invalid or conflicting failed run attempts")
		}
	}
	return runs, nil
}

type retryBudget struct {
	count int
	start *record
}

// Both budgets are reconstructed from the same journal so switching scopes or
// returning to an earlier commit never forgets a round. Run dedup is PR-wide.
type retryHistory struct {
	pr    retryBudget
	heads map[string]retryBudget
	sent  map[int64]*record
}

func (h *retryHistory) budget(scope RetryScope, head string) retryBudget {
	if scope == RetryPerCommit {
		return h.heads[head]
	}
	return h.pr
}

func (h *retryHistory) attempted(run RunAttempt) *record {
	if r := h.sent[run.ID]; r != nil && r.Attempt >= run.Attempt {
		return r // unchanged or regressed evidence never authorizes another POST
	}
	return nil
}

func (h *retryHistory) add(r *record) error {
	run := RunAttempt{r.RunID, r.Attempt}
	if run.ID <= 0 || run.Attempt <= 0 || h.attempted(run) != nil {
		return errors.New("invalid or repeated retry intent")
	}
	scope := r.RetryScope
	if scope == "" {
		scope = RetryPerPR // Existing journals predate the scope field.
	}
	if scope != RetryPerPR && scope != RetryPerCommit {
		return errors.New("unknown retry intent scope")
	}
	b := h.budget(scope, r.Head)
	switch r.Action {
	case retry, retryRound:
		if b.count >= maxRetryRounds {
			return errors.New(scope.limitReason())
		}
		if r.Action == retryRound {
			canonical, err := canonicalRuns(r.Members)
			if err != nil || !slices.Equal(canonical, r.Members) || !slices.Contains(r.Members, run) {
				return errors.New("invalid frozen retry round")
			}
			for _, m := range r.Members {
				if h.attempted(m) != nil {
					return errors.New("retry round includes an already attempted member")
				}
			}
		} else if len(r.Members) != 0 {
			return errors.New("legacy retry must be a singleton")
		}
		if h.heads == nil {
			h.heads = make(map[string]retryBudget)
		}
		h.heads[r.Head] = retryBudget{count: h.heads[r.Head].count + 1, start: r}
		h.pr = retryBudget{count: h.pr.count + 1, start: r}
	case retryMember:
		if len(r.Members) != 0 || b.count > maxRetryRounds || b.start == nil || b.start.Action != retryRound ||
			r.Head != b.start.Head || r.Base != b.start.Base || !slices.Contains(b.start.Members, run) {
			return errors.New("retry intent does not belong to the current frozen round")
		}
	default:
		return errors.New("not a retry intent")
	}
	if h.sent == nil {
		h.sent = make(map[int64]*record)
	}
	h.sent[run.ID] = r
	return nil
}

func (h *retryHistory) next(mode string, scope RetryScope, s State, now time.Time) decision {
	if mode == "approve" {
		if s.CI == "pending" {
			return choose(wait, "CI pending")
		}
		return choose(skip, "needs a rerun; approval-only mode")
	}
	b := h.budget(scope, s.Head)
	verified := s.FailedRuns
	if s.CI == "transient" {
		verified = []RunAttempt{{s.RunID, s.RunAttempt}}
	} else if b.count <= maxRetryRounds && b.start != nil && b.start.Action == retryRound && b.start.Head == s.Head && b.start.Base == s.Base {
		var remaining []RunAttempt
		for _, run := range verified {
			if slices.Contains(b.start.Members, run) && h.attempted(run) == nil {
				remaining = append(remaining, run)
			}
		}
		if len(remaining) != 0 {
			return decision{kind: retryMember, reason: "finish the frozen retry round", round: b.count, targets: remaining}
		}
	}

	// One still-visible old attempt is enough to prevent starting a new
	// round, even if all the other runs have advanced or are newly failing.
	var stalled *record
	for _, run := range verified {
		if r := h.attempted(run); r != nil {
			if d := awaiting(*r, now); d.kind == wait {
				return d
			}
			stalled = r
		}
	}
	if stalled != nil {
		return awaiting(*stalled, now)
	}
	if s.CI == "pending" {
		return choose(wait, "CI pending")
	}
	if b.count >= maxRetryRounds {
		return choose(manual, scope.limitReason())
	}
	switch s.CI {
	case "transient":
		return decision{kind: retry, reason: "allowlisted transient CI failure", round: b.count + 1, targets: verified}
	case "retryable":
		return decision{kind: retryRound, reason: "settled verified workflow failures", round: b.count + 1, targets: slices.Clone(verified)}
	default:
		return choose(skip, "no verified retry evidence")
	}
}
