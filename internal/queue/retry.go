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

// Derived solely from the PR's append-only journal, never from a head SHA,
// GitHub's attempt counter, or the number of failed workflows in a round.
type retryHistory struct {
	count int
	start *record
	sent  map[int64]*record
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
	switch r.Action {
	case retry, retryRound:
		if h.count >= maxRetryRounds {
			return errors.New("PR lifetime retry round limit exceeded")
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
		h.count++
		h.start = r
	case retryMember:
		if len(r.Members) != 0 || h.start == nil || h.start.Action != retryRound ||
			r.Head != h.start.Head || r.Base != h.start.Base || !slices.Contains(h.start.Members, run) {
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

func (h *retryHistory) next(mode string, s State, now time.Time) decision {
	if mode == "approve" {
		if s.CI == "pending" {
			return choose(wait, "CI pending")
		}
		return choose(skip, "needs a rerun; approval-only mode")
	}
	verified := s.FailedRuns
	if s.CI == "transient" {
		verified = []RunAttempt{{s.RunID, s.RunAttempt}}
	} else if h.start != nil && h.start.Action == retryRound && h.start.Head == s.Head && h.start.Base == s.Base {
		var remaining []RunAttempt
		for _, run := range verified {
			if slices.Contains(h.start.Members, run) && h.attempted(run) == nil {
				remaining = append(remaining, run)
			}
		}
		if len(remaining) != 0 {
			return decision{kind: retryMember, reason: "finish the frozen retry round", round: h.count, targets: remaining}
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
	if h.count >= maxRetryRounds {
		return choose(manual, "PR lifetime retry limit reached")
	}
	switch s.CI {
	case "transient":
		return decision{kind: retry, reason: "allowlisted transient CI failure", round: h.count + 1, targets: verified}
	case "retryable":
		return decision{kind: retryRound, reason: "settled verified workflow failures", round: h.count + 1, targets: slices.Clone(verified)}
	default:
		return choose(skip, "no verified retry evidence")
	}
}
