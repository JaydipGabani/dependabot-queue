package queue

import (
	"errors"
	"time"
)

type action string

const (
	skip   action = "skip"
	manual action = "manual"
	wait   action = "wait"
	rebase action = "rebase"
	// Journal identity of the command; an installation comment and a user
	// comment are different to Dependabot even when their bodies are identical.
	maintainerRebase action = "rebase-as-maintainer"
	retry            action = "retry"
	approve          action = "approve"
	merge            action = "merge"

	settleTime = 10 * time.Minute
)

type decision struct {
	kind    action
	reason  string
	round   int
	targets []RunAttempt // first is the next POST; only retry-round freezes the whole list
}

func choose(kind action, reason string) decision {
	return decision{kind: kind, reason: reason}
}

func sha(s string) bool {
	if len(s) != 40 {
		return false
	}
	nonzero := false
	for i := range len(s) {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	return nonzero
}

func validateState(number int, s *State) error {
	if s.Number != number {
		return errors.New("inspection returned another PR number")
	}
	if !s.Eligible {
		return nil // policy rejection may intentionally omit all other fields
	}
	if !sha(s.Head) || !sha(s.Base) {
		return errors.New("missing or invalid head/base SHA")
	}
	switch s.CI {
	case "green", "pending", "missing", "failed":
	case "stale":
		if !s.Behind && !s.Conflict {
			return errors.New("stale workflow failure without a stale or conflicting branch")
		}
	case "retryable":
		if len(s.FailedRuns) == 0 {
			return errors.New("retryable failure without verified run attempts")
		}
	case "transient":
		if s.RunID <= 0 || s.RunAttempt <= 0 {
			return errors.New("transient failure without a valid run and attempt")
		}
	default:
		return errors.New("unknown CI state")
	}
	if len(s.FailedRuns) != 0 {
		if s.CI != "retryable" && s.CI != "pending" {
			return errors.New("verified failed runs contradict CI state")
		}
		runs, err := canonicalRuns(s.FailedRuns)
		if err != nil {
			return err
		}
		s.FailedRuns = runs
	}
	switch s.ReviewDecision {
	case "APPROVED", "REVIEW_REQUIRED", "CHANGES_REQUESTED", "":
	default:
		return errors.New("unknown review decision")
	}
	return nil
}

func decide(mode string, s State, h history, now time.Time) decision {
	if !s.Eligible {
		return choose(skip, "ineligible")
	}
	var rebased, legacyRebase *record
	var reviewed bool
	var retries retryHistory
	for i := range h.Writes {
		r := &h.Writes[i]
		if !r.Confirmed {
			return choose(skip, "unconfirmed write; reconcile manually")
		}
		switch r.Action {
		case merge:
			return choose(skip, "merge already acknowledged")
		case approve:
			reviewed = reviewed || r.Head == s.Head
		case rebase:
			if r.Head == s.Head && r.Base == s.Base {
				legacyRebase = r
			}
		case maintainerRebase:
			if r.Head == s.Head && r.Base == s.Base {
				rebased = r
			}
		case retry, retryRound, retryMember:
			if err := retries.add(r); err != nil {
				return choose(manual, err.Error())
			}
		}
	}
	switch {
	case mode == "approve" && s.AutoMergeMethod != "":
		return choose(skip, "approval-only mode cannot release GitHub auto-merge")
	case s.ReviewDecision == "CHANGES_REQUESTED":
		return choose(manual, "changes requested")
	case s.CI == "failed":
		return choose(manual, "genuine or unclassified CI failure")
	case s.CI == "stale" && retries.count >= maxRetryRounds:
		return choose(manual, "PR lifetime retry limit reached")
	case s.CI == "transient" && retries.count >= maxRetryRounds && retries.attempted(RunAttempt{s.RunID, s.RunAttempt}) == nil:
		return choose(manual, "PR lifetime retry limit reached")
	case s.Behind || s.Conflict || s.CI == "missing":
		if mode == "approve" {
			return choose(skip, "needs a rebase; approval-only mode")
		}
		if rebased != nil {
			return awaiting(*rebased, now)
		}
		if legacyRebase != nil {
			if !s.MaintainerRebase || now.Before(legacyRebase.At.Add(settleTime)) {
				return awaiting(*legacyRebase, now)
			}
			return choose(rebase, "stalled installation comment; request once as the maintainer")
		}
		return choose(rebase, "behind, conflicting or missing expected checks")
	case s.CI == "transient" || s.CI == "retryable" || s.CI == "pending":
		return retries.next(mode, s, now)
	case s.CI != "green":
		return choose(skip, "no positive CI evidence")
	case !s.OwnApproval:
		if reviewed {
			return choose(manual, "approval not effective; will not resubmit on this head")
		}
		if s.AutoMergeMethod != "" {
			return choose(approve, "green current head; approve for GitHub auto-merge")
		}
		return choose(approve, "green current head needs automated review")
	case mode == "approve":
		return choose(skip, "current head already has effective automated approval")
	case s.ReviewDecision != "APPROVED":
		return choose(manual, "GitHub review decision is not APPROVED")
	case !s.MergeReady:
		return choose(manual, "GitHub merge requirements not satisfied")
	case s.AutoMergeMethod != "":
		return choose(wait, "approved; waiting for GitHub auto-merge")
	default:
		return choose(merge, "green current head, effective automated approval and clean merge state")
	}
}

func awaiting(r record, now time.Time) decision {
	// An unchanged response (or a clock rollback) must not wedge the queue.
	age := now.Sub(r.At)
	if r.Action == rebase || r.Action == maintainerRebase {
		if age >= 0 && age < settleTime {
			return choose(wait, "rebase comment posted; awaiting a head or check change")
		}
		return choose(manual, "rebase comment posted without observed progress; check Dependabot's reply")
	}
	if age >= 0 && age < settleTime {
		return choose(wait, "awaiting result of "+string(r.Action))
	}
	return choose(manual, "unchanged after "+string(r.Action)+"; will not repeat")
}
