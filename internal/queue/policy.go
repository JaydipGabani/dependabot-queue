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

	maxRetries = 2
	settleTime = 10 * time.Minute
)

type decision struct {
	kind   action
	reason string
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

func validateState(number int, s State) error {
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
	case "transient":
		if s.RunID <= 0 || s.RunAttempt <= 0 {
			return errors.New("transient failure without a valid run and attempt")
		}
	default:
		return errors.New("unknown CI state")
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
		return decision{skip, "ineligible"}
	}
	var rebased, legacyRebase, retried *record
	var reviewed bool
	var retries int
	for i := range h.Writes {
		r := &h.Writes[i]
		if !r.Confirmed {
			return decision{skip, "unconfirmed write; reconcile manually"}
		}
		switch r.Action {
		case merge:
			return decision{skip, "merge already acknowledged"}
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
		case retry:
			retries++
			if r.RunID == s.RunID && r.Attempt >= s.RunAttempt {
				retried = r
			}
		}
	}
	switch {
	case mode == "approve" && s.AutoMergeMethod != "":
		return decision{skip, "approval-only mode cannot release GitHub auto-merge"}
	case s.ReviewDecision == "CHANGES_REQUESTED":
		return decision{manual, "changes requested"}
	case s.CI == "failed":
		return decision{manual, "genuine or unclassified CI failure"}
	case s.CI == "transient" && retries >= maxRetries && retried == nil:
		return decision{manual, "PR lifetime retry limit reached"}
	case s.Behind || s.Conflict || s.CI == "missing":
		if mode == "approve" {
			return decision{skip, "needs a rebase; approval-only mode"}
		}
		if rebased != nil {
			return awaiting(*rebased, now)
		}
		if legacyRebase != nil {
			if !s.MaintainerRebase || now.Before(legacyRebase.At.Add(settleTime)) {
				return awaiting(*legacyRebase, now)
			}
			return decision{rebase, "stalled installation comment; request once as the maintainer"}
		}
		return decision{rebase, "behind, conflicting or missing expected checks"}
	case s.CI == "transient":
		if mode == "approve" {
			return decision{skip, "needs a rerun; approval-only mode"}
		}
		if retried != nil {
			return awaiting(*retried, now)
		}
		return decision{retry, "allowlisted transient CI failure"}
	case s.CI == "pending":
		return decision{wait, "CI pending"}
	case s.CI != "green":
		return decision{skip, "no positive CI evidence"}
	case !s.OwnApproval:
		if reviewed {
			return decision{manual, "approval not effective; will not resubmit on this head"}
		}
		if s.AutoMergeMethod != "" {
			return decision{approve, "green current head; approve for GitHub auto-merge"}
		}
		return decision{approve, "green current head needs automated review"}
	case mode == "approve":
		return decision{skip, "current head already has effective automated approval"}
	case s.ReviewDecision != "APPROVED":
		return decision{manual, "GitHub review decision is not APPROVED"}
	case !s.MergeReady:
		return decision{manual, "GitHub merge requirements not satisfied"}
	case s.AutoMergeMethod != "":
		return decision{wait, "approved; waiting for GitHub auto-merge"}
	default:
		return decision{merge, "green current head, effective automated approval and clean merge state"}
	}
}

func awaiting(r record, now time.Time) decision {
	// An unchanged response (or a clock rollback) must not wedge the queue.
	age := now.Sub(r.At)
	if r.Action == rebase || r.Action == maintainerRebase {
		if age >= 0 && age < settleTime {
			return decision{wait, "rebase comment posted; awaiting a head or check change"}
		}
		return decision{manual, "rebase comment posted without observed progress; check Dependabot's reply"}
	}
	if age >= 0 && age < settleTime {
		return decision{wait, "awaiting result of " + string(r.Action)}
	}
	return decision{manual, "unchanged after " + string(r.Action) + "; will not repeat"}
}
