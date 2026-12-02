package queue

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

func wantRetries(t *testing.T, hub *fakeHub, repo string, want ...RunAttempt) {
	t.Helper()
	var got []RunAttempt
	for _, c := range hub.writes(repo) {
		if c.kind == retry {
			got = append(got, RunAttempt{c.s.RunID, c.s.RunAttempt})
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("rerun requests: %v, want %v", got, want)
	}
}

func TestOneLaggingRunHoldsNextRoundThenExhaustionYields(t *testing.T) {
	r, other, hub := Repositories[0], Repositories[1], newHub()
	a, b := RunAttempt{100, 1}, RunAttempt{200, 1}
	s := ready(1)
	s.CI, s.FailedRuns = "retryable", []RunAttempt{a, b}
	hub.add(r, 1, s)
	hub.add(r, 2, ready(2))
	e := openTestEngine(t, stateDir(t), hub, "merge", map[string]map[int]bool{r: {0: true}, other: {0: true}})
	now := time.Unix(1_800_000_000, 0)
	e.now = func() time.Time { return now }
	pass(t, e)
	a2, b2, c := RunAttempt{100, 2}, RunAttempt{200, 2}, RunAttempt{300, 8}
	s.FailedRuns = []RunAttempt{a2, b, c} // B hasn't acknowledged progress yet
	hub.update(r, s)
	hub.add(other, 1, ready(3))
	now = now.Add(10*time.Minute - time.Nanosecond)
	pass(t, e)
	hub.want(t, r, "retry:1", "retry:1")
	hub.want(t, other, "merge:3")
	now = now.Add(time.Nanosecond)
	pass(t, e)
	hub.want(t, r, "retry:1", "retry:1", "merge:2")

	s.CI, s.FailedRuns = "pending", []RunAttempt{a2, b2, c}
	hub.update(r, s)
	pass(t, e)
	wantRetries(t, hub, r, a, b) // no partially settled second round
	s.CI = "retryable"
	hub.update(r, s)
	pass(t, e)
	wantRetries(t, hub, r, a, b, a2, b2, c)

	s.FailedRuns = []RunAttempt{{100, 3}, {200, 3}, {300, 9}} // still actually failing
	hub.update(r, s)
	hub.add(r, 3, ready(4))
	pass(t, e)
	hub.want(t, r, "retry:1", "retry:1", "merge:2", "retry:1", "retry:1", "retry:1", "merge:4")
}

type retryPreflight struct {
	*fakeHub
	check func(State) error
}

func (a retryPreflight) Retry(ctx context.Context, repo string, s State, beforeWrite func() error) error {
	if err := a.check(s); err != nil {
		return err
	}
	return a.fakeHub.Retry(ctx, repo, s, beforeWrite)
}

func TestResumeFrozenRoundAfterAckButNeverReplayChangedMembers(t *testing.T) {
	r, hub, dir := Repositories[0], newHub(), stateDir(t)
	a, b, c, d := RunAttempt{1, 1}, RunAttempt{2, 1}, RunAttempt{3, 1}, RunAttempt{4, 1}
	s := ready(1)
	s.CI, s.FailedRuns = "retryable", []RunAttempt{{42, 1}}
	hub.add(r, 1, s)
	api := retryPreflight{hub, func(s State) error {
		if s.RunID == 42 || s.RunID == b.ID {
			return errors.New("preflight failed before dispatch")
		}
		return nil
	}}
	e := openTestEngine(t, dir, api, "merge", all(r))
	if err := e.Pass(t.Context()); err == nil {
		t.Fatal("expected preflight rejection")
	}
	wantRetries(t, hub, r) // no plan or budget reservation for run 42
	s.FailedRuns = []RunAttempt{d, c, b, a}
	hub.update(r, s)
	if err := e.Pass(t.Context()); err == nil {
		t.Fatal("expected second member's preflight rejection")
	}
	wantRetries(t, hub, r, a)
	e.Close()

	c2, d2, newRun := RunAttempt{3, 2}, RunAttempt{4, 2}, RunAttempt{5, 1}
	s.CI, s.FailedRuns = "pending", []RunAttempt{a, b, c, d2, newRun}
	hub.update(r, s)
	hub.onWrite = func(_ context.Context, call call) error {
		if call.s.RunID == b.ID {
			// While B is being dispatched, C's attempt changes and D
			// disappears entirely. Neither is still ours to post.
			s.FailedRuns = []RunAttempt{a, c2, newRun}
			hub.update(r, s)
		}
		return nil
	}
	e = openTestEngine(t, dir, hub, "merge", all(r))
	pass(t, e)
	wantRetries(t, hub, r, a, b)

	// Even a settled new failure can't open a new round while A is stale.
	s.CI = "retryable"
	hub.update(r, s)
	pass(t, e)
	wantRetries(t, hub, r, a, b)
	s.FailedRuns = []RunAttempt{c2, newRun} // A and B have cleared
	hub.update(r, s)
	hub.onWrite = func(_ context.Context, call call) error {
		s.CI, s.FailedRuns = "green", nil
		hub.update(r, s)
		return nil
	}
	pass(t, e)
	wantRetries(t, hub, r, a, b, c2) // newRun cleared while C was in flight
}

func TestPendingCannotCarryFrozenMembersAcrossRefs(t *testing.T) {
	for _, changed := range []string{"head", "base"} {
		t.Run(changed, func(t *testing.T) {
			r, hub, dir := Repositories[0], newHub(), stateDir(t)
			a, b := RunAttempt{10, 1}, RunAttempt{20, 1}
			s := ready(1)
			s.CI, s.FailedRuns = "retryable", []RunAttempt{a, b}
			hub.add(r, 1, s)
			hub.onWrite = func(_ context.Context, call call) error {
				if call.s.RunID == a.ID {
					if changed == "head" {
						s.Head = strings.Repeat("c", 40)
					} else {
						s.Base = strings.Repeat("d", 40)
					}
					s.CI, s.FailedRuns = "pending", []RunAttempt{b}
					hub.update(r, s)
				}
				return nil
			}
			e := openTestEngine(t, dir, hub, "merge", all(r))
			pass(t, e)
			wantRetries(t, hub, r, a)
			e.Close()
			e = openTestEngine(t, dir, hub, "merge", all(r))
			pass(t, e)
			wantRetries(t, hub, r, a)
			s.CI = "retryable"
			hub.update(r, s)
			pass(t, e) // B can be freshly authorized only as round two
			s.FailedRuns = []RunAttempt{{b.ID, b.Attempt + 1}}
			hub.update(r, s)
			pass(t, e)
			wantRetries(t, hub, r, a, b)
		})
	}
}

func TestAmbiguousMemberQuarantinesEntirePRAcrossRestart(t *testing.T) {
	r, hub, dir := Repositories[0], newHub(), stateDir(t)
	a, b, c := RunAttempt{10, 4}, RunAttempt{20, 2}, RunAttempt{30, 7}
	s := ready(1)
	s.CI, s.FailedRuns = "retryable", []RunAttempt{a, b, c}
	hub.add(r, 1, s)
	hub.add(r, 2, ready(2))
	e := openTestEngine(t, dir, hub, "merge", all(r))
	hub.onWrite = func(_ context.Context, call call) error {
		if call.kind != retry {
			return nil
		}
		// Read the actual checkpoint at dispatch, before the fake replies.
		raw, err := readPrivate(e.store.path(r))
		if err != nil {
			return err
		}
		j, err := decodeJournal(raw, r)
		if err != nil {
			return err
		}
		writes := j.PRs[s.Number].Writes
		if len(writes) == 0 || !slices.Equal(writes[0].Members, s.FailedRuns) {
			t.Error("round membership was not durable before dispatch")
			return errors.New("missing frozen plan")
		}
		last := writes[len(writes)-1]
		if last.Confirmed || last.RunID != call.s.RunID || last.Attempt != call.s.RunAttempt {
			t.Error("exact unacknowledged target was not durable before dispatch")
			return errors.New("invalid intent")
		}
		if call.s.RunID == b.ID {
			if len(writes) != 2 || !writes[0].Confirmed {
				t.Error("second POST preceded the first durable acknowledgement")
			}
			return errors.New("lost response")
		}
		return nil
	}
	if err := e.Pass(t.Context()); err == nil {
		t.Fatal("expected unknown write outcome")
	}
	hub.want(t, r, "retry:1", "retry:1", "merge:2")
	e.Close()
	e = openTestEngineWithScope(t, dir, hub, "merge", all(r), RetryPerCommit)
	hub.onWrite = nil
	pass(t, e) // never send even the known-unsent sibling
	s = ready(1)
	s.Head = strings.Repeat("a", 40)
	s.CI, s.FailedRuns = "retryable", []RunAttempt{{40, 1}}
	hub.update(r, s)
	pass(t, e)
	hub.want(t, r, "retry:1", "retry:1", "merge:2")
}

func TestLegacyAndNewRoundsShareOneLifetimeBudget(t *testing.T) {
	for _, first := range []string{"transient", "retryable"} {
		t.Run(first, func(t *testing.T) {
			r, hub, dir := Repositories[0], newHub(), stateDir(t)
			s := ready(1)
			a, b := RunAttempt{10, 1}, RunAttempt{20, 1}
			old := []RunAttempt{a}
			s.CI = first
			if s.CI == "transient" {
				s.RunID, s.RunAttempt = a.ID, a.Attempt
			} else {
				old = append(old, b)
				s.FailedRuns = old
			}
			hub.add(r, 1, s)
			e := openTestEngine(t, dir, hub, "merge", all(r))
			pass(t, e)
			wantRetries(t, hub, r, old...)
			e.Close()

			e = openTestEngine(t, dir, hub, "merge", all(r))
			s.Behind, s.CI, s.FailedRuns = true, "retryable", []RunAttempt{{a.ID, a.Attempt + 1}}
			hub.update(r, s)
			pass(t, e)
			if got := hub.writes(r); got[len(got)-1].kind != rebase {
				t.Fatalf("stale PR should rebase, got %v", got)
			}
			s.Head, s.Base, s.Behind = strings.Repeat("e", 40), strings.Repeat("c", 40), false
			x, y := RunAttempt{30, 1}, RunAttempt{40, 3}
			s.CI, s.FailedRuns = "pending", []RunAttempt{x, y}
			hub.update(r, s)
			pass(t, e)
			wantRetries(t, hub, r, old...)
			want := slices.Clone(old)
			if first == "transient" {
				s.CI = "retryable" // upgrade from one legacy record
				want = append(want, x, y)
			} else {
				s.CI, s.RunID, s.RunAttempt, s.FailedRuns = "transient", x.ID, x.Attempt, nil
				want = append(want, x) // roll back to legacy policy on the new binary
			}
			hub.update(r, s)
			pass(t, e)
			wantRetries(t, hub, r, want...)
			e.Close()

			e = openTestEngine(t, dir, hub, "merge", all(r))
			s.Head, s.Base = strings.Repeat("f", 40), strings.Repeat("d", 40)
			s.CI, s.FailedRuns = "retryable", []RunAttempt{{50, 1}}
			hub.update(r, s)
			hub.add(r, 2, ready(2))
			pass(t, e)
			wantRetries(t, hub, r, want...)
			if got := hub.writes(r); got[len(got)-1].kind != merge || got[len(got)-1].s.Number != 2 {
				t.Fatalf("exhausted PR didn't yield: %v", got)
			}
			s.Behind, s.CI, s.FailedRuns = true, "stale", nil
			hub.update(r, s)
			pass(t, e)
			if got := hub.writes(r); got[len(got)-1].kind != rebase {
				t.Fatal("retry exhaustion also suppressed a necessary rebase")
			}
			s.Head, s.Behind, s.CI, s.FailedRuns = strings.Repeat("3", 40), false, "retryable", []RunAttempt{{60, 1}}
			hub.update(r, s)
			pass(t, e)
			wantRetries(t, hub, r, want...) // Rebasing cannot replenish spent retry rounds.
		})
	}
}

func TestRetryEvidenceBoundAndContradictions(t *testing.T) {
	r, hub := Repositories[0], newHub()
	full := make([]RunAttempt, MaxRetryRuns+1)
	for i := range full {
		full[i] = RunAttempt{int64(i + 1), 1}
	}
	for i, tc := range []struct {
		ci   string
		runs []RunAttempt
	}{
		{"retryable", nil},
		{"retryable", full},
		{"retryable", []RunAttempt{{-1, 1}}},
		{"pending", []RunAttempt{{42, 0}}},
		{"retryable", []RunAttempt{{42, 1}, {42, 2}}},
		{"green", []RunAttempt{{42, 1}}},
	} {
		s := ready(i + 1)
		s.CI, s.FailedRuns = tc.ci, tc.runs
		hub.add(r, int64(s.Number), s)
	}
	bound := ready(7)
	bound.CI, bound.FailedRuns = "retryable", full[:MaxRetryRuns]
	hub.add(r, 7, bound)
	e := openTestEngine(t, stateDir(t), hub, "merge", all(r))
	if err := e.Pass(t.Context()); err == nil {
		t.Fatal("invalid inspection accepted")
	}
	wantRetries(t, hub, r, bound.FailedRuns...)
	for _, call := range hub.writes(r) {
		if call.kind != retry || call.s.Number != bound.Number {
			t.Fatalf("malformed evidence authorized %s on #%d", call.kind, call.s.Number)
		}
	}
}

func TestCommitBudgetAcrossUpgradeRestartAndReturningHead(t *testing.T) {
	r, hub, dir := Repositories[0], newHub(), stateDir(t)
	s := ready(4954)
	oldHead, newHead := s.Head, strings.Repeat("c", 40)
	hub.add(r, 1, s)
	open := func(scope RetryScope) *Engine { return openTestEngineWithScope(t, dir, hub, "merge", all(r), scope) }
	try := func(e *Engine, head string, targets ...RunAttempt) {
		t.Helper()
		s.Head, s.CI, s.FailedRuns = head, "retryable", targets
		hub.update(r, s)
		pass(t, e)
	}
	a1, a2 := RunAttempt{10, 1}, RunAttempt{10, 2}
	b1, c1, b2 := RunAttempt{20, 1}, RunAttempt{30, 1}, RunAttempt{20, 2}
	e := open(RetryPerPR)
	s.CI, s.RunID, s.RunAttempt = "transient", a1.ID, a1.Attempt
	hub.update(r, s)
	pass(t, e) // A legacy singleton and a frozen round exhaust the original head.
	try(e, oldHead, a2)
	e.Close()
	e = open(RetryPerCommit)
	s.Base = strings.Repeat("d", 40)
	try(e, oldHead, RunAttempt{10, 3}) // Base-only movement cannot buy another round.
	wantRetries(t, hub, r, a1, a2)
	try(e, newHead, b1, c1)
	wantRetries(t, hub, r, a1, a2, b1, c1)
	e.Close()

	e = open(RetryPerPR) // Switching back must read the journal and not grant more retries.
	try(e, newHead, b2)
	wantRetries(t, hub, r, a1, a2, b1, c1)
	e.Close()
	e = open(RetryPerCommit)
	try(e, oldHead, RunAttempt{10, 3})
	try(e, newHead, b2)
	e.Close()
	e = open(RetryPerCommit)
	try(e, newHead, RunAttempt{20, 3})
	try(e, oldHead, RunAttempt{11, 1}) // Same exhausted SHA, even with a different workflow.
	wantRetries(t, hub, r, a1, a2, b1, c1, b2)
}

func TestCommitBudgetKeepsPartialRoundsSeparateByHead(t *testing.T) {
	r, hub, dir := Repositories[1], newHub(), stateDir(t)
	s := ready(1)
	oldHead := s.Head
	a, b, c := RunAttempt{10, 1}, RunAttempt{20, 1}, RunAttempt{30, 1}
	s.CI, s.FailedRuns = "retryable", []RunAttempt{a, b}
	hub.add(r, 1, s)
	open := func() *Engine { return openTestEngineWithScope(t, dir, hub, "merge", all(r), RetryPerCommit) }
	e := open()
	hub.onWrite = func(_ context.Context, call call) error {
		if call.s.RunID == a.ID {
			s.Head, s.CI, s.FailedRuns = strings.Repeat("a", 40), "pending", nil
			hub.update(r, s)
		}
		return nil
	}
	pass(t, e)
	s.CI, s.FailedRuns = "retryable", []RunAttempt{c}
	hub.update(r, s)
	pass(t, e)
	e.Close()
	e = open()
	s.Head, s.CI, s.FailedRuns = oldHead, "pending", []RunAttempt{b}
	hub.update(r, s)
	pass(t, e) // Only finish the previously frozen round for this exact head and base.
	pass(t, e)
	wantRetries(t, hub, r, a, c, b)
}

func TestObservePlanAndDurablePerPOSTLogs(t *testing.T) {
	r, hub := Repositories[0], newHub()
	s := ready(804)
	s.CI, s.FailedRuns = "retryable", []RunAttempt{{200, 3}, {100, 2}}
	hub.add(r, 1, s)
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	e := openTestEngine(t, "", hub, "observe", all(r))
	e.log = logger
	pass(t, e)
	e.Close()
	hub.want(t, r)
	var plan struct {
		Count int     `json:"planned_run_count"`
		IDs   []int64 `json:"planned_run_ids"`
	}
	if err := json.Unmarshal(logs.Bytes(), &plan); err != nil || plan.Count != 2 || !slices.Equal(plan.IDs, []int64{100, 200}) {
		t.Fatalf("invalid observe plan: %s (%v)", &logs, err)
	}
	logs.Reset()
	e = openTestEngine(t, stateDir(t), hub, "merge", all(r))
	e.log = logger
	pass(t, e)
	s.FailedRuns = []RunAttempt{{200, 4}}
	hub.update(r, s)
	pass(t, e)
	var runs []RunAttempt
	var rounds []int
	dec := json.NewDecoder(&logs)
	for {
		var ack struct {
			Msg, Repo, Head string
			PR, Round       int
			Max             int   `json:"max_rounds"`
			ID              int64 `json:"run_id"`
			Attempt         int   `json:"run_attempt"`
		}
		if err := dec.Decode(&ack); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if ack.Msg == "workflow rerun acknowledged" {
			if ack.Repo != r || ack.PR != s.Number || ack.Head != s.Head || ack.Max != 2 {
				t.Errorf("incomplete acknowledgement: %+v", ack)
			}
			rounds = append(rounds, ack.Round)
			runs = append(runs, RunAttempt{ack.ID, ack.Attempt})
		}
	}
	if !slices.Equal(rounds, []int{1, 1, 2}) || !slices.Equal(runs, []RunAttempt{{100, 2}, {200, 3}, {200, 4}}) {
		t.Fatalf("logged rounds %v runs %v", rounds, runs)
	}
}

func TestRetryRoundCompletesBeforeApprovalAndMerge(t *testing.T) {
	r, other, hub := Repositories[0], Repositories[1], newHub()
	a, b, c := RunAttempt{11, 3}, RunAttempt{22, 1}, RunAttempt{33, 2}
	s := ready(1)
	s.CI, s.FailedRuns = "retryable", []RunAttempt{c, a, b, a}
	s.OwnApproval, s.ReviewDecision, s.MergeReady = false, "REVIEW_REQUIRED", false
	hub.add(r, 1, s)
	hub.add(r, 2, ready(2))
	hub.add(other, 1, ready(3))
	hub.onWrite = func(_ context.Context, call call) error {
		if call.kind == retry {
			// The requested run is now pending. Its still-failed siblings
			// belong to the same round and must not wait for another poll.
			s.CI = "pending"
			s.FailedRuns = slices.DeleteFunc(slices.Clone(s.FailedRuns), func(run RunAttempt) bool {
				return run.ID == call.s.RunID
			})
			hub.update(r, s)
		}
		return nil
	}
	e := openTestEngine(t, stateDir(t), hub, "merge", map[string]map[int]bool{r: {0: true}, other: {0: true}})
	pass(t, e)
	wantRetries(t, hub, r, a, b, c)
	pass(t, e)
	hub.want(t, r, "retry:1", "retry:1", "retry:1")
	hub.want(t, other, "merge:3")

	s.CI = "green"
	hub.update(r, s)
	pass(t, e)
	hub.want(t, r, "retry:1", "retry:1", "retry:1", "approve:1")
	s.OwnApproval, s.ReviewDecision, s.MergeReady = true, "APPROVED", true
	hub.update(r, s)
	pass(t, e)
	hub.want(t, r, "retry:1", "retry:1", "retry:1", "approve:1", "merge:1", "merge:2")
}
