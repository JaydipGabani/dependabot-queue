package queue

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type call struct {
	repo string
	kind action
	s    State
}

type fakeHub struct {
	mu      sync.Mutex
	lists   map[string][]Candidate
	states  map[string]map[int]State
	calls   []call
	onWrite func(context.Context, call) error
}

func newHub() *fakeHub {
	return &fakeHub{lists: make(map[string][]Candidate), states: make(map[string]map[int]State)}
}

func ready(n int) State {
	return State{Number: n, Head: fmt.Sprintf("%040x", n), Base: strings.Repeat("b", 40),
		Eligible: true, CI: "green", OwnApproval: true, ReviewDecision: "APPROVED", MergeReady: true}
}

// list order and creation time are deliberately independent.
func (f *fakeHub) add(repo string, created int64, s State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.states[repo] == nil {
		f.states[repo] = make(map[int]State)
	}
	f.lists[repo] = append(f.lists[repo], Candidate{s.Number, time.Unix(created, 0)})
	f.states[repo][s.Number] = s
}

func (f *fakeHub) update(repo string, s State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.states[repo][s.Number] = s
}

func (f *fakeHub) List(_ context.Context, repo string) ([]Candidate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{repo: repo, kind: "list"})
	return slices.Clone(f.lists[repo]), nil
}

func (f *fakeHub) Inspect(_ context.Context, repo string, n int) (State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{repo: repo, kind: "inspect", s: State{Number: n}})
	s, ok := f.states[repo][n]
	if !ok {
		return State{}, errors.New("unavailable")
	}
	return s, nil
}

func (f *fakeHub) send(ctx context.Context, repo string, s State, a action, beforeWrite func() error) error {
	if err := beforeWrite(); err != nil {
		return err
	}
	c := call{repo, a, s}
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	if f.onWrite != nil {
		return f.onWrite(ctx, c)
	}
	return nil
}

func (f *fakeHub) Rebase(ctx context.Context, r string, s State, beforeWrite func() error) error {
	return f.send(ctx, r, s, rebase, beforeWrite)
}
func (f *fakeHub) Retry(ctx context.Context, r string, s State, beforeWrite func() error) error {
	return f.send(ctx, r, s, retry, beforeWrite)
}
func (f *fakeHub) Approve(ctx context.Context, r string, s State, beforeWrite func() error) error {
	return f.send(ctx, r, s, approve, beforeWrite)
}
func (f *fakeHub) Merge(ctx context.Context, r string, s State, beforeWrite func() error) error {
	return f.send(ctx, r, s, merge, beforeWrite)
}

func (f *fakeHub) writes(repo string) []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.calls {
		if c.repo == repo && c.kind != "list" && c.kind != "inspect" {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeHub) want(t *testing.T, repo string, expected ...string) {
	t.Helper()
	var got []string
	for _, c := range f.writes(repo) {
		got = append(got, fmt.Sprintf("%s:%d", c.kind, c.s.Number))
	}
	if !slices.Equal(got, expected) {
		t.Fatalf("writes for %s: %v, want %v", repo, got, expected)
	}
}

func openTestEngine(t *testing.T, dir string, api GitHub, mode string, pilots map[string]map[int]bool) *Engine {
	t.Helper()
	return openTestEngineWithScope(t, dir, api, mode, pilots, RetryPerPR)
}

func openTestEngineWithScope(t *testing.T, dir string, api GitHub, mode string, pilots map[string]map[int]bool, scope RetryScope) *Engine {
	t.Helper()
	e, err := Open(dir, api, mode, slog.New(slog.NewTextHandler(io.Discard, nil)), pilots, scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	return e
}

func pass(t *testing.T, e *Engine) {
	t.Helper()
	if err := e.Pass(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func all(repo string) map[string]map[int]bool { return map[string]map[int]bool{repo: {0: true}} }

func stateDir(t *testing.T) string { return filepath.Join(t.TempDir(), "state") }

type mergeAdapter struct {
	*fakeHub
	merge func(func() error) error
}

func (a mergeAdapter) Merge(_ context.Context, _ string, _ State, beforeWrite func() error) error {
	return a.merge(beforeWrite)
}

func TestReservationContractFailsClosed(t *testing.T) {
	for _, fault := range []string{"missing", "repeated", "late after preflight error"} {
		t.Run(fault, func(t *testing.T) {
			dir, hub, r := stateDir(t), newHub(), Repositories[0]
			hub.add(r, 1, ready(1))
			var attempts int
			var late func() error
			api := mergeAdapter{hub, func(beforeWrite func() error) error {
				attempts++
				switch fault {
				case "repeated":
					if err := beforeWrite(); err != nil {
						return err
					}
					if err := beforeWrite(); err == nil {
						t.Error("granted two reservations")
					}
				case "late after preflight error":
					late = beforeWrite
					return errors.New("preflight failed")
				}
				return nil // deliberately report success without a valid dispatch
			}}
			e := openTestEngine(t, dir, api, "merge", all(r))
			if err := e.Pass(t.Context()); err == nil {
				t.Fatal("invalid acknowledgement accepted")
			}
			if late != nil && late() == nil {
				t.Fatal("a retained callback granted a reservation")
			}
			if err := e.Pass(t.Context()); err == nil || attempts != 1 {
				t.Fatalf("broken adapter was not stopped: %v, attempts=%d", err, attempts)
			}
			if err := e.Close(); err != nil {
				t.Fatal(err)
			}
			reopened := openTestEngine(t, dir, hub, "merge", all(r))
			writes := reopened.store.repos[r].PRs[1].Writes
			if fault == "repeated" {
				if len(writes) != 1 || writes[0].Confirmed {
					t.Fatalf("expected one durable unconfirmed intent: %+v", writes)
				}
			} else if len(writes) != 0 {
				t.Fatalf("created an intent outside dispatch: %+v", writes)
			}
		})
	}
}

func TestPilotAndModeValidation(t *testing.T) {
	r := Repositories[0]
	hub := newHub()
	for _, tc := range []struct {
		api   GitHub
		mode  string
		pilot map[string]map[int]bool
	}{
		{nil, "observe", nil}, {(*fakeHub)(nil), "observe", nil},
		{hub, "", nil}, {hub, "Merge", all(r)}, {hub, "merge", nil},
		{hub, "approve", map[string]map[int]bool{r: {0: false, 1: false}}},
		{hub, "merge", all("another/repo")}, {hub, "observe", all("another/repo")},
		{hub, "merge", map[string]map[int]bool{r: {-1: false, 0: true}}},
	} {
		if e, err := Open(t.TempDir(), tc.api, tc.mode, nil, tc.pilot, RetryPerPR); err == nil {
			e.Close()
			t.Fatalf("accepted invalid mode=%q pilot=%v api=%T", tc.mode, tc.pilot, tc.api)
		}
	}
	pilot := map[string]map[int]bool{r: {1: true, 2: false}, Repositories[1]: {0: true}}
	e := openTestEngine(t, stateDir(t), hub, "merge", pilot)
	pilot[r][0] = true
	pilot[Repositories[2]] = map[int]bool{0: true}
	for _, repo := range Repositories {
		hub.add(repo, 1, ready(1))
		if repo == r {
			outside := ready(2)
			outside.CI = "pending"
			hub.add(repo, 0, outside) // older, but not part of this pilot
		} else {
			hub.add(repo, 2, ready(2))
		}
	}
	pass(t, e)
	hub.want(t, r, "merge:1")
	hub.want(t, Repositories[1], "merge:1", "merge:2")
	hub.want(t, Repositories[2])
	hub.want(t, Repositories[3])
}

func TestObserveReportsEveryCandidateWithoutStateOrMutations(t *testing.T) {
	hub := newHub()
	for _, repo := range Repositories {
		p := ready(1)
		p.CI = "pending"
		hub.add(repo, 1, p)
		hub.add(repo, 2, State{Number: 2, Reason: "not Dependabot"})
		hub.add(repo, 3, ready(3))
	}
	var logs bytes.Buffer
	path := filepath.Join(t.TempDir(), "no-state")
	e, err := Open(path, hub, "observe", slog.New(slog.NewJSONHandler(&logs, nil)), nil, RetryPerPR)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	pass(t, e)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("observe touched state path: %v", err)
	}
	decisions := make(map[string][]string)
	d := json.NewDecoder(&logs)
	for {
		var m struct {
			Repo, Decision, Reason string
			PR                     int
		}
		if err := d.Decode(&m); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if m.Reason == "" {
			t.Fatal("decision omitted its reason")
		}
		decisions[m.Repo] = append(decisions[m.Repo], fmt.Sprintf("%d:%s", m.PR, m.Decision))
	}
	for _, repo := range Repositories {
		hub.want(t, repo)
		if want := []string{"1:wait", "2:skip", "3:merge"}; !slices.Equal(decisions[repo], want) {
			t.Fatalf("observe %s: %v, want %v", repo, decisions[repo], want)
		}
	}
}

func TestObservePilotBoundsGitHubReads(t *testing.T) {
	a, b, c := Repositories[0], Repositories[1], Repositories[2]
	for _, tc := range []struct {
		name  string
		pilot map[string]map[int]bool
		want  map[string][]string
	}{
		{"exact and whole repo", map[string]map[int]bool{a: {1: false, 2: true}, b: {0: true}, c: {1: false}},
			map[string][]string{a: {"list", "inspect:2"}, b: {"list", "inspect:1", "inspect:2"}}},
		{"explicit empty", map[string]map[int]bool{}, nil},
		{"false only", map[string]map[int]bool{a: {0: false}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := newHub()
			for _, repo := range Repositories {
				hub.add(repo, 1, ready(1))
				hub.add(repo, 2, ready(2))
			}
			pass(t, openTestEngine(t, "", hub, "observe", tc.pilot))
			got := make(map[string][]string)
			for _, c := range hub.calls {
				label := string(c.kind)
				if c.kind != "list" {
					label = fmt.Sprintf("%s:%d", c.kind, c.s.Number)
				}
				got[c.repo] = append(got[c.repo], label)
			}
			for _, repo := range Repositories {
				if !slices.Equal(got[repo], tc.want[repo]) {
					t.Errorf("%s: API calls %v, want %v", repo, got[repo], tc.want[repo])
				}
			}
		})
	}
}

func TestPendingAndManualOrderingAndFreshBaseAfterMerge(t *testing.T) {
	a, b := Repositories[0], Repositories[1]
	hub := newHub()
	pending, failed, young := ready(29), ready(99), ready(1)
	pending.CI = "pending"
	failed.CI, failed.Behind, failed.Reason = "failed", true, "compile"
	hub.add(a, 40, young)
	hub.add(a, 10, failed)
	hub.add(a, 20, State{Number: 55, Reason: "draft"})
	hub.add(a, 30, pending)
	hub.add(b, 10, ready(3))
	hub.onWrite = func(_ context.Context, c call) error {
		if c.repo == a && c.s.Number == 29 && c.kind == merge {
			young.Base, young.Behind = strings.Repeat("c", 40), true
			hub.update(a, young)
		}
		return nil
	}
	pilot := map[string]map[int]bool{a: {0: true}, b: {0: true}}
	e := openTestEngine(t, stateDir(t), hub, "merge", pilot)
	pass(t, e)
	hub.want(t, a)
	hub.want(t, b, "merge:3")
	pending.CI = "green"
	hub.update(a, pending)
	pass(t, e)
	hub.want(t, a, "merge:29", "rebase:1")
	if got := hub.writes(a)[1].s.Base; got != young.Base {
		t.Fatalf("stale base for next PR: %q", got)
	}
	failed.CI, failed.Behind = "green", false
	hub.update(a, failed) // a maintainer fixed the same head's check
	pass(t, e)
	hub.want(t, a, "merge:29", "rebase:1", "merge:99")
}

func TestFourRepositoriesCanWriteIndependently(t *testing.T) {
	hub := newHub()
	pilot := make(map[string]map[int]bool)
	for _, r := range Repositories {
		pilot[r] = map[int]bool{1: true}
		hub.add(r, 1, ready(1))
	}
	arrived, release := make(chan string, len(Repositories)), make(chan struct{})
	hub.onWrite = func(ctx context.Context, c call) error {
		arrived <- c.repo
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	e := openTestEngine(t, stateDir(t), hub, "merge", pilot)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Pass(ctx) }()
	seen := map[string]bool{}
	for len(seen) < len(Repositories) {
		select {
		case r := <-arrived:
			seen[r] = true
		case <-ctx.Done():
			t.Fatalf("only %v entered a GitHub write before release", seen)
		}
	}
	if err := e.Pass(ctx); err == nil {
		t.Fatal("accepted overlapping pass")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestApproveOnlyNeverRepairsOrMerges(t *testing.T) {
	r, hub := Repositories[0], newHub()
	for n := 1; n <= 7; n++ {
		s := ready(n)
		switch n {
		case 1:
			s.Conflict = true
		case 2:
			s.CI, s.RunID, s.RunAttempt = "transient", 55, 1
		case 3:
			s.CI = "missing"
		case 4:
			s.ReviewDecision = "CHANGES_REQUESTED"
		case 5, 7:
			s.OwnApproval, s.ReviewDecision, s.MergeReady = false, "REVIEW_REQUIRED", false
		} // #6 already has effective approval
		hub.add(r, int64(n), s)
	}
	dir := stateDir(t)
	e := openTestEngine(t, dir, hub, "approve", all(r))
	pass(t, e)
	hub.want(t, r, "approve:5", "approve:7")
	e.Close()
	e = openTestEngine(t, dir, hub, "approve", all(r))
	pass(t, e)
	hub.want(t, r, "approve:5", "approve:7")
}

func TestNativeAutoMergeHoldsOnlyItsRepositoryUntilClosed(t *testing.T) {
	r, other, hub := Repositories[0], Repositories[1], newHub()
	native := ready(1)
	native.AutoMergeMethod = "REBASE"
	native.OwnApproval, native.ReviewDecision, native.MergeReady = false, "REVIEW_REQUIRED", false
	hub.add(r, 1, native)
	hub.add(r, 2, ready(2))
	hub.add(other, 1, ready(3))
	e := openTestEngine(t, stateDir(t), hub, "merge", map[string]map[int]bool{r: {0: true}, other: {0: true}})
	pass(t, e)
	hub.want(t, r, "approve:1")
	hub.want(t, other, "merge:3")
	native.OwnApproval, native.ReviewDecision, native.MergeReady = true, "APPROVED", true
	hub.update(r, native)
	pass(t, e)
	hub.want(t, r, "approve:1")
	hub.lists[r] = hub.lists[r][1:] // GitHub, not the worker, completed the native merge.
	pass(t, e)
	hub.want(t, r, "approve:1", "merge:2")
}

func TestMergeRequiresFreshHeadEffectiveReviewAndCleanState(t *testing.T) {
	r, hub := Repositories[0], newHub()
	s := ready(1)
	s.OwnApproval, s.ReviewDecision, s.MergeReady = false, "REVIEW_REQUIRED", false
	hub.add(r, 1, s)
	dir := stateDir(t)
	e := openTestEngine(t, dir, hub, "merge", all(r))
	pass(t, e)
	hub.want(t, r, "approve:1") // an accepted review is not permission to merge
	h1 := s.Head
	e.Close()
	e = openTestEngine(t, dir, hub, "merge", all(r))
	s.Head, s.CI, s.ReviewDecision, s.MergeReady = strings.Repeat("d", 40), "pending", "APPROVED", true
	hub.update(r, s)
	pass(t, e)
	hub.want(t, r, "approve:1")
	s.CI = "green" // someone else's approval on the new head is insufficient
	hub.update(r, s)
	pass(t, e)
	hub.want(t, r, "approve:1", "approve:1")
	for _, review := range []struct {
		own, clean bool
		decision   string
	}{{true, true, "REVIEW_REQUIRED"}, {true, false, "APPROVED"}, {false, true, "APPROVED"}, {true, true, ""}} {
		s.OwnApproval, s.MergeReady, s.ReviewDecision = review.own, review.clean, review.decision
		hub.update(r, s)
		pass(t, e)
		hub.want(t, r, "approve:1", "approve:1")
	}
	s.OwnApproval, s.MergeReady, s.ReviewDecision = true, true, "APPROVED"
	hub.update(r, s)
	pass(t, e)
	pass(t, e) // even if a just-merged PR is still listed
	hub.want(t, r, "approve:1", "approve:1", "merge:1")
	got := hub.writes(r)
	if got[0].s.Head != h1 || got[1].s.Head != s.Head || got[2].s.Head != s.Head {
		t.Fatalf("wrong head bound to review/merge calls: %+v", got)
	}
}

func TestPersistentRetryBudgetAndRunAttemptDedup(t *testing.T) {
	r, hub := Repositories[2], newHub()
	s := ready(10)
	s.CI, s.RunID, s.RunAttempt = "transient", 800, 1
	hub.add(r, 1, s)
	hub.add(r, 2, ready(20))
	dir := stateDir(t)
	e := openTestEngine(t, dir, hub, "merge", all(r))
	pass(t, e)
	pass(t, e)
	hub.want(t, r, "retry:10")
	e.Close()
	e = openTestEngine(t, dir, hub, "merge", all(r))
	s.Head = strings.Repeat("e", 40)
	hub.update(r, s)
	pass(t, e) // same run/attempt, despite a different head
	hub.want(t, r, "retry:10")
	s.RunAttempt++
	hub.update(r, s)
	pass(t, e)
	hub.want(t, r, "retry:10", "retry:10")
	got := hub.writes(r)
	if got[0].s.RunID != 800 || got[0].s.RunAttempt != 1 || got[1].s.RunID != 800 || got[1].s.RunAttempt != 2 {
		t.Fatalf("wrong rerun identities: %+v", got)
	}
	oldList := hub.lists[r]
	hub.lists[r] = nil // closed or temporarily absent
	pass(t, e)
	e.Close()
	e = openTestEngine(t, dir, hub, "merge", all(r))
	hub.lists[r] = oldList
	s.Head, s.RunID, s.RunAttempt = strings.Repeat("f", 40), 801, 1
	hub.update(r, s)
	pass(t, e)
	hub.want(t, r, "retry:10", "retry:10", "merge:20")
}

func TestStalledRebaseYieldsQueueAndNeverRepeatsPair(t *testing.T) {
	r, hub := Repositories[1], newHub()
	s := ready(3)
	s.CI = "missing"
	hub.add(r, 1, s)
	hub.add(r, 2, ready(2))
	dir := stateDir(t)
	e := openTestEngine(t, dir, hub, "merge", all(r))
	start := time.Unix(1_800_000_000, 0)
	now := start
	e.now = func() time.Time { return now }
	pass(t, e)
	e.Close()
	e = openTestEngine(t, dir, hub, "merge", all(r))
	e.now = func() time.Time { return now }
	now = start.Add(10*time.Minute - time.Nanosecond)
	pass(t, e)
	hub.want(t, r, "rebase:3")
	now = now.Add(time.Nanosecond)
	pass(t, e)
	hub.want(t, r, "rebase:3", "merge:2")
	old := s
	s.Base = strings.Repeat("a", 40)
	hub.update(r, s)
	pass(t, e)
	s.Head = strings.Repeat("c", 40)
	hub.update(r, s)
	pass(t, e)
	hub.update(r, old)
	pass(t, e)
	hub.want(t, r, "rebase:3", "merge:2", "rebase:3", "rebase:3")
}

func TestRecoverStalledInstallationRebaseOnce(t *testing.T) {
	for _, confirmed := range []bool{true, false} {
		t.Run(fmt.Sprintf("legacy-confirmed-%v", confirmed), func(t *testing.T) {
			r, hub, dir := Repositories[1], newHub(), stateDir(t)
			s := ready(8)
			s.Behind, s.CI = true, "pending"
			hub.add(r, 1, s)
			now := time.Unix(1_800_000_000, 0)
			open := func() *Engine {
				e := openTestEngine(t, dir, hub, "merge", all(r))
				e.now = func() time.Time { return now }
				return e
			}
			legacy := open()
			if confirmed {
				pass(t, legacy)
			} else {
				hub.onWrite = func(context.Context, call) error { return errors.New("lost response") }
				if err := legacy.Pass(t.Context()); err == nil {
					t.Fatal("expected an ambiguous command dispatch")
				}
				hub.onWrite = nil
			}
			legacy.Close()
			hub.want(t, r, "rebase:8")

			s.MaintainerRebase = true
			hub.update(r, s)
			e := open()
			now = now.Add(10*time.Minute - time.Nanosecond)
			pass(t, e)
			hub.want(t, r, "rebase:8")
			now = now.Add(time.Nanosecond)
			pass(t, e)
			if !confirmed {
				hub.want(t, r, "rebase:8") // Never replay an outcome-unknown legacy write.
				return
			}
			hub.want(t, r, "rebase:8", "rebase:8")
			if !hub.writes(r)[1].s.MaintainerRebase {
				t.Fatal("recovery did not use the authorized identity")
			}
			e.Close()
			e = open()
			now = now.Add(time.Hour)
			pass(t, e)
			s.MaintainerRebase = false
			hub.update(r, s)
			pass(t, e) // Switching back must not trigger a third comment.
			hub.want(t, r, "rebase:8", "rebase:8")
		})
	}
}

func TestMalformedAPIResponsesDoNotAuthorizeWrites(t *testing.T) {
	r, hub := Repositories[0], newHub()
	for n := 1; n <= 12; n++ {
		s := ready(n)
		switch n {
		case 1:
			s.Base = ""
		case 2:
			s.Head = strings.Repeat("0", 40)
		case 3:
			s.CI = "success-ish"
		case 4:
			s.ReviewDecision = "unknown"
		case 5:
			s.CI, s.RunID, s.RunAttempt = "transient", 1, 0
		case 6:
			s.CI, s.RunID, s.RunAttempt = "transient", -1, 1
		}
		hub.add(r, int64(n), s)
	}
	hub.states[r][7] = ready(12) // Inspect returned another (eligible) PR
	hub.lists[r][7].Created = time.Time{}
	hub.lists[r] = append(hub.lists[r], hub.lists[r][8], Candidate{0, time.Now()})
	delete(hub.states[r], 10) // inspection error
	e := openTestEngine(t, stateDir(t), hub, "merge", all(r))
	if err := e.Pass(t.Context()); err == nil {
		t.Fatal("malformed API data not surfaced")
	}
	hub.want(t, r, "merge:11", "merge:12")
}
