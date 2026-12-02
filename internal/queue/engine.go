package queue

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"sync"
	"time"
)

// Keep our own value copy: changing the exported discovery list must not grant
// the worker permission to contact a fifth repository.
var fixedRepos = Repositories

type Engine struct {
	api        GitHub
	mode       string
	retryScope RetryScope
	log        *slog.Logger
	pilot      map[string]map[int]bool
	store      *store
	now        func() time.Time

	pass   sync.Mutex
	closed bool
}

// Open constructs a queue for the four fixed repositories. Observe needs no
// state directory and never writes to GitHub or disk. A nil pilot observes
// all four repositories; a non-nil pilot bounds reads to its selection.
// Approve and merge need an exclusive, persistent 0700 directory and a
// nonempty pilot. Positive numbers select individual PRs; true at number
// zero selects ALL eligible PRs in that repository. Only --all-eligible should
// set that sentinel. False entries grant nothing. The pilot is copied.
func Open(dir string, api GitHub, mode string, log *slog.Logger, pilot map[string]map[int]bool, retryScope RetryScope) (*Engine, error) {
	if api == nil || nilValue(reflect.ValueOf(api)) {
		return nil, errors.New("queue: a GitHub implementation is required")
	}
	switch mode {
	case "observe", "approve", "merge":
	default:
		return nil, fmt.Errorf("queue: unsupported mode %q", mode)
	}
	if retryScope != RetryPerPR && retryScope != RetryPerCommit {
		return nil, errors.New("queue: retry budget must be pr or commit")
	}
	selected := maps.Clone(pilot) // preserve nil (unbounded observe) vs. explicitly empty
	for repo, numbers := range pilot {
		if !slices.Contains(fixedRepos[:], repo) {
			return nil, fmt.Errorf("queue: repository %q is outside the fixed list", repo)
		}
		anyEnabled := false
		for n, enabled := range numbers {
			if n < 0 {
				return nil, fmt.Errorf("queue: invalid pilot PR number %d", n)
			}
			anyEnabled = anyEnabled || enabled
		}
		if anyEnabled {
			selected[repo] = maps.Clone(numbers)
		} else {
			delete(selected, repo)
		}
	}
	if log == nil {
		log = slog.Default()
	}
	e := &Engine{api: api, mode: mode, log: log, pilot: selected, retryScope: retryScope, now: time.Now}
	if mode != "observe" {
		if len(selected) == 0 {
			return nil, errors.New("queue: write mode requires an explicit pilot")
		}
		st, err := openStore(dir)
		if err != nil {
			return nil, err
		}
		e.store = st
	}
	return e, nil
}

func nilValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

// Pass polls each repository independently. Overlapping passes are rejected;
// a caller can cancel a pass using ctx. Read failures are retried on a future
// pass; a failed write is NOT safe to retry solely because it returned an error.
func (e *Engine) Pass(ctx context.Context) error {
	if ctx == nil {
		return errors.New("queue: missing context")
	}
	if !e.pass.TryLock() {
		return errors.New("queue: pass already active or engine closing")
	}
	defer e.pass.Unlock()
	if e.closed {
		return errors.New("queue: engine closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.store != nil {
		if err := e.store.verify(); err != nil {
			return err
		}
	}
	var wg sync.WaitGroup
	var errs [len(fixedRepos)]error
	for i, repo := range fixedRepos {
		wg.Go(func() { errs[i] = e.poll(ctx, repo) })
	}
	wg.Wait()
	return errors.Join(ctx.Err(), errors.Join(errs[:]...))
}

// Close waits for an active pass before releasing its process lock.
func (e *Engine) Close() error {
	e.pass.Lock()
	defer e.pass.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if e.store != nil {
		return e.store.dir.Close()
	}
	return nil
}

func (e *Engine) poll(ctx context.Context, repo string) error {
	pilot := e.pilot[repo]
	observe := e.mode == "observe"
	readAll := observe && e.pilot == nil
	if !readAll && len(pilot) == 0 {
		return nil
	}
	list, err := e.api.List(ctx, repo)
	if err != nil {
		return fmt.Errorf("list %s: %w", repo, err)
	}
	list = slices.Clone(list)
	slices.SortFunc(list, func(a, b Candidate) int {
		if d := a.Created.Compare(b.Created); d != 0 {
			return d
		}
		return cmp.Compare(a.Number, b.Number)
	})
	count := make(map[int]int, len(list))
	for _, c := range list {
		count[c.Number]++
	}
	var errs []error
	var blockedBy int
	for _, c := range list {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		n := c.Number
		l := e.log.With("mode", e.mode, "repo", repo, "pr", n)
		if n <= 0 || c.Created.IsZero() || count[n] != 1 {
			l.Warn("queue decision", "reason", "invalid or duplicate list entry")
			errs = append(errs, fmt.Errorf("%s#%d: invalid or duplicate list entry", repo, n))
			continue
		}
		if !readAll && !pilot[0] && !pilot[n] {
			if !observe {
				l.Info("queue decision", "reason", "outside pilot")
			}
			continue
		}
		s, err := e.inspect(ctx, repo, n)
		if err != nil {
			l.Warn("queue decision", "reason", "inspection failed")
			errs = append(errs, err)
			continue
		}
		var h history
		if e.store != nil {
			h = e.store.repos[repo].PRs[n]
		}
		now := e.now().UTC()
		d := decide(e.mode, e.retryScope, s, h, now)
		l = l.With("head", s.Head, "base", s.Base, "ci", s.CI)
		if s.Behind || s.Conflict {
			l = l.With("behind", s.Behind, "conflict", s.Conflict)
		}
		if s.AutoMergeMethod != "" {
			l = l.With("auto_merge_method", s.AutoMergeMethod)
		}
		if blockedBy != 0 {
			l = l.With("behind_pr", blockedBy)
		}
		if observe && len(d.targets) != 0 {
			ids := make([]int64, 0, len(d.targets))
			for _, target := range d.targets {
				ids = append(ids, target.ID)
			}
			l = l.With("planned_run_count", len(ids), "planned_run_ids", ids)
		}
		l.Info("queue decision", "decision", d.kind, "reason", d.reason, "detail", s.Reason)
		if observe {
			// Show every candidate, including those behind the simulated front.
			if blockedBy == 0 && d.kind != skip && d.kind != manual {
				blockedBy = n
			}
			continue
		}
		switch d.kind {
		case skip:
			continue
		case manual:
			// Remember the latest manual reason, but always Inspect again: CI
			// can recover on the very same head after a maintainer's rerun.
			if err := e.store.note(repo, s, d.reason); err != nil {
				return errors.Join(append(errs, err)...)
			}
			continue
		case wait:
			return errors.Join(errs...)
		}
		if err := e.issue(ctx, repo, s, d); err != nil {
			errs = append(errs, err)
			if err := e.store.health(); err != nil {
				break
			}
			// A preflight failure can be re-inspected; an unknown outcome
			// quarantines this PR, not its entire repository.
			continue
		}
		if d.kind == rebase {
			l.Info("rebase comment posted", "maintainer_rebase", s.MaintainerRebase)
		}
		if d.kind == merge || (d.kind == approve && e.mode == "approve") {
			// Never prefetch the next snapshot. A merge may have changed its base.
			continue
		}
		break // Wait for fresh evidence on a subsequent pass.
	}
	return errors.Join(errs...)
}

func (e *Engine) inspect(ctx context.Context, repo string, n int) (State, error) {
	if err := ctx.Err(); err != nil {
		return State{}, err
	}
	s, err := e.api.Inspect(ctx, repo, n)
	if err == nil {
		err = validateState(n, &s)
	}
	if err != nil {
		return State{}, fmt.Errorf("inspect %s#%d: %w", repo, n, err)
	}
	return s, nil
}

func (e *Engine) issue(ctx context.Context, repo string, s State, d decision) error {
	for {
		if err := e.issueOne(ctx, repo, s, d); err != nil {
			return err
		}
		if len(d.targets) <= 1 {
			return nil
		}
		// A sibling can be rerun by a human, disappear, or turn green while
		// our POST is in flight. Only drain this round, with fresh evidence.
		next, err := e.inspect(ctx, repo, s.Number)
		if err != nil {
			return err
		}
		s = next
		d = decide(e.mode, e.retryScope, s, e.store.repos[repo].PRs[s.Number], e.now().UTC())
		if d.kind != retryMember {
			return nil
		}
	}
}

func (e *Engine) issueOne(ctx context.Context, repo string, s State, d decision) error {
	kind := d.kind
	allowed := e.pilot[repo]
	if s.Number <= 0 || (!allowed[0] && !allowed[s.Number]) ||
		(e.mode != "merge" && !(e.mode == "approve" && kind == approve)) {
		return errors.New("queue: write outside configured mode or pilot")
	}
	var send func(context.Context, string, State, func() error) error
	switch kind {
	case approve:
		send = e.api.Approve
	case merge:
		send = e.api.Merge
	case retry, retryRound, retryMember:
		if len(d.targets) == 0 {
			return errors.New("queue: retry without a selected run")
		}
		s.RunID, s.RunAttempt = d.targets[0].ID, d.targets[0].Attempt
		s.RetryContinuation = kind == retryMember
		send = e.api.Retry
	case rebase:
		send = e.api.Rebase
	default:
		return fmt.Errorf("queue: unexpected action %q", kind)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var mu sync.Mutex
	canReserve := true
	var reserved bool
	var reserveErr error
	err := send(ctx, repo, s, func() error {
		mu.Lock()
		defer mu.Unlock()
		if !canReserve {
			reserveErr = e.store.disable(errors.New("adapter repeated or retained a write reservation"))
			return reserveErr
		}
		canReserve = false
		if reserveErr = ctx.Err(); reserveErr != nil {
			return reserveErr
		}
		r := record{Action: kind, Head: s.Head, Base: s.Base, At: e.now().UTC()}
		if kind == rebase && s.MaintainerRebase {
			r.Action = maintainerRebase
		}
		if len(d.targets) != 0 {
			r.RunID, r.Attempt = s.RunID, s.RunAttempt
			if e.retryScope == RetryPerCommit {
				r.RetryScope = RetryPerCommit
			}
			if kind == retryRound {
				r.Members = d.targets
			}
		}
		reserveErr = e.store.reserve(repo, s.Number, r)
		reserved = reserveErr == nil
		return reserveErr
	})
	mu.Lock()
	defer mu.Unlock()
	canReserve = false
	if err == nil && !reserved {
		return e.store.disable(errors.Join(errors.New("adapter reported success without a write reservation"), reserveErr))
	}
	if reserveErr != nil {
		err = reserveErr // Never acknowledge a rejected or repeated callback.
	}
	if err != nil {
		if !reserved {
			return fmt.Errorf("%s %s#%d: not dispatched: %w", kind, repo, s.Number, err)
		}
		return fmt.Errorf("%s %s#%d: outcome unknown; manual reconciliation required: %w", kind, repo, s.Number, err)
	}
	if err := e.store.confirm(repo, s.Number); err != nil {
		return err
	}
	if len(d.targets) != 0 {
		e.log.Info("workflow rerun acknowledged", "repo", repo, "pr", s.Number, "head", s.Head,
			"retry_budget", e.retryScope, "round", d.round, "max_rounds", maxRetryRounds, "run_id", s.RunID, "run_attempt", s.RunAttempt)
	}
	return nil
}
