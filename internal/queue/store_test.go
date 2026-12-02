package queue

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOnlyOneWriterAndPrivateCheckpoints(t *testing.T) {
	r, hub, dir := Repositories[0], newHub(), stateDir(t)
	e := openTestEngine(t, dir, hub, "merge", all(r))
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("state directory: %v, %v", info, err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 5 {
		t.Fatalf("expected four checkpoints and an initialization marker: %v, %v", files, err)
	}
	for _, f := range files {
		info, err := f.Info()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("state file: %v, %v", info, err)
		}
	}
	if e2, err := Open(dir, hub, "approve", nil, all(r), RetryPerPR); err == nil {
		e2.Close()
		t.Fatal("second writer acquired the lock")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.Pass(t.Context()); err == nil {
		t.Fatal("closed engine accepted a pass")
	}
	openTestEngine(t, dir, hub, "approve", all(r))
}

func TestStateDirectoryMustBePrivateAndNotASymlink(t *testing.T) {
	r, hub := Repositories[0], newHub()
	dir := stateDir(t)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(dir), "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if got, err := Open(link, hub, "merge", nil, all(r), RetryPerPR); err == nil {
		got.Close()
		t.Fatal("followed a symlink to the state directory")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if got, err := Open(dir, hub, "merge", nil, all(r), RetryPerPR); err == nil {
		got.Close()
		t.Fatal("opened nonprivate directory")
	}
}

func TestCorruptOrIncompleteDirectoryNeverBootstraps(t *testing.T) {
	r, hub := Repositories[0], newHub()
	for _, tc := range []string{"bad JSON", "bad checksum", "swapped repo", "deleted", "lost journals", "public", "symlink"} {
		t.Run(tc, func(t *testing.T) {
			dir := stateDir(t)
			e := openTestEngine(t, dir, hub, "merge", all(r))
			path := e.store.path(r)
			e.Close()
			var err error
			switch tc {
			case "bad JSON":
				err = os.WriteFile(path, []byte("{"), 0600)
			case "bad checksum":
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				raw = bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1)
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "swapped repo":
				err = os.Rename(e.store.path(Repositories[1]), path)
			case "deleted":
				err = os.Remove(path)
			case "lost journals":
				for _, repo := range Repositories {
					if err := os.Remove(e.store.path(repo)); err != nil {
						t.Fatal(err)
					}
				}
			case "public":
				err = os.Chmod(path, 0644)
			case "symlink":
				if err = os.Remove(path); err == nil {
					err = os.Symlink(e.store.path(Repositories[2]), path)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := Open(dir, hub, "merge", nil, all(r), RetryPerPR); err == nil {
				got.Close()
				t.Fatal("opened damaged state for writing")
			}
			pass(t, openTestEngine(t, dir, hub, "observe", nil))
		})
	}
}

func TestStoreFailureLatchesAcrossRepositories(t *testing.T) {
	a, b := Repositories[0], Repositories[1]
	dir, hub := stateDir(t), newHub()
	pilots := map[string]map[int]bool{a: {1: true}, b: {1: true}}
	hub.add(a, 1, ready(1))
	e := openTestEngine(t, dir, hub, "merge", pilots)
	path := e.store.path(Repositories[2]) // even a non-pilot journal
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("null"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.Pass(t.Context()); err == nil {
		t.Fatal("live journal corruption not reported")
	}
	hub.want(t, a)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	hub.add(b, 1, ready(1))
	if err := e.Pass(t.Context()); err == nil {
		t.Fatal("worker reenabled itself after state was restored")
	}
	hub.want(t, a)
	hub.want(t, b)
}

func TestInconsistentRetryJournalRefusesWriter(t *testing.T) {
	r, hub, s := Repositories[0], newHub(), ready(1)
	start := record{Action: retryRound, Head: s.Head, Base: s.Base, At: time.Unix(1_800_000_000, 0), RunID: 1, Attempt: 1,
		Members: []RunAttempt{{1, 1}, {2, 1}}, Confirmed: true}
	member := record{Action: retryMember, Head: s.Head, Base: s.Base, At: start.At, RunID: 2, Attempt: 1, Confirmed: true}
	foreign := member
	foreign.RunID = 3
	stale := start
	stale.RunID, stale.Members = 3, []RunAttempt{{1, 1}, {3, 1}}
	legacy := member
	legacy.Action, legacy.RunID = retry, 4
	onCommit := func(runID int64, head string) record {
		r := legacy
		r.RunID, r.Head, r.RetryScope = runID, head, RetryPerCommit
		return r
	}
	invalidScope := legacy
	invalidScope.RetryScope = "unknown"
	for _, tc := range []struct {
		name   string
		writes []record
	}{
		{"orphan POST", []record{member}},
		{"unplanned target", []record{start, foreign}},
		{"duplicate POST", []record{start, member, member}},
		{"second plan with stale member", []record{start, stale}},
		{"prior round no longer active", []record{start, legacy, member}},
		{"unknown retry scope", []record{invalidScope}},
		{"third round on a returning head", []record{start, onCommit(4, s.Base), onCommit(5, s.Head), onCommit(6, s.Head)}},
		{"PR-wide third round after a scope switch", []record{onCommit(1, s.Base), onCommit(2, s.Head), legacy}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := stateDir(t)
			e := openTestEngine(t, dir, hub, "merge", all(r))
			j := e.store.repos[r]
			j.PRs[1] = history{Writes: tc.writes}
			if err := e.store.save(j); err != nil { // valid checksum, inconsistent intent history
				t.Fatal(err)
			}
			e.Close()
			if writer, err := Open(dir, hub, "merge", nil, all(r), RetryPerPR); err == nil {
				writer.Close()
				t.Fatal("opened inconsistent retry history")
			}
		})
	}
}

type onInspect struct {
	*fakeHub
	after func() error
}

func (h onInspect) Inspect(ctx context.Context, repo string, n int) (State, error) {
	s, err := h.fakeHub.Inspect(ctx, repo, n)
	if err == nil {
		err = h.after()
	}
	return s, err
}

func TestFailedReservationNeverDispatches(t *testing.T) {
	r, hub, dir := Repositories[0], newHub(), stateDir(t)
	hub.add(r, 1, ready(1))
	// The directory passes initial verification; fail persistence only at
	// the reservation boundary, after we have already obtained a green PR.
	api := onInspect{hub, func() error { return os.Chmod(dir, 0500) }}
	e := openTestEngine(t, dir, api, "merge", all(r))
	if err := e.Pass(t.Context()); err == nil {
		t.Fatal("reservation failure not surfaced")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	hub.want(t, r)
}

func TestFailedAcknowledgementLeavesDurableIntent(t *testing.T) {
	r, hub, dir := Repositories[0], newHub(), stateDir(t)
	hub.add(r, 1, ready(1))
	hub.add(r, 2, ready(2))
	e := openTestEngine(t, dir, hub, "merge", all(r))
	hub.onWrite = func(_ context.Context, _ call) error {
		// GitHub accepts the call, but we lose the ability to persist its ACK.
		return os.Chmod(dir, 0500)
	}
	if err := e.Pass(t.Context()); err == nil {
		t.Fatal("persisting acknowledgement should have failed")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	hub.want(t, r, "merge:1")
	if err := e.Pass(t.Context()); err == nil {
		t.Fatal("failed acknowledgement did not disable writes")
	}
	e.Close()
	hub.onWrite = nil
	e = openTestEngine(t, dir, hub, "merge", all(r))
	pass(t, e)
	hub.want(t, r, "merge:1", "merge:2")
}

func TestUncertainWritesQuarantineOnlyThatPR(t *testing.T) {
	r := Repositories[0]
	for _, kind := range []action{approve, retry, rebase, merge} {
		t.Run(string(kind), func(t *testing.T) {
			dir, hub := stateDir(t), newHub()
			s := ready(1)
			switch kind {
			case approve:
				s.OwnApproval = false
			case rebase:
				s.Behind = true
			case retry:
				s.CI, s.RunID, s.RunAttempt = "transient", 42, 1
			}
			hub.add(r, 1, s)
			hub.add(r, 2, ready(2))
			hub.onWrite = func(_ context.Context, c call) error {
				if c.s.Number == 1 {
					return errors.New("lost response")
				}
				return nil
			}
			e := openTestEngine(t, dir, hub, "merge", all(r))
			if err := e.Pass(t.Context()); err == nil {
				t.Fatal("unknown outcome not surfaced")
			}
			hub.want(t, r, string(kind)+":1", "merge:2")
			e.Close()
			s = ready(1)
			s.Head = strings.Repeat("f", 40)
			hub.update(r, s)
			hub.onWrite = nil
			e = openTestEngine(t, dir, hub, "merge", all(r))
			pass(t, e)
			hub.want(t, r, string(kind)+":1", "merge:2")
		})
	}
}

func TestProcessCrashAfterReservation(t *testing.T) {
	// The child exits from inside the fake API before returning any result.
	// Its defers don't run, just as on a container restart.
	const key = "QUEUE_TEST_CRASH_DIR"
	r, hub := Repositories[3], newHub()
	s := ready(2)
	s.OwnApproval = false
	hub.add(r, 1, s)
	if dir := os.Getenv(key); dir != "" {
		if os.Getenv("QUEUE_TEST_EXPECT_BUSY") == "yes" {
			if e, err := Open(dir, hub, "merge", nil, all(r), RetryPerPR); err == nil {
				e.Close()
				t.Fatal("second process acquired writer lock")
			}
			return
		}
		hub.onWrite = func(_ context.Context, _ call) error {
			os.Exit(87)
			return nil
		}
		pass(t, openTestEngine(t, dir, hub, "merge", all(r)))
		t.Fatal("child did not exit at the send boundary")
	}
	dir := stateDir(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	child := func(busy string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProcessCrashAfterReservation$")
		cmd.Env = append(os.Environ(), key+"="+dir, "QUEUE_TEST_EXPECT_BUSY="+busy)
		return cmd.CombinedOutput()
	}
	e := openTestEngine(t, dir, hub, "merge", all(r))
	if output, err := child("yes"); err != nil {
		t.Fatalf("checking process lock: %v: %s", err, output)
	}
	e.Close()
	output, err := child("no")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 87 {
		t.Fatalf("child %v: %s", err, output)
	}
	// Even a new green head isn't evidence that it is safe to repeat the
	// crashed writer's action. Other PRs resume without operator intervention.
	s.Head = strings.Repeat("a", 40)
	hub.update(r, s)
	hub.add(r, 2, ready(3))
	pass(t, openTestEngine(t, dir, hub, "merge", all(r)))
	hub.want(t, r, "merge:3")
}
