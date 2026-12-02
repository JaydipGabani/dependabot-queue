package queue

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const (
	maxJournalBytes = 16 << 20
	markerName      = ".queue-initialized"
	markerValue     = "dependabot-queue journals v1\n"
)

type record struct {
	Action     action       `json:"action"`
	Head       string       `json:"head"`
	Base       string       `json:"base"`
	At         time.Time    `json:"at"`
	RunID      int64        `json:"run_id,omitempty"`
	Attempt    int          `json:"attempt,omitempty"`
	RetryScope RetryScope   `json:"retry_scope,omitempty"`
	Members    []RunAttempt `json:"members,omitempty"`
	Confirmed  bool         `json:"confirmed"`
}

type manualNote struct {
	Head   string `json:"head"`
	Base   string `json:"base"`
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
}

type history struct {
	Writes     []record    `json:"writes,omitempty"`
	LastManual *manualNote `json:"last_manual,omitempty"`
}

type journal struct {
	Version int             `json:"version"`
	Repo    string          `json:"repository"`
	PRs     map[int]history `json:"prs"`
	hash    [sha256.Size]byte
}

type envelope struct {
	State  json.RawMessage `json:"state"`
	SHA256 string          `json:"sha256"`
}

type store struct {
	dir   *os.File // flock the directory inode; never replace or unlink a lock file
	repos map[string]*journal

	// Only local journal I/O and the failure latch are serialized, never GitHub.
	mu     sync.Mutex
	failed error
}

func openStore(path string) (_ *store, err error) {
	if path == "" {
		return nil, errors.New("queue: write mode requires a dedicated state directory")
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			dir.Close()
		}
	}()
	s := &store{dir: dir, repos: make(map[string]*journal)}
	if err := s.checkDir(); err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, fmt.Errorf("queue: exclusive state lock unavailable: %w", err)
	}
	names, err := dir.Readdirnames(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	fresh := len(names) == 0
	if fresh {
		// Another process may have created this directory just before dying.
		// Sync its entry under the writer lock even if our Mkdir saw EEXIST.
		parent, err := os.Open(filepath.Dir(path))
		if err != nil {
			return nil, err
		}
		if err := errors.Join(parent.Sync(), parent.Close()); err != nil {
			return nil, err
		}
	} else if err := s.checkMarker(); err != nil {
		return nil, err
	}
	for _, repo := range fixedRepos {
		if fresh {
			j := &journal{Version: 1, Repo: repo, PRs: make(map[int]history)}
			if err := s.save(j); err != nil {
				return nil, err
			}
			s.repos[repo] = j
			continue
		}
		// A nonempty directory must contain ALL four checkpoints. A missing
		// one may have held a write intent or prior retry rounds.
		raw, err := readPrivate(s.path(repo))
		if err != nil {
			return nil, fmt.Errorf("queue: incomplete or unreadable state for %s: %w", repo, err)
		}
		j, err := decodeJournal(raw, repo)
		if err != nil {
			return nil, fmt.Errorf("queue: corrupt state for %s: %w", repo, err)
		}
		s.repos[repo] = j
	}
	if fresh {
		// Bulk loss of the *.json files is NOT a fresh installation.
		if err := s.replace(filepath.Join(path, markerName), []byte(markerValue)); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *store) checkMarker() error {
	raw, err := readPrivate(filepath.Join(s.dir.Name(), markerName))
	if err != nil {
		return fmt.Errorf("queue: missing or unreadable state initialization marker: %w", err)
	}
	if string(raw) != markerValue {
		return errors.New("queue: invalid state initialization marker")
	}
	return nil
}

func (s *store) path(repo string) string {
	// repo always comes from fixedRepos. Their base names are unique.
	return filepath.Join(s.dir.Name(), filepath.Base(repo)+".json")
}

func (s *store) checkDir() error {
	held, err := s.dir.Stat()
	if err != nil {
		return err
	}
	cur, err := os.Lstat(s.dir.Name())
	if err != nil {
		return err
	}
	if !os.SameFile(cur, held) || !cur.IsDir() || cur.Mode().Perm() != 0700 {
		return errors.New("queue: state must be a dedicated, stable 0700 directory")
	}
	return nil
}

func readPrivate(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, errors.New("journal must be a regular 0600 file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxJournalBytes+1))
	if len(raw) > maxJournalBytes {
		return nil, errors.New("journal exceeds size limit")
	}
	return raw, err
}

func strictJSON(raw []byte, dest any) error {
	if !json.Valid(raw) {
		return errors.New("invalid JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(dest)
}

func decodeJournal(raw []byte, repo string) (*journal, error) {
	var e envelope
	if err := strictJSON(raw, &e); err != nil {
		return nil, err
	}
	hash := sha256.Sum256(e.State)
	if e.SHA256 != hex.EncodeToString(hash[:]) {
		return nil, errors.New("journal checksum mismatch")
	}
	var j journal
	if err := strictJSON(e.State, &j); err != nil {
		return nil, err
	}
	if j.Version != 1 || j.Repo != repo || j.PRs == nil {
		return nil, errors.New("wrong schema version, repository or missing PR map")
	}
	for n, h := range j.PRs {
		if n <= 0 {
			return nil, errors.New("invalid PR key")
		}
		if err := h.validate(); err != nil {
			return nil, err
		}
	}
	j.hash = sha256.Sum256(raw)
	return &j, nil
}

func (h history) validate() error {
	var retries retryHistory
	for i := range h.Writes {
		r := &h.Writes[i]
		if !sha(r.Head) || !sha(r.Base) || r.At.IsZero() || (!r.Confirmed && i != len(h.Writes)-1) {
			return errors.New("invalid write intent")
		}
		switch r.Action {
		case rebase, maintainerRebase, approve, merge:
			if len(r.Members) != 0 || r.RetryScope != "" {
				return errors.New("unexpected retry data on a non-retry intent")
			}
		case retry, retryRound, retryMember:
			if err := retries.add(r); err != nil {
				return err
			}
		default:
			return errors.New("unknown journal action")
		}
	}
	return nil
}

func (s *store) health() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failed
}

func (s *store) disable(err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.disableLocked(err)
}

func (s *store) disableLocked(err error) error {
	if s.failed == nil {
		s.failed = fmt.Errorf("queue: writes disabled; reconcile persisted state before restarting: %w", err)
	}
	return s.failed
}

func (s *store) unchanged(j *journal) error {
	raw, err := readPrivate(s.path(j.Repo))
	if err != nil {
		return err
	}
	if sha256.Sum256(raw) != j.hash {
		return fmt.Errorf("journal for %s changed outside this process", j.Repo)
	}
	return nil
}

func (s *store) verify() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verifyLocked()
}

func (s *store) verifyLocked() error {
	if s.failed != nil {
		return s.failed
	}
	if err := s.checkDir(); err != nil {
		return s.disableLocked(err)
	}
	if err := s.checkMarker(); err != nil {
		return s.disableLocked(err)
	}
	for _, j := range s.repos {
		if err := s.unchanged(j); err != nil {
			return s.disableLocked(err)
		}
	}
	return nil
}

func (s *store) reserve(repo string, n int, r record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyLocked(); err != nil {
		return err
	}
	j := s.repos[repo]
	h := j.PRs[n]
	h.Writes = append(h.Writes, r)
	if err := h.validate(); err != nil {
		return s.disableLocked(err)
	}
	j.PRs[n] = h
	return s.persistLocked(j)
}

func (s *store) confirm(repo string, n int) error {
	j := s.repos[repo]
	writes := j.PRs[n].Writes
	writes[len(writes)-1].Confirmed = true
	return s.save(j)
}

func (s *store) note(repo string, st State, reason string) error {
	j := s.repos[repo]
	h := j.PRs[st.Number]
	n := manualNote{Head: st.Head, Base: st.Base, Reason: reason, Detail: st.Reason}
	if h.LastManual != nil && *h.LastManual == n {
		return nil
	}
	h.LastManual = &n
	j.PRs[st.Number] = h
	return s.save(j)
}

func (s *store) save(j *journal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		return s.failed
	}
	if err := s.checkDir(); err != nil {
		return s.disableLocked(err)
	}
	if _, exists := s.repos[j.Repo]; exists {
		if err := s.unchanged(j); err != nil {
			return s.disableLocked(err)
		}
	}
	return s.persistLocked(j)
}

func (s *store) persistLocked(j *journal) error {
	payload, err := json.Marshal(j)
	if err != nil {
		return s.disableLocked(err)
	}
	hash := sha256.Sum256(payload)
	raw, err := json.Marshal(envelope{State: payload, SHA256: hex.EncodeToString(hash[:])})
	if err != nil {
		return s.disableLocked(err)
	}
	if len(raw) >= maxJournalBytes {
		return s.disableLocked(errors.New("journal size limit; history will not be silently pruned"))
	}
	raw = append(raw, '\n')
	if err := s.replace(s.path(j.Repo), raw); err != nil {
		return s.disableLocked(err)
	}
	j.hash = sha256.Sum256(raw)
	return nil
}

func (s *store) replace(path string, raw []byte) error {
	f, err := os.CreateTemp(s.dir.Name(), ".queue-*.next")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return s.dir.Sync()
}
