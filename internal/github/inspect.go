package github

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/JaydipGabani/dependabot-queue/internal/queue"
)

var (
	shaPattern = regexp.MustCompile(`^[a-f0-9]{40}$`)
	depRef     = regexp.MustCompile(`^dependabot/[a-zA-Z0-9_@+./-]+$`)
)

type account struct {
	ID          int64
	Login, Type string
}

func (a account) dependabot() bool {
	return a.ID == 49699333 && a.Login == "dependabot[bot]" && a.Type == "Bot"
}

type repository struct {
	ID       int64
	FullName string `json:"full_name"`
}

func (r repository) matches(repo string) bool { return r.FullName == repo && r.ID == repoIDs[repo] }

type branch struct {
	Ref, SHA string
	Repo     repository
}

type pull struct {
	Number     int
	State      string
	Draft      *bool
	User       account
	Base, Head branch
	Created    time.Time `json:"created_at"`
	Files      int       `json:"changed_files"`
	Commits    int
	Mergeable  *bool
	MergeState string `json:"mergeable_state"`
}

func (p pull) candidate(repo string) bool {
	if p.Number < 1 || p.State != "open" || p.Draft == nil || *p.Draft || !p.User.dependabot() ||
		p.Base.Ref != "master" || !p.Base.Repo.matches(repo) || !p.Head.Repo.matches(repo) ||
		!shaPattern.MatchString(p.Base.SHA) || !shaPattern.MatchString(p.Head.SHA) ||
		len(p.Head.Ref) > 255 || !depRef.MatchString(p.Head.Ref) || strings.Contains(p.Head.Ref, "..") {
		return false
	}
	for part := range strings.SplitSeq(p.Head.Ref, "/") {
		if part == "" || part[0] == '.' || strings.HasSuffix(part, ".lock") || strings.HasSuffix(part, ".") {
			return false
		}
	}
	return true
}

// List does not rely on GitHub's page order as the queue's scheduling order.
func (c *Client) List(ctx context.Context, repo string) ([]queue.Candidate, error) {
	r, err := c.reader(ctx, repo)
	if err != nil {
		return nil, err
	}
	prs, err := list[pull](r, "/pulls", url.Values{"base": {"master"}, "state": {"open"}, "sort": {"created"}, "direction": {"asc"}})
	if err != nil {
		return nil, err
	}
	var candidates []queue.Candidate
	seen := map[int]bool{}
	for _, p := range prs {
		if p.Number <= 0 || seen[p.Number] {
			return nil, errInvalid
		}
		seen[p.Number] = true
		if p.candidate(repo) {
			if p.Created.IsZero() {
				return nil, errInvalid
			}
			candidates = append(candidates, queue.Candidate{Number: p.Number, Created: p.Created})
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Created.Equal(candidates[j].Created) {
			return candidates[i].Number < candidates[j].Number
		}
		return candidates[i].Created.Before(candidates[j].Created)
	})
	return candidates, nil
}

func pullPath(n int) string { return "/pulls/" + strconv.Itoa(n) }

func (r reader) pull(n int) (pull, error) {
	var p pull
	_, err := r.get(pullPath(n), &p)
	if err == nil && p.Number != n {
		err = errInvalid
	}
	return p, err
}

func (r reader) master() (string, error) {
	var ref struct {
		Ref    string
		Object struct{ Type, SHA string }
	}
	if _, err := r.get("/git/ref/heads/master", &ref); err != nil {
		return "", err
	}
	if ref.Ref != "refs/heads/master" || ref.Object.Type != "commit" || !shaPattern.MatchString(ref.Object.SHA) {
		return "", errInvalid
	}
	return ref.Object.SHA, nil
}

type comparison struct {
	Status   string
	Ahead    *int                 `json:"ahead_by"`
	Behind   *int                 `json:"behind_by"`
	Base     struct{ SHA string } `json:"base_commit"`
	Ancestor struct{ SHA string } `json:"merge_base_commit"`
	Files    []changedFile
}

func (r reader) compare(base, head string) (comparison, error) {
	var cmp comparison
	query := "?per_page=1"
	if r.policy.AllDependabotPaths {
		// GitHub includes the diff only on page one. The base, merge base and
		// ahead/behind counts are also available without downloading vendored patches.
		query += "&page=2"
	}
	_, err := r.get("/compare/"+base+"..."+head+query, &cmp)
	if err != nil {
		return cmp, err
	}
	if cmp.Base.SHA != base || !shaPattern.MatchString(cmp.Ancestor.SHA) || cmp.Ahead == nil || cmp.Behind == nil ||
		*cmp.Ahead < 0 || *cmp.Behind < 0 {
		return cmp, errInvalid
	}
	want := "identical"
	switch {
	case *cmp.Ahead > 0 && *cmp.Behind > 0:
		want = "diverged"
	case *cmp.Ahead > 0:
		want = "ahead"
	case *cmp.Behind > 0:
		want = "behind"
	}
	if cmp.Status != want || ((*cmp.Behind == 0) != (cmp.Ancestor.SHA == base)) {
		return cmp, errInvalid
	}
	return cmp, nil
}

type snapshot struct {
	queue.State
	canApprove bool
	failedRuns map[int64]workflowRun // Internal bookends for the final pre-dispatch read.
}

// Mergeability can veto green; it cannot clear a head-bound failure. If the
// mergeability calculation is still unknown, don't act on CI alone either.
func (s *snapshot) gateCI(known, allowsGreen bool) {
	stale := s.Behind || s.Conflict
	if stale && len(s.FailedRuns) > 0 {
		// The failed jobs are verified, but rerunning them would test the old base.
		s.CI, s.FailedRuns = "stale", nil
	}
	if s.CI != "failed" && ((!stale && !known) || (s.CI == "green" && (stale || !allowsGreen))) {
		s.CI, s.RunID, s.RunAttempt, s.FailedRuns = "pending", 0, 0, nil
	}
}

func (c *Client) Inspect(ctx context.Context, repo string, number int) (queue.State, error) {
	s, err := c.inspect(ctx, repo, number)
	if err != nil {
		return queue.State{}, err
	}
	return s.State, nil
}

func (c *Client) inspect(ctx context.Context, repo string, number int) (snapshot, error) {
	s := snapshot{State: queue.State{Number: number, CI: "missing", MaintainerRebase: c.policy.MaintainerRebase}}
	r, err := c.reader(ctx, repo)
	if err != nil || number < 1 || number > 1<<31-1 {
		return s, errPolicy
	}
	p, err := r.pull(number)
	if err != nil {
		return s, err
	}
	if !p.candidate(repo) {
		s.Reason = "not an open canonical Dependabot candidate"
		return s, nil
	}
	if p.Files < 1 {
		s.Reason = "no changed files reported"
		return s, nil
	}
	s.Head = p.Head.SHA
	s.Base, err = r.master()
	if err != nil {
		return s, err
	}
	cmp, err := r.compare(s.Base, s.Head)
	if err != nil {
		return s, err
	}
	if *cmp.Ahead != p.Commits || (p.Base.SHA != s.Base && *cmp.Behind == 0) {
		return s, errChanged
	}
	s.Behind = *cmp.Behind > 0 || p.MergeState == "behind"
	s.Conflict = p.MergeState == "dirty" || (p.Mergeable != nil && !*p.Mergeable)
	ok, err := r.verifiedCommits(p, cmp.Ancestor.SHA)
	if !ok || err != nil {
		s.Reason = "unverified or non-bot commit history"
		return s, err
	}
	if !c.policy.AllDependabotPaths {
		ok, err = r.safeFiles(p, s.Base, cmp.Files)
		if !ok || err != nil {
			s.Reason = "change outside dependency file policy"
			return s, err
		}
	}
	s.Eligible = true
	// A change of base does not erase a genuine failure on this head.
	if err := r.checkCI(p, &s, cmp.Ancestor.SHA); err != nil {
		return s, fmt.Errorf("head CI: %w", err)
	}
	knownMerge := p.Mergeable != nil && (p.MergeState == "clean" || p.MergeState == "blocked" || p.MergeState == "unstable" || p.MergeState == "has_hooks")
	s.gateCI(knownMerge, p.MergeState != "unstable")

	if c.installation != nil {
		if err := r.reviewState(p, &s); err != nil {
			return s, fmt.Errorf("review state: %w", err)
		}
	} else {
		// No GraphQL access and no authoritative review or merge decision.
		// Bookend the paginated reads, including when master advances without
		// changing the pull request's head.
		tip, err := r.master()
		if err != nil {
			return s, err
		}
		end, err := r.pull(number)
		if err != nil {
			return s, err
		}
		if tip != s.Base || !end.candidate(repo) || end.Head != p.Head || end.Base != p.Base ||
			end.Files != p.Files || end.Commits != p.Commits || end.MergeState != p.MergeState ||
			(end.Mergeable == nil) != (p.Mergeable == nil) || (end.Mergeable != nil && *end.Mergeable != *p.Mergeable) {
			return s, errChanged
		}
		s.Reason = "anonymous observation; review and merge authority unavailable"
	}
	return s, nil
}

type prCommit struct {
	SHA               string
	Parents           []struct{ SHA string }
	Author, Committer account
	Commit            struct {
		Message      string
		Verification struct {
			Verified                   bool
			Reason, Signature, Payload string
		}
	}
}

func (r reader) verifiedCommits(p pull, ancestor string) (bool, error) {
	// GitHub caps the PR commits endpoint at 250.
	if p.Commits < 1 || p.Commits > 250 {
		return false, nil
	}
	commits, err := list[prCommit](r, pullPath(p.Number)+"/commits", nil)
	if err != nil {
		return false, err
	}
	if len(commits) != p.Commits {
		return false, errInvalid
	}
	prev := ancestor
	for _, c := range commits {
		if !shaPattern.MatchString(c.SHA) || len(c.Parents) != 1 || c.Parents[0].SHA != prev || c.SHA == prev ||
			!c.Author.dependabot() || (!c.Committer.dependabot() && c.Committer != (account{ID: 19864447, Login: "web-flow", Type: "User"})) ||
			!c.Commit.Verification.Verified || c.Commit.Verification.Reason != "valid" || c.Commit.Verification.Signature == "" ||
			c.Commit.Verification.Payload == "" || c.Commit.Message == "" {
			return false, nil
		}
		for line := range strings.SplitSeq(c.Commit.Message, "\n") {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "co-authored-by") {
				return false, nil
			}
		}
		prev = c.SHA
	}
	return prev == p.Head.SHA, nil
}
