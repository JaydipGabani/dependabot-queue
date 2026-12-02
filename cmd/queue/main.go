package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/JaydipGabani/dependabot-queue/internal/auth"
	"github.com/JaydipGabani/dependabot-queue/internal/github"
	"github.com/JaydipGabani/dependabot-queue/internal/queue"
)

//go:embed required.json
var defaultChecks []byte

func target(repo string) bool {
	for _, r := range queue.Repositories {
		if r == repo {
			return true
		}
	}
	return false
}

func selection(mode, candidates string, all bool) (map[string]map[int]bool, error) {
	if mode != "observe" && mode != "approve" && mode != "merge" {
		return nil, errors.New("mode must be observe, approve, or merge")
	}
	if all && candidates != "" || mode != "observe" && !all && candidates == "" {
		return nil, errors.New("choose either an explicit candidate list or --all-eligible; writes require a selection")
	}
	if candidates == "" && !all {
		return nil, nil
	}
	s := make(map[string]map[int]bool)
	if all {
		for _, r := range queue.Repositories {
			s[r] = map[int]bool{0: true}
		}
		return s, nil
	}
	for _, c := range strings.Split(candidates, ",") {
		r, number, _ := strings.Cut(c, "#")
		n, err := strconv.Atoi(number)
		if !target(r) || err != nil || n < 1 || strconv.Itoa(n) != number {
			return nil, errors.New("invalid candidate; use a canonical owner/repository#positive-number")
		}
		if s[r] == nil {
			s[r] = map[int]bool{}
		}
		s[r][n] = true
	}
	return s, nil
}

func checks(additions []byte) (map[string][]string, error) {
	var m map[string][]string
	if err := json.Unmarshal(defaultChecks, &m); err != nil || len(m) != len(queue.Repositories) {
		return nil, errors.New("invalid embedded check policy")
	}
	if additions != nil {
		var extra map[string][]string
		if err := json.Unmarshal(additions, &extra); err != nil || len(extra) == 0 {
			return nil, errors.New("expected a nonempty object of additional checks")
		}
		for repo, names := range extra {
			if !target(repo) || len(names) == 0 || len(names) > 256 {
				return nil, errors.New("invalid repository or number of additional checks")
			}
			for _, name := range names {
				if !slices.Contains(m[repo], name) {
					m[repo] = append(m[repo], name)
				}
			}
		}
	}
	for _, repo := range queue.Repositories {
		if !github.ValidRequiredChecks(m[repo]) {
			return nil, fmt.Errorf("invalid required checks for %s", repo)
		}
	}
	return m, nil
}

func run(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue", flag.ContinueOnError)
	fs.SetOutput(out)
	mode := fs.String("mode", "observe", "observe, approve (reviews only), or merge")
	candidates := fs.String("candidates", "", "comma-separated owner/repo#number entries; limits the pilot")
	all := fs.Bool("all-eligible", false, "explicitly process all eligible PRs within the four repositories")
	allPaths := fs.Bool("all-dependabot-paths", false, "allow any changed path on a verified Dependabot-only PR")
	maintainerRebase := fs.Bool("maintainer-rebase", false, "post the fixed Dependabot rebase command as the verified maintainer (merge only)")
	retryFailed := fs.Bool("retry-failed-ci", false, "retry verified failed GitHub Actions jobs in up to two rounds (writes only in merge mode)")
	retryScope := fs.String("retry-budget", string(queue.RetryPerPR), "scope of the two retry rounds: pr or commit (the PR head SHA)")
	repositoryCI := fs.Bool("repository-ci", false, "use repository-required and observed current-head checks instead of the embedded job list")
	state := fs.String("state", "/state", "private state directory; persistent storage required for writes")
	interval := fs.Duration("interval", 0, "time between passes; default 1m authenticated, 2h anonymous")
	once := fs.Bool("once", false, "perform one pass then exit")
	required := fs.String("required-checks", "", "optional JSON checks to add to the mandatory embedded policy")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *state == "" || *interval < 0 || (*interval != 0 && *interval < 15*time.Second) {
		return errors.New("invalid arguments or polling interval")
	}
	if *maintainerRebase && *mode != "merge" {
		return errors.New("--maintainer-rebase requires merge mode")
	}
	if *repositoryCI && *required != "" {
		return errors.New("--repository-ci cannot be combined with --required-checks")
	}
	pilot, err := selection(*mode, *candidates, *all)
	if err != nil {
		return err
	}
	var data []byte
	if *required != "" {
		f, err := os.Open(*required)
		if err != nil {
			return errors.New("cannot open required-checks file")
		}
		defer f.Close()
		data, err = io.ReadAll(io.LimitReader(f, 65537))
		if err != nil || len(data) > 65536 || len(bytes.TrimSpace(data)) == 0 {
			return errors.New("invalid required-checks file size")
		}
	}
	var req map[string][]string
	if !*repositoryCI {
		req, err = checks(data)
		if err != nil {
			return err
		}
	}
	log := slog.New(slog.NewJSONHandler(out, nil))
	inst, reviewer, login, err := auth.FromEnv(*mode, *maintainerRebase, log)
	if err != nil {
		return err
	}
	if *interval == 0 {
		*interval = time.Minute
		if inst == nil {
			*interval = 2 * time.Hour
		}
	}
	if inst == nil && !*once && *interval < time.Hour {
		return errors.New("anonymous polling requires at least 1h between passes; use a read-only installation token for minute polling")
	}
	client := github.New(inst, reviewer, login, req, github.Policy{
		AllowAutoMergeApproval: *mode == "merge",
		AllDependabotPaths:     *allPaths,
		MaintainerRebase:       *maintainerRebase,
		RetryFailedCI:          *retryFailed,
		RepositoryCI:           *repositoryCI,
	})
	engine, err := queue.Open(*state, client, *mode, log, pilot, queue.RetryScope(*retryScope))
	if err != nil {
		return err
	}
	defer engine.Close()
	log.Info("worker started", "mode", *mode, "authenticated", inst != nil, "interval", interval.String(), "all_dependabot_paths", *allPaths, "maintainer_rebase", *maintainerRebase, "retry_failed_ci", *retryFailed, "retry_budget", *retryScope, "repository_ci", *repositoryCI)
	for {
		passCtx, cancel := context.WithTimeout(ctx, 4*time.Minute)
		err = engine.Pass(passCtx)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			log.Error("poll incomplete", "error", err)
		} else {
			log.Info("poll complete", "mode", *mode)
		}
		if *once {
			return err
		}
		delay := *interval
		if retry := client.RetryAt(); !retry.IsZero() {
			delay = max(delay, time.Until(retry))
			log.Warn("poll deferred by GitHub rate limit", "resume_after", retry.UTC())
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
