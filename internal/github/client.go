// Package github implements the queue's GitHub.com boundary. It never fetches
// URLs supplied by PRs, clones repositories, or executes repository content.
//
// Authenticated observation needs metadata, contents, pull requests, checks,
// commit statuses and Actions read access. Rebase posts a PR issue comment
// (pull requests or issues write); Retry requires Actions write. Approve uses
// a separate pull requests write credential; Merge requires contents write.
// Do not give the installation an admin or ruleset bypass role.
//
// GitHub's review and squash endpoints accept the head SHA, not the base SHA.
// The worker rechecks master's tip and the tested head before dispatch. If the
// base advances after that read, GitHub enforces the repository's merge rules.
// Rebase and retry have no atomic revision precondition; the caller owns
// deduplication and retry budgets, including ambiguous outcomes after a write.
// RetryFailedCI proves at most 32 distinct attempts using at most 96 extra
// REST reads per inspection (run details, attempt jobs and outage annotations).
// Before reserving one failed-jobs POST it rechecks the selected run once more.
//
// A rate limit pauses new requests across all workers, without replaying the
// request or discarding a successful response that used the last quota unit.
// Callers can schedule their next pass with RetryAt.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/JaydipGabani/dependabot-queue/internal/queue"
)

const (
	pageSize    = 100
	maxPages    = 32
	maxResponse = 8 << 20
)

var (
	errInvalid  = errors.New("invalid or incomplete GitHub response")
	errChanged  = errors.New("GitHub snapshot changed; inspect again")
	errPolicy   = errors.New("GitHub mutation preconditions not met")
	errReadOnly = errors.New("anonymous GitHub client is read-only")
)

// Pin both the spelling and database identity; never construct a URL from an
// arbitrary repository or from a redirect after a repository move.
var repoIDs = map[string]int64{
	"open-policy-agent/gatekeeper":         154894457,
	"open-policy-agent/gatekeeper-library": 191437603,
	"open-policy-agent/cert-controller":    277551323,
	"open-policy-agent/frameworks":         173843668,
}

type source = func(context.Context) (string, error)

type Policy struct {
	AllowAutoMergeApproval bool // A review may release an existing GitHub auto-merge request.
	AllDependabotPaths     bool // Use verified commit provenance rather than a changed-file allowlist.
	MaintainerRebase       bool // Send only the fixed rebase command as the verified maintainer.
	RetryFailedCI          bool // Allow bounded rounds of verified failed Actions jobs, not just runner outages.
	RepositoryCI           bool // Use the target repository's applicable checks instead of a static job list.
}

type Client struct {
	installation, reviewer source
	reviewerLogin          string
	required               map[string][]string
	policy                 Policy
	api                    string
	http                   *http.Client
	cooldown               cooldown
}

var _ queue.GitHub = (*Client)(nil)

// New takes token suppliers, not ambient credentials. A nil installation
// enables public REST GETs only. The delegated credential submits reviews and,
// only with MaintainerRebase, the fixed rebase command.
// Required contexts are exact, case-sensitive check-run names by full repo name.
func New(installation, reviewer func(context.Context) (string, error), reviewerLogin string, required map[string][]string, policy Policy) *Client {
	if !loginPattern.MatchString(reviewerLogin) {
		reviewerLogin = ""
	}
	c := &Client{
		installation: installation, reviewer: reviewer, reviewerLogin: reviewerLogin,
		required: make(map[string][]string), api: "https://api.github.com", policy: policy,
		http: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 64 << 10,
				TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 60 * time.Second,
			},
		},
	}
	for repo := range repoIDs {
		if names := required[repo]; !policy.RepositoryCI && ValidRequiredChecks(names) {
			c.required[repo] = slices.Clone(names)
		}
	}
	return c
}

func (c *Client) request(ctx context.Context, method, path string, auth source, body, out any, want int, beforeWrite func() error) (http.Header, error) {
	if method != http.MethodGet && (c.installation == nil || auth == nil) {
		return nil, errReadOnly
	}
	// The fixed GraphQL query is a read despite its HTTP verb.
	if beforeWrite == nil && method != http.MethodGet && !(method == http.MethodPost && path == "/graphql") {
		return nil, errReservation
	}
	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, errors.New("cannot encode GitHub request")
		}
		payload = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.api+path, payload)
	if err != nil {
		return nil, errors.New("invalid GitHub request")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != nil {
		if err := c.checkCooldown(ctx); err != nil {
			return nil, err
		}
		token, err := auth(ctx)
		if err != nil || len(token) == 0 || len(token) > 8192 || strings.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			return nil, errors.New("GitHub credential unavailable")
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	// Another worker can exhaust the quota while this one obtains its token.
	// Do not reserve a write that the client already knows it cannot dispatch.
	if err := c.checkCooldown(ctx); err != nil {
		return nil, err
	}
	if beforeWrite != nil {
		if err := beforeWrite(); err != nil {
			return nil, err
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("GitHub transport failed")
	}
	defer resp.Body.Close()
	received := time.Now()
	limited := c.cooldown.observeHTTP(received, resp)
	if resp.StatusCode != want {
		// Neither API errors nor token suppliers' errors are safe to log.
		if limited {
			return nil, fmt.Errorf("%w (HTTP %d)", errRateLimited, resp.StatusCode)
		}
		return nil, fmt.Errorf("GitHub %s returned HTTP %d", method, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return nil, errInvalid
	}
	if path == "/graphql" && c.cooldown.observeGraphQL(received, resp.Header, data, limited) {
		return nil, errRateLimited
	}
	if out != nil && (bytes.Equal(bytes.TrimSpace(data), []byte("null")) || json.Unmarshal(data, out) != nil) {
		return nil, errInvalid
	}
	c.cooldown.succeeded(received)
	return resp.Header, nil
}

type reader struct {
	*Client
	ctx  context.Context
	repo string
}

func (c *Client) reader(ctx context.Context, repo string) (reader, error) {
	if repoIDs[repo] == 0 {
		return reader{}, errors.New("repository not allowed")
	}
	return reader{c, ctx, repo}, nil
}

func (r reader) get(path string, out any) (http.Header, error) {
	return r.request(r.ctx, http.MethodGet, "/repos/"+r.repo+path, r.installation, nil, out, http.StatusOK, nil)
}

// Links are completeness hints, never request targets. GitHub also emits
// /repositories/<id>/... links. Rebuild each request using the original filters.
func (r reader) hasNext(path string, page int, h http.Header) (bool, error) {
	next, later := false, false
	for _, value := range h.Values("Link") {
		for part := range strings.SplitSeq(value, ",") {
			link, rel, ok := strings.Cut(strings.TrimSpace(part), ";")
			if !ok || !strings.HasPrefix(link, "<") || !strings.HasSuffix(link, ">") {
				return false, errInvalid
			}
			u, err := url.Parse(link[1 : len(link)-1])
			if err != nil || u.Scheme+"://"+u.Host != r.api || u.User != nil || u.Fragment != "" || u.RawPath != "" ||
				(u.Path != "/repos/"+r.repo+path && u.Path != "/repositories/"+strconv.FormatInt(repoIDs[r.repo], 10)+path) {
				return false, errInvalid
			}
			p, err := strconv.Atoi(u.Query().Get("page"))
			if err != nil || p < 1 {
				return false, errInvalid
			}
			switch strings.TrimSpace(rel) {
			case `rel="next"`:
				if p != page+1 || next {
					return false, errInvalid
				}
				next = true
			case `rel="last"`:
				later = p > page
			case `rel="prev"`, `rel="first"`:
			default:
				return false, errInvalid
			}
		}
	}
	if later && !next {
		return false, errInvalid
	}
	return next, nil
}

// fetch returns a projected page, its advertised total (-1 for bare arrays),
// and the response headers. Never return a prefix on failure or at the cap.
func pages[T any](r reader, path string, q url.Values, fetch func(string) ([]T, int, http.Header, error)) ([]T, error) {
	if q == nil {
		q = url.Values{}
	}
	q.Set("per_page", strconv.Itoa(pageSize))
	var all []T
	total := -1
	for page := 1; page <= maxPages; page++ {
		q.Set("page", strconv.Itoa(page))
		items, n, h, err := fetch(path + "?" + q.Encode())
		if err != nil {
			return nil, err
		}
		if items == nil || len(items) > pageSize || n > maxPages*pageSize || (page > 1 && total != n) {
			return nil, errInvalid
		}
		total = n
		all = append(all, items...)
		next, err := r.hasNext(path, page, h)
		if err != nil || (next && len(items) == 0) || (total >= 0 && (len(all) > total || (next && len(all) == total))) {
			return nil, errInvalid
		}
		if !next && (len(items) < pageSize || len(all) == total) {
			if total >= 0 && len(all) != total {
				return nil, errInvalid
			}
			return all, nil
		}
	}
	return nil, errors.New("GitHub pagination limit exceeded")
}

func list[T any](r reader, path string, q url.Values) ([]T, error) {
	return pages(r, path, q, func(path string) ([]T, int, http.Header, error) {
		var items []T
		h, err := r.get(path, &items)
		return items, -1, h, err
	})
}
