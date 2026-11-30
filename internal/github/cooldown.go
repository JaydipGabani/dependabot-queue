package github

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

var errRateLimited = errors.New("GitHub rate limited")

type cooldown struct {
	mu      sync.Mutex
	until   time.Time
	backoff time.Duration
}

// RetryAt returns the earliest time another GitHub request may start, or zero
// if there is no active cooldown. It is shared by all workers and credentials.
// Without a usable server deadline, retries back off from one to 15 minutes.
func (c *Client) RetryAt() time.Time {
	g := &c.cooldown
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Now().Before(g.until) {
		return g.until
	}
	return time.Time{}
}

func (c *Client) checkCooldown(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !c.RetryAt().IsZero() {
		return errRateLimited
	}
	return nil
}

func (g *cooldown) succeeded(received time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	// Healthy responses already in flight cannot lift a newer embargo.
	if !received.Before(g.until) {
		g.until = time.Time{}
		g.backoff = 0
	}
}

func (g *cooldown) hold(now time.Time, h http.Header, until time.Time) {
	for _, v := range h.Values("Retry-After") {
		v = strings.TrimSpace(v)
		at, ok := secondsAfter(now, v)
		if !ok {
			at, _ = http.ParseTime(v)
		}
		if at.After(until) {
			until = at
		}
	}
	for _, v := range h.Values("X-RateLimit-Reset") {
		if at, ok := secondsAfter(time.Unix(0, 0), strings.TrimSpace(v)); ok && at.After(until) {
			until = at
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !until.After(now) {
		// Back off once per failed window, not once per in-flight worker.
		switch {
		case g.backoff == 0:
			g.backoff = time.Minute
		case !now.Before(g.until):
			g.backoff = min(2*g.backoff, 15*time.Minute)
		}
		until = now.Add(g.backoff)
	}
	if until.After(g.until) {
		g.until = until
	}
}

func secondsAfter(base time.Time, value string) (time.Time, bool) {
	if value == "" || strings.ContainsFunc(value, func(r rune) bool { return r < '0' || r > '9' }) {
		return time.Time{}, false
	}
	n, _ := strconv.ParseUint(value, 10, 64) // overflow returns MaxUint64
	if n <= math.MaxInt64/uint64(time.Second) {
		return base.Add(time.Duration(n) * time.Second), true
	}
	// Do not wrap a long server-declared delay into the past. Saturate only
	// if the deadline cannot be represented even in time.Time's seconds.
	last := int64(math.MaxInt64) + time.Time{}.Unix()
	if n > uint64(last-base.Unix()) {
		return time.Unix(last, 999999999), true
	}
	return time.Unix(base.Unix()+int64(n), int64(base.Nanosecond())), true
}

type rateResponse struct {
	Message string
	Errors  []struct {
		Type, Message string
		Extensions    struct{ Code string }
	}
	Data struct {
		RateLimit *struct {
			Remaining *int
			ResetAt   string
		}
	}
}

func (r rateResponse) denied() bool {
	if rateMessage(r.Message) {
		return true
	}
	for _, e := range r.Errors {
		if e.Type == "RATE_LIMITED" || e.Extensions.Code == "RATE_LIMITED" || rateMessage(e.Message) {
			return true
		}
	}
	return false
}

func rateMessage(message string) bool {
	s := strings.ToLower(strings.TrimSpace(message))
	return strings.HasPrefix(s, "api rate limit exceeded") ||
		strings.HasPrefix(s, "you have exceeded a secondary rate limit") ||
		strings.HasPrefix(s, "secondary rate limit exceeded") ||
		strings.HasPrefix(s, "you have triggered an abuse detection mechanism")
}

func (g *cooldown) observeHTTP(now time.Time, resp *http.Response) bool {
	h := resp.Header
	limited := strings.TrimSpace(h.Get("X-RateLimit-Remaining")) == "0" || resp.StatusCode == http.StatusTooManyRequests
	if !limited && resp.StatusCode == http.StatusForbidden {
		// A reset header alone is routine, including on permission failures.
		limited = h.Get("Retry-After") != ""
		if !limited {
			const maxError = 64 << 10
			b, err := io.ReadAll(io.LimitReader(resp.Body, maxError+1))
			var body rateResponse
			limited = err == nil && len(b) <= maxError && json.Unmarshal(b, &body) == nil && body.denied()
		}
	}
	if limited {
		g.hold(now, h, time.Time{})
	}
	return limited
}

// GraphQL also reports rate errors in HTTP 200 responses. Only inspect the
// protocol envelope, never strings in repository or pull request data.
func (g *cooldown) observeGraphQL(now time.Time, h http.Header, data []byte, limited bool) bool {
	var body rateResponse
	if json.Unmarshal(data, &body) != nil {
		return false
	}
	quota := body.Data.RateLimit
	exhausted := quota != nil && quota.Remaining != nil && *quota.Remaining == 0
	denied := body.denied() || len(body.Errors) > 0 && (limited || exhausted || h.Get("Retry-After") != "")
	if denied || exhausted {
		var reset time.Time
		if quota != nil {
			reset, _ = time.Parse(time.RFC3339, quota.ResetAt)
		}
		g.hold(now, h, reset)
	}
	return denied
}
