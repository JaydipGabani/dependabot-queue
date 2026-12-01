package github

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type cooldownTransport http.HandlerFunc

func (h cooldownTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	h(w, r)
	return w.Result(), nil
}

func TestCooldownStopsAllWorkersBeforeAuthentication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var tokens, calls atomic.Int32
		c := New(func(context.Context) (string, error) {
			tokens.Add(1)
			return "test-token", nil
		}, nil, "", nil, Policy{})
		reset := time.Now().Add(2 * time.Hour)
		c.http.Transport = cooldownTransport(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("X-RateLimit-Remaining", "0")
				w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
				w.Header().Set("Retry-After", "3600")
				http.Error(w, "private diagnostic", http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, "[]")
		})
		if _, err := c.List(t.Context(), testRepo); err == nil || strings.Contains(err.Error(), "private diagnostic") {
			t.Fatalf("expected a safe error for the first 403, got %v", err)
		}
		if got := c.RetryAt(); !got.Equal(reset) {
			t.Fatalf("RetryAt=%v; want later reset %v", got, reset)
		}
		var workers sync.WaitGroup
		for repo := range repoIDs {
			workers.Go(func() {
				if _, err := c.List(t.Context(), repo); err == nil {
					t.Errorf("worker for %s did not stop", repo)
				}
			})
		}
		workers.Wait()
		if tokens.Load() != 1 || calls.Load() != 1 {
			t.Fatalf("during cooldown: token calls=%d, HTTP calls=%d; want 1 each", tokens.Load(), calls.Load())
		}
		time.Sleep(time.Until(reset) - time.Nanosecond)
		if _, err := c.List(t.Context(), testRepo); err == nil || tokens.Load() != 1 || calls.Load() != 1 {
			t.Fatal("sent a request before the later deadline")
		}
		time.Sleep(time.Nanosecond)
		if got := c.RetryAt(); !got.IsZero() {
			t.Fatalf("expired RetryAt=%v; want zero", got)
		}
		if _, err := c.List(t.Context(), testRepo); err != nil || tokens.Load() != 2 || calls.Load() != 2 {
			t.Fatalf("did not resume at reset: tokens=%d calls=%d err=%v", tokens.Load(), calls.Load(), err)
		}
	})
}

func TestCooldownRateSignals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		reset := strconv.FormatInt(now.Add(2*time.Hour).Unix(), 10)
		date := now.Add(3 * time.Hour).UTC().Format(http.TimeFormat)
		graphReset := now.Add(4 * time.Hour).UTC().Format(time.RFC3339)
		f := newFixture()
		f.graphRepo["description"] = "API rate limit exceeded"
		repo, err := json.Marshal(f.graphRepo)
		if err != nil {
			t.Fatal(err)
		}
		graphData := `{"data":{"repository":` + string(repo)
		for _, tc := range []struct {
			name                    string
			status                  int
			remaining, retry, reset string
			graph                   bool
			body                    string
			wantError               bool
			delay                   time.Duration
		}{
			{"429 with later HTTP-date", 429, "10", date, reset, false, "private diagnostic", true, 3 * time.Hour},
			{"403 with only delay-seconds", 403, "10", "7200", "", false, "private diagnostic", true, 2 * time.Hour},
			{"403 secondary with no deadline", 403, "", "", "", false, `{"message":"You have exceeded a secondary rate limit. private diagnostic"}`, true, time.Minute},
			{"403 ordinary with routine headers", 403, "10", "", reset, false, `{"message":"Resource not accessible by integration: private diagnostic"}`, true, 0},
			{"403 reset alone", 403, "", "", reset, false, `{"message":"Forbidden: private diagnostic"}`, true, 0},
			{"200 last REST request succeeds", 200, "0", "", reset, false, `[]`, false, 2 * time.Hour},
			{"200 last GraphQL request succeeds", 200, "0", "", reset, true, graphData + `}}`, false, 2 * time.Hour},
			{"GraphQL primary rejection", 200, "0", "", reset, true, `{"errors":[{"message":"private diagnostic"}]}`, true, 2 * time.Hour},
			{"GraphQL secondary rejection", 200, "10", "", "", true, `{"errors":[{"type":"RATE_LIMITED","message":"private diagnostic"}]}`, true, time.Minute},
			{"GraphQL retry-after on error", 200, "10", date, reset, true, `{"errors":[{"message":"private diagnostic"}]}`, true, 3 * time.Hour},
			{"GraphQL quota in data", 200, "", "", "", true, graphData + `,"rateLimit":{"remaining":0,"resetAt":"` + graphReset + `"}}}`, false, 4 * time.Hour},
			{"GraphQL errors with partial data", 200, "0", date, reset, true, `{"errors":[{"extensions":{"code":"RATE_LIMITED"}}],"data":{"rateLimit":{"remaining":0,"resetAt":"` + graphReset + `"}}}`, true, 4 * time.Hour},
			{"GraphQL repository text is not a signal", 200, "10", "", reset, true, graphData + `}}`, false, 0},
			{"GraphQL ordinary error", 200, "10", "", reset, true, `{"errors":[{"type":"FORBIDDEN","message":"private diagnostic"}]}`, true, 0},
		} {
			c := New(func(context.Context) (string, error) { return "test-token", nil }, nil, "review-user", map[string][]string{testRepo: {"build"}}, Policy{})
			var calls int
			c.http.Transport = cooldownTransport(func(w http.ResponseWriter, r *http.Request) {
				path := strings.TrimPrefix(r.URL.Path, "/repos/"+testRepo)
				if tc.graph && path != "/graphql" && path != "/pulls" {
					_ = json.NewEncoder(w).Encode(f.routes[path])
					return
				}
				calls++
				if calls > 1 {
					_, _ = io.WriteString(w, "[]")
					return
				}
				for k, v := range map[string]string{"X-RateLimit-Remaining": tc.remaining, "Retry-After": tc.retry, "X-RateLimit-Reset": tc.reset} {
					if v != "" {
						w.Header().Set(k, v)
					}
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			var err error
			if tc.graph {
				s, inspectErr := c.Inspect(t.Context(), testRepo, 7)
				err = inspectErr
				if err == nil && !s.MergeReady {
					t.Errorf("%s: lost successful GraphQL data", tc.name)
				}
			} else {
				_, err = c.List(t.Context(), testRepo)
			}
			if (err != nil) != tc.wantError || err != nil && strings.Contains(err.Error(), "private diagnostic") {
				t.Errorf("%s: unexpected response error %v", tc.name, err)
			}
			at := c.RetryAt()
			_, err = c.List(t.Context(), testRepo)
			if tc.delay == 0 {
				if !at.IsZero() || err != nil || calls != 2 {
					t.Errorf("%s: spurious cooldown %v; calls=%d err=%v", tc.name, at, calls, err)
				}
			} else if !at.Equal(now.Add(tc.delay)) || !errors.Is(err, errRateLimited) || calls != 1 {
				t.Errorf("%s: retry at %v; want %v; calls=%d err=%v", tc.name, at, now.Add(tc.delay), calls, err)
			}
		}
	})
}

func TestCooldownUndeclaredDeadlineBacksOffAndRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(nil, nil, "", nil, Policy{})
		deny := true
		c.http.Transport = cooldownTransport(func(w http.ResponseWriter, _ *http.Request) {
			if deny {
				w.Header().Set("Retry-After", "999999999999999999999invalid")
				w.Header().Set("X-RateLimit-Reset", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = io.WriteString(w, "[]")
		})
		for _, minutes := range []time.Duration{1, 2, 4, 8, 15, 15} {
			_, err := c.List(t.Context(), testRepo)
			if !errors.Is(err, errRateLimited) || time.Until(c.RetryAt()) != minutes*time.Minute {
				t.Fatalf("want %v-minute backoff; RetryAt=%v err=%v", minutes, c.RetryAt(), err)
			}
			time.Sleep(minutes * time.Minute)
		}
		deny = false
		if _, err := c.List(t.Context(), testRepo); err != nil {
			t.Fatalf("recovery: %v", err)
		}
		deny = true
		if _, err := c.List(t.Context(), testRepo); !errors.Is(err, errRateLimited) || time.Until(c.RetryAt()) != time.Minute {
			t.Fatalf("new incident inherited an old backoff: RetryAt=%v err=%v", c.RetryAt(), err)
		}
	})
}

func TestCooldownLongDeclaredDelayDoesNotWrap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(nil, nil, "", nil, Policy{})
		c.http.Transport = cooldownTransport(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "10000000000")
			w.WriteHeader(http.StatusTooManyRequests)
		})
		_, err := c.List(t.Context(), testRepo)
		if !errors.Is(err, errRateLimited) || c.RetryAt().Unix()-time.Now().Unix() != 10_000_000_000 {
			t.Fatalf("shortened long declared delay: RetryAt=%v err=%v", c.RetryAt(), err)
		}
	})
}

func TestCooldownLearnedDuringTokenFetchStopsDispatch(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var tokens, calls atomic.Int32
	c := New(func(context.Context) (string, error) {
		if tokens.Add(1) == 1 {
			close(started)
			<-release
		}
		return "test-token", nil
	}, nil, "", nil, Policy{})
	c.http.Transport = cooldownTransport(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	})
	done := make(chan error, 1)
	go func() {
		_, err := c.List(t.Context(), testRepo)
		done <- err
	}()
	<-started
	_, err := c.List(t.Context(), "open-policy-agent/frameworks")
	close(release)
	if late := <-done; !errors.Is(err, errRateLimited) || !errors.Is(late, errRateLimited) || calls.Load() != 1 {
		t.Fatalf("dispatched after token acquisition during cooldown: calls=%d err=%v late=%v", calls.Load(), err, late)
	}
}

func TestCooldownKeepsLatestInFlightDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(nil, nil, "", nil, Policy{})
		now := time.Now()
		started, done := make(chan chan int, 4), make(chan error, 4)
		c.http.Transport = cooldownTransport(func(w http.ResponseWriter, _ *http.Request) {
			reply := make(chan int)
			started <- reply
			if delay := <-reply; delay != 0 {
				w.Header().Set("Retry-After", strconv.Itoa(delay))
				w.WriteHeader(http.StatusTooManyRequests)
			} else {
				_, _ = io.WriteString(w, "[]")
			}
		})
		for repo := range repoIDs {
			go func() {
				_, err := c.List(t.Context(), repo)
				done <- err
			}()
		}
		var replies []chan int
		for range repoIDs {
			replies = append(replies, <-started)
		}
		for i, delay := range []int{600, 900, 60, 0} {
			replies[i] <- delay
			err := <-done
			want := now.Add(15 * time.Minute)
			if i == 0 {
				want = now.Add(10 * time.Minute)
			}
			if (err != nil) != (delay != 0) || !c.RetryAt().Equal(want) {
				t.Errorf("delay %d: RetryAt=%v, want %v; err=%v", delay, c.RetryAt(), want, err)
			}
		}
	})
}
