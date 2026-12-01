package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestListAllPagesDropsLookalikesAndSorts(t *testing.T) {
	for _, tc := range []string{"complete", "forbidden page", "cross-origin next", "skips a page", "missing next"} {
		t.Run(tc, func(t *testing.T) {
			c := New(nil, nil, "", nil, Policy{})
			template := newFixture().pr
			pr := func(number int, date string) obj {
				p := maps.Clone(template)
				p["number"], p["created_at"] = number, date+"T00:00:00Z"
				return p
			}
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				q := r.URL.Query()
				if r.Method != "GET" || r.URL.Path != "/repos/"+testRepo+"/pulls" || r.Header.Get("Authorization") != "" ||
					q.Get("state") != "open" || q.Get("sort") != "created" || q.Get("direction") != "asc" || q.Get("base") != "master" || q.Get("per_page") != "100" {
					t.Error("bad list request or lost pagination filters")
				}
				if q.Get("page") == "1" {
					link := fmt.Sprintf(`<http://%s/repositories/154894457/pulls?page=2>; rel="next"`, r.Host)
					switch tc {
					case "cross-origin next":
						link = `<https://example.invalid/?page=2>; rel="next"`
					case "skips a page":
						link = strings.Replace(link, "page=2", "page=3", 1)
					case "missing next":
						link = strings.Replace(link, `"next"`, `"last"`, 1)
					}
					w.Header().Set("Link", link)
					draft, impostor, fork := pr(2, "2026-01-01"), pr(3, "2026-01-01"), pr(4, "2026-01-01")
					draft["draft"] = true
					impostor["user"] = obj{"login": "dependabot[bot]", "type": "Bot", "id": 1}
					fork["head"] = obj{"ref": ref, "sha": head, "repo": obj{"id": 1, "full_name": "somewhere/gatekeeper"}}
					_ = json.NewEncoder(w).Encode([]obj{pr(9, "2026-02-01"), draft, impostor, fork})
				} else if q.Get("page") == "2" && tc == "complete" {
					_ = json.NewEncoder(w).Encode([]obj{pr(8, "2026-01-01")})
				} else {
					http.Error(w, "private response", 403)
				}
			}))
			defer server.Close()
			c.api = server.URL
			got, err := c.List(t.Context(), testRepo)
			if tc == "complete" {
				if err != nil || len(got) != 2 || got[0].Number != 8 || got[1].Number != 9 || requests.Load() != 2 {
					t.Fatalf("list: %+v, %v", got, err)
				}
			} else if err == nil || got != nil || strings.Contains(err.Error(), "private response") {
				t.Fatalf("did not fail closed: %+v, %v", got, err)
			}
		})
	}
}

func TestRejectRedirectsOversizeAndCredentialErrors(t *testing.T) {
	for _, tc := range []string{"redirect", "oversize", "supplier failure", "missing token", "invalid repo", "invalid number", "cancelled"} {
		t.Run(tc, func(t *testing.T) {
			var calls atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("forwarded request to redirect target")
			}))
			defer target.Close()
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if tc == "oversize" {
					_, _ = io.WriteString(w, "["+strings.Repeat(" ", maxResponse)+"]")
					return
				}
				http.Redirect(w, r, target.URL+"/private-diagnostic", 307)
			}))
			defer origin.Close()
			c := New(func(context.Context) (string, error) {
				switch tc {
				case "supplier failure":
					return "", errors.New("private-diagnostic")
				case "missing token":
					return "", nil
				}
				return "fixture-installation", nil
			}, nil, "", nil, Policy{})
			c.api = origin.URL
			repo := testRepo
			if tc == "invalid repo" {
				repo += "/../../other"
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc == "cancelled" {
				cancel()
			}
			var err error
			if tc == "invalid number" {
				_, err = c.Inspect(ctx, repo, -1)
			} else {
				_, err = c.List(ctx, repo)
			}
			if err == nil || strings.Contains(err.Error(), "private-diagnostic") || strings.Contains(err.Error(), "fixture-installation") {
				t.Fatalf("expected redacted error, got %v", err)
			}
			if (calls.Load() == 1) != (tc == "redirect" || tc == "oversize") {
				t.Fatalf("unexpected number of origin requests: %d", calls.Load())
			}
		})
	}
}
