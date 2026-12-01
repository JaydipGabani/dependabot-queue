package auth

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMalformedExplicitInstallationID(t *testing.T) {
	path, cfg, _ := setupProvider(t, time.Now())
	c := testClient(func(http.ResponseWriter, *http.Request) { t.Fatal("configuration made a network request") })
	for _, id := range []any{nil, "", "0", "-1", "+456", "0456", "456 ", "9223372036854775808", "1/access_tokens", 456, false} {
		putJSON(t, path, map[string]any{"app_id": cfg.AppID, "private_key_file": cfg.PrivateKeyFile, "installation_id": id})
		if i, r, _, err := c.providers("observe", path, false); err == nil || i != nil || r != nil {
			t.Fatal("malformed explicit installation ID accepted")
		}
	}
}

func discoveryRecord(id int64) map[string]any {
	return map[string]any{
		"id": id, "app_id": 123, "account": map[string]string{"login": "open-policy-agent", "type": "Organization"},
		"target_type": "Organization", "repository_selection": "selected", "suspended_at": nil, "suspended_by": nil,
		"access_tokens_url": "https://not-github.invalid/tokens", "repositories_url": "https://not-github.invalid/repos",
	}
}

func repoList(names ...string) []map[string]string {
	var repos []map[string]string
	for _, name := range names {
		repos = append(repos, map[string]string{"full_name": "open-policy-agent/" + name})
	}
	return repos
}

func readGrant(now time.Time) map[string]any {
	return map[string]any{
		"token": synthetic("ghs_", "minted"), "expires_at": now.Add(time.Hour), "repository_selection": "selected",
		"permissions": map[string]string{"contents": "read", "pull_requests": "read", "actions": "read", "checks": "read", "statuses": "read"},
	}
}

func TestInstallationDiscoveryAndScopeProof(t *testing.T) {
	now := time.Now().UTC()
	path, cfg, pub := setupProvider(t, now)
	putJSON(t, path, map[string]string{"app_id": cfg.AppID, "private_key_file": cfg.PrivateKeyFile})
	const discovery = "https://api.github.com/repos/open-policy-agent/gatekeeper/installation"
	const proof = "https://api.github.com/installation/repositories?per_page=5"
	const mint = "https://api.github.com/app/installations/"
	id, mintURL := int64(456), mint+"456/access_tokens"
	names := repoList("frameworks", "cert-controller", "gatekeeper-library", "gatekeeper")
	inline, missing := false, false
	rights := map[string]string{"pull_requests": "write"}
	var calls []string
	c := testClient(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.String())
		switch {
		case r.Method == http.MethodGet && r.URL.String() == discovery:
			checkJWT(t, r.Header.Get("Authorization"), pub, now)
			if missing {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			record := discoveryRecord(id)
			record["permissions"] = rights
			json.NewEncoder(w).Encode(record)
		case r.Method == http.MethodPost && r.URL.String() == mintURL:
			checkJWT(t, r.Header.Get("Authorization"), pub, now)
			grant := readGrant(now)
			var request struct {
				Permissions  map[string]string
				Repositories []string
			}
			if json.NewDecoder(r.Body).Decode(&request) != nil || !maps.Equal(request.Permissions, grant["permissions"].(map[string]string)) ||
				!slices.Equal(request.Repositories, []string{"gatekeeper", "gatekeeper-library", "cert-controller", "frameworks"}) {
				t.Fatal("discovery widened the requested read grant")
			}
			if inline {
				grant["repositories"] = names
			}
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(grant)
		case r.Method == http.MethodGet && r.URL.String() == proof:
			if r.Header.Get("Authorization") != "Bearer "+synthetic("ghs_", "minted") {
				t.Fatal("repository proof must authenticate with the token under test")
			}
			json.NewEncoder(w).Encode(map[string]any{"repositories": names, "total_count": 4})
		default:
			t.Fatal("credential request outside fixed endpoints")
		}
	})
	c.now = func() time.Time { return now }
	var receipt bytes.Buffer
	c.log = slog.New(slog.NewJSONHandler(&receipt, nil))
	token, reviewer, _, err := c.providers("observe", path, false)
	if err != nil || reviewer != nil || len(calls) != 0 {
		t.Fatalf("configured observation failed local startup: %v", err)
	}
	get := func() {
		t.Helper()
		if got, err := token(t.Context()); err != nil || got != synthetic("ghs_", "minted") {
			t.Fatalf("verified installation token not returned: %v", err)
		}
	}
	get()
	get()
	if !slices.Equal(calls, []string{discovery, mintURL, proof}) {
		t.Fatal("expected discovery, mint and proof once; cached token needs no requests")
	}
	if !strings.Contains(receipt.String(), `"repository_administration":"none"`) {
		t.Fatal("missing installation permission was not distinguishable from the app registration")
	}
	now = now.Add(55 * time.Minute)
	missing, calls = true, nil
	if got, err := token(t.Context()); got != "" || err == nil || !slices.Equal(calls, []string{discovery}) {
		t.Fatal("failed rediscovery must not mint or return the stale token")
	}
	id, mintURL, inline, missing, calls = 789, mint+"789/access_tokens", true, false, nil
	rights["administration"] = "read"
	receipt.Reset()
	get()
	if !strings.Contains(receipt.String(), `"repository_administration":"read"`) {
		t.Fatal("accepted permission was not observed on rediscovery")
	}
	if !slices.Equal(calls, []string{discovery, mintURL}) {
		t.Fatal("renewal must rediscover; complete mint evidence needs no further request")
	}
}

func TestUnverifiedInstallationNeverMints(t *testing.T) {
	path, cfg, _ := setupProvider(t, time.Now())
	putJSON(t, path, map[string]string{"app_id": cfg.AppID, "private_key_file": cfg.PrivateKeyFile})
	for _, tc := range []struct {
		name, field string
		value       any // nil removes the field
	}{
		{"missing-id", "id", nil}, {"zero-id", "id", 0}, {"negative-id", "id", -1}, {"string-id", "id", "456"},
		{"wrong-app", "app_id", 124}, {"missing-app", "app_id", nil},
		{"wrong-owner", "account", map[string]string{"login": "Open-Policy-Agent", "type": "Organization"}},
		{"personal-owner", "account", map[string]string{"login": "open-policy-agent", "type": "User"}},
		{"wrong-target", "target_type", "User"}, {"all-repositories", "repository_selection", "all"},
		{"missing-selection", "repository_selection", nil}, {"suspended", "suspended_at", time.Now()},
		{"missing-suspension-state", "suspended_at", nil}, {"suspending-user", "suspended_by", map[string]string{"login": "someone"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := testClient(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if calls != 1 || r.Method != http.MethodGet || r.URL.String() != "https://api.github.com/repos/open-policy-agent/gatekeeper/installation" {
					t.Fatal("unverified installation used for another request")
				}
				rec := discoveryRecord(456)
				if tc.value == nil {
					delete(rec, tc.field)
				} else {
					rec[tc.field] = tc.value
				}
				json.NewEncoder(w).Encode(rec)
			})
			token, _, _, err := c.providers("observe", path, false)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := token(t.Context()); got != "" || err == nil || calls != 1 {
				t.Fatal("expected discovery to fail closed before mint")
			}
		})
	}
}

func TestMissingMintRepositoriesRequiresCompleteProof(t *testing.T) {
	now := time.Now().UTC()
	path, _, _ := setupProvider(t, now)
	correct := repoList("gatekeeper", "gatekeeper-library", "frameworks", "cert-controller")
	wrongOwner := slices.Clone(correct)
	wrongOwner[0] = map[string]string{"full_name": "other-owner/gatekeeper"}
	for _, tc := range []struct {
		name    string
		count   any
		repos   []map[string]string
		hasNext bool
	}{
		{"missing-count", nil, correct, false}, {"more-on-server", 5, correct, false},
		{"partial", 4, correct[:3], false}, {"duplicate", 4, append(slices.Clone(correct[:3]), correct[0]), false},
		{"wrong-owner", 4, wrongOwner, false}, {"contradictory-next-page", 4, correct, true},
		{"unavailable", nil, nil, false}, {"expired-during-proof", 4, correct, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock, mints, proofs := now, 0, 0
			c := testClient(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.String() == "https://api.github.com/app/installations/456/access_tokens":
					mints++
					grant := readGrant(clock)
					if tc.name == "expired-during-proof" {
						grant["expires_at"] = clock.Add(5*time.Minute + time.Second)
					}
					w.WriteHeader(http.StatusCreated)
					json.NewEncoder(w).Encode(grant)
				case r.Method == http.MethodGet && r.URL.String() == "https://api.github.com/installation/repositories?per_page=5":
					proofs++
					if r.Header.Get("Authorization") != "Bearer "+synthetic("ghs_", "minted") {
						t.Fatal("wrong proof credential")
					}
					if tc.name == "unavailable" {
						http.Error(w, synthetic("ghs_", "minted"), http.StatusForbidden)
						return
					}
					if tc.name == "expired-during-proof" {
						clock = clock.Add(time.Second)
					}
					if tc.hasNext {
						w.Header().Set("Link", `<https://not-github.invalid/next>; rel="next"`)
					}
					page := map[string]any{"repositories": tc.repos}
					if tc.count != nil {
						page["total_count"] = tc.count
					}
					json.NewEncoder(w).Encode(page)
				default:
					t.Fatal("unexpected proof request")
				}
			})
			c.now = func() time.Time { return clock }
			token, _, _, err := c.providers("observe", path, false)
			if err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= 2; i++ {
				if got, err := token(t.Context()); got != "" || err == nil || strings.Contains(err.Error(), synthetic("ghs_", "minted")) || mints != i || proofs != i {
					t.Fatal("missing proof must not return, disclose or cache the token")
				}
			}
		})
	}
}
