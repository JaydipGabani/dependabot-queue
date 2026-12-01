package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testClient(h http.HandlerFunc) client {
	return newClient(transport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Result(), nil
	}))
}

func putFile(t *testing.T, path string, b []byte) {
	t.Helper()
	// Use atomic replacement, like a changing CSI mount.
	if err := os.WriteFile(path+".new", b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

func putJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, path, b)
}

func putKey(t *testing.T, path string, pkcs8 bool) *rsa.PublicKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}
	if pkcs8 {
		p.Type = "PRIVATE KEY"
		p.Bytes, err = x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
	}
	putFile(t, path, pem.EncodeToMemory(&p))
	return &k.PublicKey
}

func synthetic(prefix, id string) string { return prefix + "test-only-" + id }

func setupProvider(t *testing.T, now time.Time) (string, config, *rsa.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	cfg := config{AppID: "123", InstallationID: "456", PrivateKeyFile: filepath.Join(dir, "key"),
		ReviewerLogin: "Reviewer", ReviewerTokenFile: filepath.Join(dir, "reviewer")}
	path := filepath.Join(dir, "config")
	pub := putKey(t, cfg.PrivateKeyFile, false)
	putJSON(t, cfg.ReviewerTokenFile, access{synthetic("ghu_", "first"), now.Add(time.Hour)})
	putJSON(t, path, cfg)
	return path, cfg, pub
}

func TestFromEnvNoAmbientTokens(t *testing.T) {
	t.Setenv("GH_TOKEN", synthetic("ghp_", "ambient"))
	t.Setenv("GITHUB_TOKEN", synthetic("ghs_", "ambient"))
	t.Setenv("QUEUE_AUTH_CONFIG", "")
	i, r, l, err := FromEnv("observe", false, nil)
	if err != nil || i != nil || r != nil || l != "" {
		t.Fatal("anonymous observe must return nil providers")
	}
	for _, mode := range []string{"merge", "approve", "other", ""} {
		if i, r, _, err := FromEnv(mode, false, nil); err == nil || i != nil || r != nil {
			t.Fatal("unexpected ambient or partial credentials")
		}
	}
	path, cfg, _ := setupProvider(t, time.Now())
	t.Setenv("QUEUE_AUTH_CONFIG", path)
	if err := os.Remove(cfg.ReviewerTokenFile); err != nil {
		t.Fatal(err)
	}
	if i, r, _, err = FromEnv("observe", false, nil); err != nil || i == nil || r != nil {
		t.Fatal("configured observation should not require reviewer secrets")
	}
	if i, r, _, err = FromEnv("approve", false, nil); err == nil || i != nil || r != nil {
		t.Fatal("missing reviewer must fail startup in approve")
	}
	if err := os.Remove(cfg.PrivateKeyFile); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = FromEnv("observe", false, nil); err == nil {
		t.Fatal("broken configured installation must not fall back to anonymous")
	}
}

func checkJWT(t *testing.T, header string, pub *rsa.PublicKey, now time.Time) {
	t.Helper()
	jwt, ok := strings.CutPrefix(header, "Bearer ")
	parts := strings.Split(jwt, ".")
	if !ok || len(parts) != 3 {
		t.Fatal("missing JWT bearer")
	}
	b64 := base64.RawURLEncoding.DecodeString
	meta, e1 := b64(parts[0])
	body, e2 := b64(parts[1])
	sig, e3 := b64(parts[2])
	var h struct{ Alg, Typ string }
	var claims struct {
		Iss      string
		Iat, Exp int64
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if e1 != nil || e2 != nil || e3 != nil || json.Unmarshal(meta, &h) != nil || json.Unmarshal(body, &claims) != nil ||
		h.Alg != "RS256" || h.Typ != "JWT" || claims.Iss != "123" || claims.Iat != now.Add(-time.Minute).Unix() ||
		claims.Exp <= now.Unix() || claims.Exp-claims.Iat > 600 || rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
		t.Fatal("app JWT signature, alg, issuer or validity invalid")
	}
}

func TestInstallationGrantAndKeyRotation(t *testing.T) {
	now := time.Now().UTC()
	path, cfg, pub := setupProvider(t, now)
	for _, tc := range []struct {
		name, mode       string
		maintainerRebase bool
	}{{"observe", "observe", false}, {"approve", "approve", false}, {"merge", "merge", false}, {"delegated-rebase", "merge", true}} {
		t.Run(tc.name, func(t *testing.T) {
			mode := tc.mode
			want := map[string]string{"contents": "read", "pull_requests": "read", "checks": "read", "actions": "read", "statuses": "read"}
			if mode == "merge" {
				want["contents"], want["pull_requests"], want["actions"] = "write", "write", "write"
				if tc.maintainerRebase {
					want["pull_requests"] = "read"
				}
			}
			repos := []string{"gatekeeper", "gatekeeper-library", "cert-controller", "frameworks"}
			n := 0
			poison := ""
			c := testClient(func(w http.ResponseWriter, r *http.Request) {
				n++
				if r.URL.String() != "https://api.github.com/app/installations/456/access_tokens" || r.Method != "POST" ||
					r.Header.Get("X-GitHub-Api-Version") == "" {
					t.Fatal("unexpected exchange endpoint or API version")
				}
				checkJWT(t, r.Header.Get("Authorization"), pub, now)
				var body struct {
					Repositories []string
					Permissions  map[string]string
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !slices.Equal(repos, body.Repositories) || !maps.Equal(want, body.Permissions) {
					t.Fatal("overbroad or missing installation grant")
				}
				perms := maps.Clone(body.Permissions)
				perms["metadata"] = "read"
				var rr []map[string]string
				for _, name := range body.Repositories {
					rr = append(rr, map[string]string{"full_name": "open-policy-agent/" + name})
				}
				grant := map[string]any{"token": synthetic("ghs_", "issued"), "expires_at": now.Add(time.Hour),
					"repositories": rr, "permissions": perms, "repository_selection": "selected"}
				switch poison {
				case "owner":
					rr[0]["full_name"] = "unrelated/gatekeeper"
				case "duplicate":
					rr[0] = rr[1]
				case "empty-list":
					grant["repositories"] = rr[:0]
				case "null-list":
					grant["repositories"] = nil
				case "malformed-list":
					grant["repositories"] = "not a repository list"
				case "permission":
					perms["administration"] = "read"
				case "missing-permissions":
					delete(grant, "repositories")
					delete(grant, "permissions")
				case "wrong-token":
					delete(grant, "repositories")
					grant["token"] = synthetic("ghu_", "not-installation")
				case "lifetime":
					grant["expires_at"] = now.Add(24 * time.Hour)
				case "selection":
					grant["repository_selection"] = "all"
				case "null-selection":
					grant["repository_selection"] = nil
				}
				w.WriteHeader(http.StatusCreated)
				json.NewEncoder(w).Encode(grant)
			})
			c.now = func() time.Time { return now }
			i, r, _, err := c.providers(mode, path, tc.maintainerRebase)
			if err != nil || i == nil || (r != nil) != (mode != "observe") {
				t.Fatalf("unexpected providers: %v", err)
			}
			for j := 0; j < 2; j++ {
				if tok, err := i(t.Context()); err != nil || tok != synthetic("ghs_", "issued") {
					t.Fatalf("mint/cache failed: %v", err)
				}
			}
			if n != 1 {
				t.Fatal("installation token not cached")
			}
			// Crossing the safety margin must re-open the key and must NOT
			// serve the old token on malformed/broader exchange responses.
			now = now.Add(55 * time.Minute)
			pub = putKey(t, cfg.PrivateKeyFile, true)
			for _, poison = range []string{"owner", "duplicate", "empty-list", "null-list", "malformed-list", "permission",
				"missing-permissions", "wrong-token", "lifetime", "selection", "null-selection"} {
				if tok, err := i(t.Context()); err == nil || tok != "" {
					t.Fatal("accepted unsafe scope/TTL or served stale token")
				}
			}
			poison = ""
			if tok, err := i(t.Context()); err != nil || tok == "" {
				t.Fatalf("key rotation did not recover: %v", err)
			}
			// Next subtest starts with locally fresh material.
			putJSON(t, cfg.ReviewerTokenFile, access{synthetic("ghu_", "fresh"), now.Add(time.Hour)})
		})
	}
}

func TestConcurrentInstallationRefresh(t *testing.T) {
	path, _, _ := setupProvider(t, time.Now())
	var n atomic.Int32
	c := testClient(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{
			"token": synthetic("ghs_", "concurrent"), "expires_at": time.Now().Add(time.Hour),
			"permissions": map[string]string{"contents": "read", "checks": "read", "actions": "read", "statuses": "read", "pull_requests": "read"},
			"repositories": []map[string]string{{"full_name": "open-policy-agent/gatekeeper"}, {"full_name": "open-policy-agent/gatekeeper-library"},
				{"full_name": "open-policy-agent/frameworks"}, {"full_name": "open-policy-agent/cert-controller"}},
		})
	})
	i, _, _, err := c.providers("observe", path, false)
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for range 12 {
		workers.Go(func() {
			if tok, err := i(t.Context()); err != nil || tok == "" {
				t.Errorf("concurrent installation failed: %v", err)
			}
		})
	}
	workers.Wait()
	if n.Load() != 1 {
		t.Fatalf("got %d exchanges", n.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if tok, err := i(ctx); !errors.Is(err, context.Canceled) || tok != "" {
		t.Fatal("returned cached credential to cancelled context")
	}
}

func TestReviewerVerifiesExactUserAndReloads(t *testing.T) {
	now := time.Now().UTC()
	path, cfg, _ := setupProvider(t, now)
	tok := synthetic("ghu_", "first")
	user, kind := cfg.ReviewerLogin, "User"
	n := 0
	c := testClient(func(w http.ResponseWriter, r *http.Request) {
		n++
		if r.URL.String() != "https://api.github.com/user" || r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+tok {
			t.Fatal("reviewer token sent to wrong endpoint or not reloaded")
		}
		json.NewEncoder(w).Encode(map[string]string{"login": user, "type": kind})
	})
	c.now = func() time.Time { return now }
	_, review, login, err := c.providers("approve", path, false)
	if err != nil || login != cfg.ReviewerLogin {
		t.Fatalf("reviewer config: %v", err)
	}
	get := func(want string, ok bool) {
		t.Helper()
		got, err := review(t.Context())
		if got != want || (err == nil) != ok {
			t.Fatalf("unexpected reviewer decision: %v", err)
		}
	}
	get(tok, true)
	tok = synthetic("ghu_", "replacement")
	putJSON(t, cfg.ReviewerTokenFile, access{tok, now.Add(time.Hour)})
	get(tok, true)
	user = strings.ToLower(login)
	get("", false)
	user, kind = login, "Bot"
	get("", false)
	if n != 4 {
		t.Fatal("identity checks were incorrectly cached")
	}
	for _, p := range []string{"ghp_", "github_pat_", "gho_", "ghr_", "ghs_", "ghu_\n"} {
		putJSON(t, cfg.ReviewerTokenFile, access{synthetic(p, "not-a-user-token"), now.Add(time.Hour)})
		get("", false)
	}
	for _, exp := range []time.Time{{}, now.Add(-time.Minute), now.Add(2 * time.Minute), now.Add(24 * time.Hour)} {
		putJSON(t, cfg.ReviewerTokenFile, access{tok, exp})
		get("", false)
	}
	if n != 4 {
		t.Fatal("sent locally invalid credentials to GitHub")
	}
}

func TestCredentialHTTPRejectsRedirectsAndRedactsErrors(t *testing.T) {
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prev)
	marker := synthetic("ghu_", "do-not-log")
	for _, code := range []int{302, 307, 401, 500} {
		hits := 0
		c := testClient(func(w http.ResponseWriter, r *http.Request) {
			hits++
			// Even a same-host redirect can carry a secret in the Location.
			w.Header().Set("Location", "https://api.github.com/redirect?sentinel="+marker)
			w.WriteHeader(code)
			io.WriteString(w, marker)
		})
		err := c.call(t.Context(), "request", "POST", githubAPI+"/user", marker, "application/json", []byte(marker), 200, nil)
		if err == nil || strings.Contains(err.Error(), marker) || hits != 1 {
			t.Fatal("followed redirect, accepted error status, or disclosed credential")
		}
	}
	c := newClient(transport(func(*http.Request) (*http.Response, error) { return nil, errors.New(marker) }))
	err := c.call(t.Context(), "request", "GET", githubAPI+"/user", marker, "", nil, 200, nil)
	if err == nil || strings.Contains(err.Error(), marker) || strings.Contains(logs.String(), marker) {
		t.Fatal("credential escaped via error or log")
	}
}
