package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Model one completed GitHub exchange as irrevocably consuming its input.
// Vault, Entra and GitHub see different credentials; none of the hosts resolve.
type rotationFixture struct {
	client           client
	now              time.Time
	path             string
	cfg              rotateConfig
	wi               workloadIdentity
	secrets          map[string]string
	refresh          string
	user             string
	exchanges        int
	publishes        int
	denyPublish      bool
	interruptRefresh bool
}

func rotator(t *testing.T) *rotationFixture {
	t.Helper()
	d := t.TempDir()
	f := &rotationFixture{
		now: time.Now().UTC(), path: filepath.Join(d, "rotator.json"), user: "Reviewer",
		cfg: rotateConfig{VaultName: "test-vault", ClientID: "test-app-client-id", ReviewerLogin: "Reviewer"},
		wi: workloadIdentity{tenant: "00000000-0000-0000-0000-000000000001", clientID: "00000000-0000-0000-0000-000000000002",
			assertionFile: filepath.Join(d, "identity")}, secrets: map[string]string{}, refresh: synthetic("ghr_", "seed"),
	}
	putJSON(t, f.path, f.cfg)
	putFile(t, f.wi.assertionFile, []byte("test.workload.assertion"))
	seed, err := json.Marshal(rotationState{Phase: "ready", RefreshToken: f.refresh, RefreshExpiresAt: f.now.Add(1000 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	f.secrets[stateSecret] = string(seed)
	f.client = testClient(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Scheme != "https" {
			t.Fatal("non-TLS credential endpoint")
		}
		bearer := r.Header.Get("Authorization")
		switch r.URL.Host {
		case "login.microsoftonline.com":
			if r.Method != "POST" || r.URL.Path != "/"+f.wi.tenant+"/oauth2/v2.0/token" || r.URL.RawQuery != "" || bearer != "" ||
				r.ParseForm() != nil || len(r.Form) != 5 || r.Form.Get("client_assertion") != "test.workload.assertion" ||
				r.Form.Get("scope") != "https://vault.azure.net/.default" || r.Form.Get("client_id") != f.wi.clientID ||
				r.Form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ||
				r.Form.Get("grant_type") != "client_credentials" {
				t.Fatal("incorrect workload identity exchange or cross-host credential")
			}
			json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "access_token": synthetic("", "vault-bearer"), "expires_in": 3600})
		case "github.com":
			if r.URL.String() != "https://github.com/login/oauth/access_token" || r.Method != "POST" || bearer != "" ||
				r.ParseForm() != nil || len(r.Form) != 3 || r.Form.Get("grant_type") != "refresh_token" ||
				r.Form.Get("refresh_token") != f.refresh || r.Form.Get("client_id") != f.cfg.ClientID {
				t.Fatal("incorrect device-flow refresh or cross-host credential")
			}
			if !strings.Contains(f.secrets[stateSecret], `"phase":"refreshing"`) {
				t.Fatal("refresh exchanged without a durable intent record")
			}
			f.exchanges++
			// The old token is now consumed regardless of response delivery.
			f.refresh += "x"
			if f.interruptRefresh {
				http.Error(w, f.refresh, http.StatusBadGateway)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": synthetic("ghu_", "next"), "refresh_token": f.refresh,
				"expires_in": 28800, "refresh_token_expires_in": 15897600, "token_type": "bearer", "scope": ""})
		case "api.github.com":
			if r.URL.String() != "https://api.github.com/user" || r.Method != "GET" || bearer != "Bearer "+synthetic("ghu_", "next") {
				t.Fatal("reviewer check saw another credential")
			}
			json.NewEncoder(w).Encode(map[string]string{"login": f.user, "type": "User"})
		case "test-vault.vault.azure.net":
			name, ok := strings.CutPrefix(r.URL.Path, "/secrets/")
			if !ok || name != stateSecret && name != accessSecret || bearer != "Bearer "+synthetic("", "vault-bearer") ||
				r.URL.RawQuery != "api-version=2025-07-01" {
				t.Fatal("unexpected vault endpoint, scope or credential")
			}
			switch r.Method {
			case "GET":
				val, ok := f.secrets[name]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				json.NewEncoder(w).Encode(vaultRecord{Value: val})
			case "PUT":
				var v vaultRecord
				if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
					t.Fatal("malformed vault write")
				}
				if name == accessSecret {
					f.publishes++
					var a access
					if strictJSON([]byte(v.Value), &a) != nil || !a.fresh(f.now) ||
						!strings.Contains(f.secrets[stateSecret], f.refresh) || strings.Contains(v.Value, "refresh") {
						t.Fatal("attempted unsafe publish or omitted durable rotated pair")
					}
					if f.denyPublish {
						http.Error(w, f.refresh, http.StatusServiceUnavailable)
						return
					}
				}
				f.secrets[name] = v.Value
			default:
				t.Fatal("unexpected vault operation")
			}
		default:
			t.Fatal("credential sent to unexpected host")
		}
	})
	f.client.now = func() time.Time { return f.now }
	return f
}

func (f *rotationFixture) run(ctx context.Context) error {
	return f.client.rotate(ctx, f.path, f.wi)
}

func TestRotateRecoversInterruptedPublicationWithoutAnotherExchange(t *testing.T) {
	f := rotator(t)
	f.denyPublish = true
	if err := f.run(t.Context()); err == nil || strings.Contains(err.Error(), f.refresh) {
		t.Fatal("did not safely report failed publication")
	}
	if _, ok := f.secrets[accessSecret]; ok {
		t.Fatal("unexpected published material")
	}
	f.denyPublish = false
	if err := f.run(t.Context()); err != nil || f.exchanges != 1 || f.publishes != 2 {
		t.Fatalf("could not reconcile saved pair without another exchange: %v", err)
	}
	if err := f.run(t.Context()); err != nil || f.exchanges != 1 || f.publishes != 2 {
		t.Fatalf("idle rotation changed vault versions: %v", err)
	}
	f.now = f.now.Add(7 * time.Hour)
	if err := f.run(t.Context()); err != nil || f.exchanges != 2 || f.publishes != 3 {
		t.Fatalf("subsequent rotation did not consume saved refresh token: %v", err)
	}
}

func TestRotateIdentityMismatchAndInterruptedGrant(t *testing.T) {
	t.Run("wrong reviewer", func(t *testing.T) {
		f := rotator(t)
		f.user = "reviewer" // exact canonical login, not case-insensitive
		if err := f.run(t.Context()); err == nil || f.publishes != 0 || f.exchanges != 1 {
			t.Fatal("published or accepted wrong reviewer")
		}
		f.user = f.cfg.ReviewerLogin
		if err := f.run(t.Context()); err != nil || f.publishes != 1 || f.exchanges != 1 {
			t.Fatalf("could not recover publication after identity correction: %v", err)
		}
	})
	t.Run("ambiguous grant", func(t *testing.T) {
		f := rotator(t)
		f.interruptRefresh = true
		if err := f.run(t.Context()); err == nil || strings.Contains(err.Error(), f.refresh) {
			t.Fatal("expected a redacted exchange failure")
		}
		f.interruptRefresh = false
		if err := f.run(t.Context()); err == nil || f.publishes != 0 || f.exchanges != 1 {
			t.Fatal("replayed or published an ambiguous refresh grant")
		}
	})
}

func TestRotateFailsBeforeUntrustedEndpoints(t *testing.T) {
	f := rotator(t)
	f.client = newClient(transport(func(*http.Request) (*http.Response, error) {
		t.Fatal("network attempted with invalid trusted-host input")
		return nil, errors.New("unexpected traffic")
	}))
	for _, bad := range []string{"https://other.test", "ok-vault.vault.azure.net@other.test", "vault/secret", "../x"} {
		cfg := f.cfg
		cfg.VaultName = bad
		putJSON(t, f.path, cfg)
		if f.run(t.Context()) == nil {
			t.Fatal("accepted a vault URL instead of a name")
		}
	}
	putJSON(t, f.path, f.cfg)
	f.wi.tenant = "common/../../other"
	if f.run(t.Context()) == nil {
		t.Fatal("accepted non-GUID authority")
	}
}

func TestRefreshDoesNotFollowRedirect(t *testing.T) {
	sentinel := synthetic("ghr_", "secret")
	count := 0
	c := testClient(func(w http.ResponseWriter, r *http.Request) {
		count++
		if r.URL.Host != "github.com" || r.URL.RawQuery != "" {
			t.Fatal("refresh token sent to redirect target or in URL")
		}
		w.Header().Set("Location", "https://untrusted.test/"+sentinel)
		w.WriteHeader(http.StatusFound)
		io.WriteString(w, sentinel)
	})
	if _, err := c.exchange(t.Context(), "public-client-id", sentinel); err == nil || strings.Contains(err.Error(), sentinel) || count != 1 {
		t.Fatal("failed closed redirect/redaction contract")
	}
}
