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
	"maps"
	"net/http"
	"strconv"
	"time"
)

const installationOwner = "open-policy-agent"

func readKey(path string) (*rsa.PrivateKey, error) {
	b, err := readFile(path)
	if err != nil {
		return nil, errors.New("cannot read installation app private key")
	}
	block, rest := pem.Decode(b)
	if block != nil && len(bytes.TrimSpace(rest)) == 0 {
		var key *rsa.PrivateKey
		switch block.Type {
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "PRIVATE KEY":
			var k any
			k, err = x509.ParsePKCS8PrivateKey(block.Bytes)
			key, _ = k.(*rsa.PrivateKey)
		}
		if err == nil && key != nil && key.N.BitLen() >= 2048 {
			return key, nil
		}
	}
	return nil, errors.New("require an unencrypted RSA private key of at least 2048 bits")
}

func appJWT(path, appID string, now time.Time) (string, error) {
	key, err := readKey(path)
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{
		"iss": appID, "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(8 * time.Minute).Unix(),
	})
	if err != nil {
		return "", errors.New("cannot encode app claims")
	}
	b64 := base64.RawURLEncoding.EncodeToString
	unsigned := b64([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + b64(claims)
	h := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if err != nil {
		return "", errors.New("cannot sign app JWT")
	}
	return unsigned + "." + b64(sig), nil
}

type installSource struct {
	c      client
	cfg    config
	mode   string
	gate   chan struct{} // only the holder may examine or replace cached
	cached access
}

func (s *installSource) installationID(ctx context.Context, jwt string) (string, error) {
	if s.cfg.InstallationID != "" {
		return string(s.cfg.InstallationID), nil
	}
	var inst struct {
		ID                  int64
		AppID               int64 `json:"app_id"`
		Account             struct{ Login, Type string }
		TargetType          string          `json:"target_type"`
		RepositorySelection string          `json:"repository_selection"`
		SuspendedAt         json.RawMessage `json:"suspended_at"`
		SuspendedBy         *struct{}       `json:"suspended_by"`
		Permissions         *struct{ Administration string }
	}
	const endpoint = githubAPI + "/repos/" + installationOwner + "/gatekeeper/installation"
	if err := s.c.call(ctx, "discover installation", http.MethodGet, endpoint, jwt, "", nil, http.StatusOK, &inst); err != nil {
		return "", err
	}
	if inst.ID <= 0 || strconv.FormatInt(inst.AppID, 10) != s.cfg.AppID ||
		inst.Account.Login != installationOwner || inst.Account.Type != "Organization" || inst.TargetType != "Organization" ||
		inst.RepositorySelection != "selected" || string(inst.SuspendedAt) != "null" || inst.SuspendedBy != nil {
		return "", errors.New("installation is not an active selected-repository grant for the expected app and organization")
	}
	if s.c.log != nil {
		right := "unknown"
		if inst.Permissions != nil {
			switch inst.Permissions.Administration {
			case "":
				right = "none"
			case "read", "write":
				right = inst.Permissions.Administration
			}
		}
		s.c.log.InfoContext(ctx, "GitHub installation verified", "repository_administration", right)
	}
	return strconv.FormatInt(inst.ID, 10), nil
}

func usableInstallationExpiry(expiry, now time.Time) bool {
	return expiry.After(now.Add(5*time.Minute)) && !expiry.After(now.Add(time.Hour+time.Minute))
}

func (s *installSource) token(ctx context.Context) (string, error) {
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	now := s.c.now()
	if usableInstallationExpiry(s.cached.ExpiresAt, now) {
		return s.cached.Token, nil
	}
	s.cached = access{}
	jwt, err := appJWT(s.cfg.PrivateKeyFile, s.cfg.AppID, now)
	if err != nil {
		return "", err
	}
	id, err := s.installationID(ctx, jwt)
	if err != nil {
		return "", err
	}
	// Keep this grant independent of mutable queue config. GitHub takes
	// names, not full_names; check the installation owner in the response.
	repos := []string{"gatekeeper", "gatekeeper-library", "cert-controller", "frameworks"}
	perms := map[string]string{
		"contents": "read", "pull_requests": "read", "checks": "read", "actions": "read", "statuses": "read",
	}
	if s.mode == "merge" {
		perms["administration"] = "read" // confirm strict base-branch protection on the current ref
		perms["actions"] = "write"       // rerun failed jobs
		perms["pull_requests"] = "write" // @dependabot rebase PR comment; no Issues grant
		perms["contents"] = "write"      // squash merge
	}
	body, err := json.Marshal(map[string]any{"repositories": repos, "permissions": perms})
	if err != nil {
		return "", errors.New("cannot encode installation grant")
	}
	var res struct {
		access
		Permissions         map[string]string `json:"permissions"`
		RepositorySelection optionalString    `json:"repository_selection"`
		Repositories        json.RawMessage   `json:"repositories"`
	}
	err = s.c.call(ctx, "mint installation token", http.MethodPost, githubAPI+"/app/installations/"+id+"/access_tokens",
		jwt, "application/json", body, http.StatusCreated, &res)
	if err != nil {
		return "", err
	}
	if !tokenKind(res.Token, "ghs_") || !usableInstallationExpiry(res.ExpiresAt, s.c.now()) {
		return "", errors.New("invalid installation token or expiry")
	}
	// Metadata read is always granted by GitHub and may be explicit.
	if res.Permissions["metadata"] == "read" {
		delete(res.Permissions, "metadata")
	}
	if !maps.Equal(res.Permissions, perms) || (res.RepositorySelection != "" && res.RepositorySelection != "selected") {
		return "", errors.New("unexpected installation token scope")
	}
	if err := s.c.verifyRepositories(ctx, res.Token, res.Repositories, repos); err != nil {
		return "", err
	}
	if !usableInstallationExpiry(res.ExpiresAt, s.c.now()) {
		return "", errors.New("installation token expired during verification")
	}
	s.cached = res.access
	return s.cached.Token, nil
}

func (c client) verifyRepositories(ctx context.Context, token string, inline json.RawMessage, names []string) error {
	type repository struct {
		FullName string `json:"full_name"`
	}
	var repos []repository
	if inline != nil {
		if err := json.Unmarshal(inline, &repos); err != nil {
			return errors.New("invalid installation token repositories")
		}
	} else {
		// The mint schema makes repositories optional. Verify the granted token,
		// not the installation's potential access or the names we requested.
		var page struct {
			TotalCount   int `json:"total_count"`
			Repositories []repository
		}
		const endpoint = githubAPI + "/installation/repositories?per_page=5"
		hasLinks, err := c.callPage(ctx, "verify installation repositories", http.MethodGet, endpoint, token, "", nil, http.StatusOK, &page)
		if err != nil {
			return err
		}
		if page.TotalCount != len(names) || hasLinks {
			return errors.New("unexpected installation repository count or pagination")
		}
		repos = page.Repositories
	}
	if len(repos) != len(names) {
		return errors.New("unexpected installation repository count")
	}
	want := make(map[string]bool, len(names))
	for _, name := range names {
		want[installationOwner+"/"+name] = true
	}
	for _, repo := range repos {
		if !want[repo.FullName] {
			return errors.New("unexpected installation repository or owner")
		}
		delete(want, repo.FullName)
	}
	return nil
}
