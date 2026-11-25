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
	"time"
)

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
	if s.cached.ExpiresAt.After(now.Add(5*time.Minute)) && !s.cached.ExpiresAt.After(now.Add(time.Hour+time.Minute)) {
		return s.cached.Token, nil
	}
	s.cached = access{}
	jwt, err := appJWT(s.cfg.PrivateKeyFile, s.cfg.AppID, now)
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
		perms["actions"] = "write"       // rerun failed jobs
		perms["pull_requests"] = "write" // @dependabot rebase PR comment; no Issues grant
		perms["contents"] = "write"      // squash merge
	}
	body, err := json.Marshal(map[string]any{"repositories": repos, "permissions": perms})
	if err != nil {
		return "", errors.New("cannot encode installation grant")
	}
	var res struct {
		Token               string
		ExpiresAt           time.Time         `json:"expires_at"`
		Permissions         map[string]string `json:"permissions"`
		RepositorySelection string            `json:"repository_selection"`
		Repositories        []struct {
			FullName string `json:"full_name"`
		}
	}
	err = s.c.call(ctx, "mint installation token", http.MethodPost, githubAPI+"/app/installations/"+s.cfg.InstallationID+"/access_tokens",
		jwt, "application/json", body, http.StatusCreated, &res)
	if err != nil {
		return "", err
	}
	now = s.c.now()
	if !tokenKind(res.Token, "ghs_") || !res.ExpiresAt.After(now.Add(5*time.Minute)) || res.ExpiresAt.After(now.Add(time.Hour+time.Minute)) {
		return "", errors.New("invalid installation token or expiry")
	}
	// Metadata read is always granted by GitHub and may be explicit.
	if res.Permissions["metadata"] == "read" {
		delete(res.Permissions, "metadata")
	}
	if !maps.Equal(res.Permissions, perms) || len(res.Repositories) != len(repos) ||
		(res.RepositorySelection != "" && res.RepositorySelection != "selected") {
		return "", errors.New("unexpected installation token scope")
	}
	want := make(map[string]bool, len(repos))
	for _, name := range repos {
		want["open-policy-agent/"+name] = true
	}
	for _, repo := range res.Repositories {
		if !want[repo.FullName] {
			return "", errors.New("unexpected installation repository or owner")
		}
		delete(want, repo.FullName)
	}
	s.cached = access{Token: res.Token, ExpiresAt: res.ExpiresAt}
	return s.cached.Token, nil
}
