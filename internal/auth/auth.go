// Package auth supplies separate GitHub credentials for installation operations
// and for submitting a maintainer's review. It never consults gh or git.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

const (
	githubAPI   = "https://api.github.com"
	reviewSlack = 2 * time.Minute
)

type config struct {
	AppID             string         `json:"app_id"`
	InstallationID    optionalString `json:"installation_id,omitempty"`
	PrivateKeyFile    string         `json:"private_key_file"`
	ReviewerLogin     string         `json:"reviewer_login"`
	ReviewerTokenFile string         `json:"reviewer_token_file"`
}

// Only omission selects the default. Neither null nor an empty string does.
type optionalString string

func (s *optionalString) UnmarshalJSON(b []byte) error {
	var value string
	if err := json.Unmarshal(b, &value); err != nil || value == "" {
		return errors.New("expected a nonempty string")
	}
	*s = optionalString(value)
	return nil
}

// FromEnv reads only QUEUE_AUTH_CONFIG, a path to a non-secret config file.
// With no config, observe returns two nil providers for anonymous reads.
// The delegated credential is for approvals and, if opted in, the fixed rebase comment.
func FromEnv(mode string, maintainerRebase bool, logger *slog.Logger) (installation func(context.Context) (string, error), reviewer func(context.Context) (string, error), reviewerLogin string, err error) {
	c := newClient(nil)
	c.log = logger
	return c.providers(mode, os.Getenv("QUEUE_AUTH_CONFIG"), maintainerRebase)
}

func (c client) providers(mode, path string, maintainerRebase bool) (func(context.Context) (string, error), func(context.Context) (string, error), string, error) {
	if maintainerRebase && mode != "merge" {
		return nil, nil, "", errors.New("maintainer rebase requires merge mode")
	}
	switch mode {
	case "observe":
		if path == "" {
			return nil, nil, "", nil
		}
	case "approve", "merge":
	default:
		return nil, nil, "", errors.New("unknown authentication mode")
	}
	var cfg config
	if err := readJSONFile(path, &cfg); err != nil {
		return nil, nil, "", errors.New("cannot load QUEUE_AUTH_CONFIG; require an absolute path to a valid config")
	}
	if !positiveID(cfg.AppID) || (cfg.InstallationID != "" && !positiveID(string(cfg.InstallationID))) || !filepath.IsAbs(cfg.PrivateKeyFile) {
		return nil, nil, "", errors.New("require positive decimal app_id, absolute private_key_file and positive decimal installation_id if set")
	}
	if _, err := readKey(cfg.PrivateKeyFile); err != nil {
		return nil, nil, "", err
	}
	src := &installSource{c: c, cfg: cfg, mode: mode, maintainerRebase: maintainerRebase, gate: make(chan struct{}, 1)}
	if mode == "observe" {
		return src.token, nil, "", nil
	}
	if !loginPattern.MatchString(cfg.ReviewerLogin) || !filepath.IsAbs(cfg.ReviewerTokenFile) {
		return nil, nil, "", errors.New("require reviewer_login and an absolute reviewer_token_file")
	}
	if _, err := c.readReviewer(cfg.ReviewerTokenFile); err != nil {
		return nil, nil, "", err
	}
	review := func(ctx context.Context) (string, error) {
		// Reopen on every delegated action: a CSI rotation can replace the directory
		// symlink, and exchanging a refresh token invalidates the old access token.
		a, err := c.readReviewer(cfg.ReviewerTokenFile)
		if err != nil {
			return "", err
		}
		if err := c.verifyReviewer(ctx, a, cfg.ReviewerLogin); err != nil {
			return "", err
		}
		return a.Token, nil
	}
	return src.token, review, cfg.ReviewerLogin, nil
}

var loginPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$`)

func positiveID(id string) bool {
	n, err := strconv.ParseInt(id, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == id
}

type access struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (a access) fresh(now time.Time) bool {
	return tokenKind(a.Token, "ghu_") && a.ExpiresAt.After(now.Add(reviewSlack)) &&
		!a.ExpiresAt.After(now.Add(8*time.Hour+time.Minute))
}

func (c client) readReviewer(path string) (access, error) {
	var a access
	if err := readJSONFile(path, &a); err != nil || !a.fresh(c.now()) {
		return access{}, errors.New("reviewer token unavailable, not an expiring GitHub App user token, or near expiry")
	}
	return a, nil
}

func (c client) verifyReviewer(ctx context.Context, a access, login string) error {
	if !a.fresh(c.now()) {
		return errors.New("reviewer token not fresh")
	}
	var user struct{ Login, Type string }
	if err := c.call(ctx, "verify reviewer", http.MethodGet, githubAPI+"/user", a.Token, "", nil, http.StatusOK, &user); err != nil {
		return err
	}
	if user.Type != "User" || user.Login != login {
		return errors.New("reviewer is not the exact expected GitHub user")
	}
	if !a.fresh(c.now()) {
		return errors.New("reviewer token expired during verification")
	}
	return nil
}
