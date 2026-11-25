package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	stateSecret  = "reviewer-rotation"
	accessSecret = "reviewer-access"
)

type rotateConfig struct {
	VaultName     string `json:"vault_name"`
	ClientID      string `json:"client_id"` // reviewer GitHub App, not Entra
	ReviewerLogin string `json:"reviewer_login"`
}

var (
	vaultPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,22}[a-z0-9]$`)
	guidPattern  = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	appClientID  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,100}$`)
)

type workloadIdentity struct {
	tenant, clientID, assertionFile string
}

type rotationState struct {
	Phase            string    `json:"phase"`
	RefreshToken     string    `json:"refresh_token,omitempty"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at,omitzero"`
	Access           *access   `json:"access,omitempty"`
}

func (c client) rotate(ctx context.Context, configFile string, wi workloadIdentity) error {
	var cfg rotateConfig
	if err := readJSONFile(configFile, &cfg); err != nil || !vaultPattern.MatchString(cfg.VaultName) ||
		strings.Contains(cfg.VaultName, "--") || !appClientID.MatchString(cfg.ClientID) || !loginPattern.MatchString(cfg.ReviewerLogin) {
		return errors.New("invalid rotation config: require a vault name, GitHub App client_id and expected reviewer_login")
	}
	bearer, err := c.vaultToken(ctx, wi)
	if err != nil {
		return err
	}
	v := vault{client: c, name: cfg.VaultName, bearer: bearer}
	var st rotationState
	record, err := v.get(ctx, stateSecret)
	if err != nil {
		return err
	}
	if strictJSON([]byte(record), &st) != nil {
		return errors.New("invalid private rotation state")
	}
	if st.Phase == "refreshing" {
		return errors.New("ambiguous GitHub refresh; stop and recover with a new authorization")
	}
	now := c.now()
	if st.Phase != "ready" || !tokenKind(st.RefreshToken, "ghr_") || !st.RefreshExpiresAt.After(now.Add(reviewSlack)) {
		return errors.New("missing or expired refresh state; provision a new authorization")
	}
	if st.Access != nil && (!tokenKind(st.Access.Token, "ghu_") || st.Access.ExpiresAt.IsZero() ||
		st.Access.ExpiresAt.After(now.Add(8*time.Hour+time.Minute))) {
		return errors.New("invalid access material in rotation state")
	}
	if st.Access == nil || !st.Access.ExpiresAt.After(now.Add(time.Hour)) || !st.RefreshExpiresAt.After(now.Add(time.Hour)) {
		// There is no transaction spanning Key Vault and GitHub. Persist
		// intent before consuming the one-use refresh token. Never replay an
		// uncertain exchange, including after a process crash.
		if err := v.set(ctx, stateSecret, rotationState{Phase: "refreshing"}); err != nil {
			return err
		}
		st, err = c.exchange(ctx, cfg.ClientID, st.RefreshToken)
		if err != nil {
			return err
		}
		// Save BOTH newly issued tokens in one private version before any
		// verification/publication. A later run can repair a failed publish.
		if err := v.set(ctx, stateSecret, st); err != nil {
			return err
		}
	}
	if err := c.verifyReviewer(ctx, *st.Access, cfg.ReviewerLogin); err != nil {
		return err
	}
	var published access
	record, err = v.get(ctx, accessSecret)
	if err == nil && strictJSON([]byte(record), &published) == nil &&
		published.Token == st.Access.Token && published.ExpiresAt.Equal(st.Access.ExpiresAt) {
		return nil // do not create a vault version on every idle poll
	}
	var status *statusError
	if err != nil && !(errors.As(err, &status) && status.code == http.StatusNotFound) {
		return err
	}
	return v.set(ctx, accessSecret, st.Access)
}

func (c client) vaultToken(ctx context.Context, wi workloadIdentity) (string, error) {
	if !guidPattern.MatchString(wi.tenant) || !guidPattern.MatchString(wi.clientID) {
		return "", errors.New("invalid AKS workload identity tenant or client ID")
	}
	b, err := readFile(wi.assertionFile)
	assertion := strings.TrimSpace(string(b))
	if err != nil || !tokenKind(assertion, "") || strings.Count(assertion, ".") != 2 {
		return "", errors.New("invalid AKS workload identity assertion file")
	}
	params := url.Values{
		"grant_type": {"client_credentials"}, "client_id": {wi.clientID},
		"scope":                 {"https://vault.azure.net/.default"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
	}
	var response struct {
		Type    string `json:"token_type"`
		Token   string `json:"access_token"`
		Expires int64  `json:"expires_in"`
	}
	err = c.call(ctx, "authenticate rotator", http.MethodPost, "https://login.microsoftonline.com/"+wi.tenant+"/oauth2/v2.0/token",
		"", "application/x-www-form-urlencoded", []byte(params.Encode()), http.StatusOK, &response)
	if err != nil {
		return "", err
	}
	// Leave sufficient lifetime for the bounded two-minute reconciliation,
	// in particular the durable write immediately following a GitHub exchange.
	if !strings.EqualFold(response.Type, "Bearer") || !tokenKind(response.Token, "") || response.Expires < 180 {
		return "", errors.New("invalid workload identity exchange response")
	}
	return response.Token, nil
}

type vault struct {
	client
	name, bearer string
}

func (v vault) endpoint(secret string) string {
	return "https://" + v.name + ".vault.azure.net/secrets/" + secret + "?api-version=2025-07-01"
}

type vaultRecord struct {
	Value string `json:"value"`
}

func (v vault) get(ctx context.Context, secret string) (string, error) {
	var r vaultRecord
	if err := v.call(ctx, "read "+secret, http.MethodGet, v.endpoint(secret), v.bearer, "", nil, http.StatusOK, &r); err != nil {
		return "", err
	}
	return r.Value, nil
}

func (v vault) set(ctx context.Context, secret string, value any) error {
	valueJSON, err := json.Marshal(value)
	if err != nil {
		return errors.New("cannot encode vault value")
	}
	body, err := json.Marshal(vaultRecord{Value: string(valueJSON)})
	if err != nil {
		return errors.New("cannot encode vault request")
	}
	return v.call(ctx, "write "+secret, http.MethodPut, v.endpoint(secret), v.bearer, "application/json", body, http.StatusOK, nil)
}

func (c client) exchange(ctx context.Context, clientID, refresh string) (rotationState, error) {
	// Device-flow authorizations do not need an OAuth client secret.
	params := url.Values{"client_id": {clientID}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}}
	var res struct {
		Token         string `json:"access_token"`
		Type          string `json:"token_type"`
		Expires       int64  `json:"expires_in"`
		Refresh       string `json:"refresh_token"`
		RefreshExpiry int64  `json:"refresh_token_expires_in"`
		Error         string `json:"error"`
		Scope         string `json:"scope"`
	}
	start := c.now().UTC()
	err := c.call(ctx, "refresh reviewer", http.MethodPost, "https://github.com/login/oauth/access_token", "",
		"application/x-www-form-urlencoded", []byte(params.Encode()), http.StatusOK, &res)
	if err != nil {
		return rotationState{}, err
	}
	if res.Error != "" || res.Scope != "" || !strings.EqualFold(res.Type, "bearer") || !tokenKind(res.Token, "ghu_") ||
		!tokenKind(res.Refresh, "ghr_") || res.Refresh == refresh || res.Expires <= 120 || res.Expires > 8*60*60 ||
		res.RefreshExpiry <= res.Expires || res.RefreshExpiry > 366*24*60*60 {
		return rotationState{}, errors.New("invalid or rejected GitHub refresh; recover with a new authorization")
	}
	return rotationState{Phase: "ready", RefreshToken: res.Refresh, RefreshExpiresAt: start.Add(time.Duration(res.RefreshExpiry) * time.Second),
		Access: &access{Token: res.Token, ExpiresAt: start.Add(time.Duration(res.Expires) * time.Second)}}, nil
}
