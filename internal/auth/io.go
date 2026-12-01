package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxFile     = 64 << 10
	maxResponse = 256 << 10
)

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("cannot read bounded input")
	}
	return b, nil
}

func readFile(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("expected an absolute file path")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open mounted file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("expected a regular mounted file")
	}
	return readLimited(f, maxFile)
}

// Mounts and vault records are operator interfaces, not open-ended API responses.
func strictJSON(b []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid JSON record")
	}
	return nil
}

func readJSONFile(path string, out any) error {
	b, err := readFile(path)
	if err != nil {
		return err
	}
	return strictJSON(b, out)
}

// RFC 6750 bearer characters; don't assume today's token length or echo bad input.
func tokenKind(s, prefix string) bool {
	if !strings.HasPrefix(s, prefix) || len(s) <= len(prefix) || len(s) > 32<<10 {
		return false
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~+/=", r)) {
			return false
		}
	}
	return true
}

type client struct {
	http *http.Client
	now  func() time.Time
	log  *slog.Logger
}

func newClient(rt http.RoundTripper) client {
	if rt == nil {
		rt = &http.Transport{
			// No environment proxy, ambient credentials or endpoint discovery.
			DialContext:            (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    5 * time.Second,
			IdleConnTimeout:        90 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
		}
	}
	return client{now: time.Now, http: &http.Client{
		Transport: rt, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type statusError struct {
	op   string
	code int
}

func (e *statusError) Error() string { return fmt.Sprintf("%s: HTTP %d", e.op, e.code) }

// Only pass fixed operation labels and endpoints constructed from trusted hosts.
// Never propagate redirect URLs, response bodies, transport errors or headers.
func (c client) call(ctx context.Context, op, method, endpoint, bearer, contentType string, body []byte, want int, out any) error {
	_, err := c.callPage(ctx, op, method, endpoint, bearer, contentType, body, want, out)
	return err
}

// Report only the presence of a Link header, never its URLs.
func (c client) callPage(ctx context.Context, op, method, endpoint, bearer, contentType string, body []byte, want int, out any) (hasLinks bool, err error) {
	var input io.Reader
	if body != nil {
		// In particular the one-use OAuth refresh POST must not be replayable.
		input = io.NopCloser(bytes.NewReader(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, input)
	if err != nil {
		return false, fmt.Errorf("%s: cannot construct request", op)
	}
	req.ContentLength = int64(len(body))
	req.Header.Set("Accept", "application/json")
	if req.URL.Host == "api.github.com" {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, fmt.Errorf("%s: transport failed", op)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		return false, &statusError{op: op, code: resp.StatusCode}
	}
	if out != nil {
		b, err := readLimited(resp.Body, maxResponse)
		if err != nil || json.Unmarshal(b, out) != nil {
			return false, fmt.Errorf("%s: invalid response", op)
		}
	}
	return len(resp.Header.Values("Link")) != 0, nil
}
