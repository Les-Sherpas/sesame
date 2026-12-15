// Package github mints installation tokens of the GitHub App les-sherpas-woodpecker-ci,
// each limited to one repository and the given permissions (D11).
package github

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Token struct {
	Token       string            `json:"token"`
	ExpiresAt   time.Time         `json:"expires_at"`
	Permissions map[string]string `json:"permissions"`
	// What the token covers, as GitHub reports it: Mint refuses a token whose coverage
	// is not exactly the one repository and the permissions it asked for.
	RepositorySelection string `json:"repository_selection"`
	Repositories        []struct {
		Name string `json:"name"`
	} `json:"repositories"`
}

// installTTL bounds how long an installation ID is trusted: a reinstalled App gets a
// new one.
const installTTL = time.Hour

type install struct {
	id int64
	at time.Time
}

type Minter struct {
	BaseURL string // https://api.github.com
	Owner   string // Les-Sherpas
	AppID   int64
	HTTP    *http.Client
	Now     func() time.Time

	mu       sync.Mutex
	installs map[string]install
}

func (m *Minter) Mint(ctx context.Context, key *rsa.PrivateKey, repo string, perms map[string]string) (*Token, error) {
	appToken, err := m.appJWT(key)
	if err != nil {
		return nil, err
	}
	id, err := m.installation(ctx, appToken, repo)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{"repositories": []string{repo}, "permissions": perms})
	if err != nil {
		return nil, err
	}
	var t Token
	path := fmt.Sprintf("/app/installations/%d/access_tokens", id)
	if err := m.call(ctx, http.MethodPost, path, appToken, body, http.StatusCreated, &t); err != nil {
		return nil, err
	}
	if err := t.covers(repo, perms); err != nil {
		return nil, fmt.Errorf("github POST %s: %w", path, err)
	}
	return &t, nil
}

// covers checks that GitHub minted what was asked: one repository, selected, and the
// requested permissions at the requested levels. GitHub adds metadata=read to every
// installation token; nothing else may be added.
func (t *Token) covers(repo string, perms map[string]string) error {
	if t.Token == "" {
		return errors.New("the response holds no token")
	}
	if t.RepositorySelection != "selected" || len(t.Repositories) != 1 || t.Repositories[0].Name != repo {
		return fmt.Errorf("the token covers %q repositories %v, not exactly %s", t.RepositorySelection, t.Repositories, repo)
	}
	for p, lvl := range perms {
		if t.Permissions[p] != lvl {
			return fmt.Errorf("the token holds %s=%q, not the requested %s", p, t.Permissions[p], lvl)
		}
	}
	for p, lvl := range t.Permissions {
		if _, asked := perms[p]; !asked && (p != "metadata" || lvl != "read") {
			return fmt.Errorf("the token holds %s=%s, which was not requested", p, lvl)
		}
	}
	return nil
}

// appJWT is the App's own 9-minute credential, backdated a minute for clock skew.
func (m *Minter) appJWT(key *rsa.PrivateKey) (string, error) {
	now := m.Now()
	claims := jwt.MapClaims{
		"iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": strconv.FormatInt(m.AppID, 10),
	}
	return jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
}

func (m *Minter) installation(ctx context.Context, appToken, repo string) (int64, error) {
	now := m.Now()
	m.mu.Lock()
	in, ok := m.installs[repo]
	m.mu.Unlock()
	if ok && now.Sub(in.at) < installTTL {
		return in.id, nil
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := m.call(ctx, http.MethodGet, "/repos/"+m.Owner+"/"+repo+"/installation", appToken, nil, http.StatusOK, &out); err != nil {
		return 0, err
	}
	m.mu.Lock()
	if m.installs == nil {
		m.installs = map[string]install{}
	}
	for r, in := range m.installs {
		if now.Sub(in.at) >= installTTL {
			delete(m.installs, r)
		}
	}
	m.installs[repo] = install{out.ID, now}
	m.mu.Unlock()
	return out.ID, nil
}

func (m *Minter) call(ctx context.Context, method, path, bearer string, body []byte, want int, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, m.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := m.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("github %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("github %s %s: %w", method, path, err)
	}
	if resp.StatusCode != want {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(b, &e)
		return &StatusError{Method: method, Path: path, Status: resp.StatusCode, Message: e.Message}
	}
	return json.Unmarshal(b, out)
}

// StatusError is a GitHub answer other than the one a call expected.
type StatusError struct {
	Method, Path string
	Status       int
	Message      string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("github %s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Message)
}
