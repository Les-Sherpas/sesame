// Package github mints installation tokens of the GitHub App les-sherpas-woodpecker-ci,
// each limited to one repository and the given permissions (D11).
package github

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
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
}

type Minter struct {
	BaseURL string // https://api.github.com
	Owner   string // Les-Sherpas
	AppID   int64
	HTTP    *http.Client
	Now     func() time.Time

	mu       sync.Mutex
	installs map[string]int64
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
	return &t, nil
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
	m.mu.Lock()
	id, ok := m.installs[repo]
	m.mu.Unlock()
	if ok {
		return id, nil
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := m.call(ctx, http.MethodGet, "/repos/"+m.Owner+"/"+repo+"/installation", appToken, nil, http.StatusOK, &out); err != nil {
		return 0, err
	}
	m.mu.Lock()
	if m.installs == nil {
		m.installs = map[string]int64{}
	}
	m.installs[repo] = out.ID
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
		return fmt.Errorf("github %s %s: HTTP %d: %s", method, path, resp.StatusCode, e.Message)
	}
	return json.Unmarshal(b, out)
}
