// Package client calls the broker's API. `sesame` is its only user.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	BaseURL string
	Handle  string
	HTTP    *http.Client
}

// FromEnv reads SESAME_URL (default http://sesame, the broker's MagicDNS
// name on a laptop) and SESAME_HANDLE (a CI repository's sesame_client secret).
func FromEnv(getenv func(string) string) *Client {
	base := getenv("SESAME_URL")
	if base == "" {
		base = "http://sesame"
	}
	return &Client{BaseURL: strings.TrimRight(base, "/"), Handle: getenv("SESAME_HANDLE"), HTTP: &http.Client{Timeout: 30 * time.Second}}
}

type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("broker: HTTP %d: %s", e.Status, e.Message) }

type GitHubToken struct {
	Token       string            `json:"token"`
	ExpiresAt   time.Time         `json:"expires_at"`
	Repo        string            `json:"repo"`
	Permissions map[string]string `json:"permissions"`
}

type AWSCreds struct {
	AccessKeyID     string    `json:"access_key_id"`
	SecretAccessKey string    `json:"secret_access_key"`
	SessionToken    string    `json:"session_token"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type Secret struct {
	Value     string     `json:"value"`
	RotatedAt *time.Time `json:"rotated_at,omitempty"`
	RotateBy  string     `json:"rotate_by"`
}

type WhoAmI struct {
	Addr    string   `json:"addr"`
	Node    string   `json:"node"`
	NodeKey string   `json:"node_key"`
	Tags    []string `json:"tags"`
	Login   string   `json:"login"`
	Client  string   `json:"client"`
	Denied  string   `json:"denied"`
}

func (c *Client) GitHubToken(ctx context.Context, repo string, perms map[string]string) (*GitHubToken, error) {
	var out GitHubToken
	return &out, c.do(ctx, http.MethodPost, "/v1/github/token", map[string]any{"repo": repo, "permissions": perms}, &out)
}

func (c *Client) AWSCreds(ctx context.Context, role string, seconds int32) (*AWSCreds, error) {
	var out AWSCreds
	return &out, c.do(ctx, http.MethodPost, "/v1/aws/creds", map[string]any{"role": role, "duration_seconds": seconds}, &out)
}

func (c *Client) Secret(ctx context.Context, name string) (*Secret, error) {
	var out Secret
	return &out, c.do(ctx, http.MethodGet, "/v1/secret/"+url.PathEscape(name), nil, &out)
}

func (c *Client) WhoAmI(ctx context.Context) (*WhoAmI, error) {
	var out WhoAmI
	return &out, c.do(ctx, http.MethodGet, "/v1/whoami", nil, &out)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Handle != "" {
		req.Header.Set("Authorization", "Bearer "+c.Handle)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("broker unreachable at %s: %w", c.BaseURL, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) != nil || e.Error == "" {
			e.Error = strings.TrimSpace(string(b))
		}
		return &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	return json.Unmarshal(b, out)
}
