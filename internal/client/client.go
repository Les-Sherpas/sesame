// Package client calls the broker's API. `sesame` is its only user.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// DefaultURL is the broker's fully qualified MagicDNS name (Headscale base_domain
// nodes.sherpas.com). A single-label name would go through the network's search
// domain whenever MagicDNS is off, and a hostile network could answer it.
const DefaultURL = "http://sesame.nodes.sherpas.com"

// The tailnet's address ranges: Tailscale's CGNAT IPv4 range and its IPv6 ULA prefix.
var tailnetPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

type Client struct {
	BaseURL string
	Handle  string
	// Prover proves a workload on the public listener (SESAME_AUTH); Handle is then empty.
	Prover Prover
	HTTP   *http.Client
}

// FromEnv reads SESAME_URL, SESAME_HANDLE (a CI repository's sesame_client secret) and
// SESAME_AUTH. With SESAME_AUTH the client is a workload: SESAME_URL must be the broker's
// public https:// URL, which is also the audience of every proof. Otherwise, without
// SESAME_URL the client calls DefaultURL and connects only to a tailnet address, whatever
// the name resolved to; an explicit SESAME_URL (a CI node's sesame proxy, a test broker)
// is used as given.
func FromEnv(getenv func(string) string) (*Client, error) {
	hc := &http.Client{Timeout: 30 * time.Second}
	base := strings.TrimRight(getenv("SESAME_URL"), "/")
	if mode := getenv("SESAME_AUTH"); mode != "" {
		if getenv("SESAME_HANDLE") != "" {
			return nil, errors.New("SESAME_AUTH and SESAME_HANDLE are exclusive: a workload has no handle")
		}
		if u, err := url.Parse(base); base == "" || err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, errors.New("SESAME_AUTH needs SESAME_URL, the broker's public https:// URL")
		}
		p, err := proverFromEnv(mode, base, getenv)
		if err != nil {
			return nil, err
		}
		return &Client{BaseURL: base, Prover: p, HTTP: hc}, nil
	}
	if base == "" {
		base = DefaultURL
		hc.Transport = tailnetOnly()
	}
	return &Client{BaseURL: base, Handle: getenv("SESAME_HANDLE"), HTTP: hc}, nil
}

// tailnetOnly is a transport that dials tailnet addresses alone and no proxy.
func tailnetOnly() *http.Transport {
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error { return CheckTailnet(address) },
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = d.DialContext
	return t
}

// CheckTailnet accepts a resolved "ip:port" inside the tailnet's ranges.
func CheckTailnet(address string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("broker address %q: %w", address, err)
	}
	ip := ap.Addr().Unmap()
	for _, p := range tailnetPrefixes {
		if p.Contains(ip) {
			return nil
		}
	}
	return fmt.Errorf("%s answered with %s, outside the tailnet (%s): is Tailscale up with MagicDNS? Set SESAME_URL to override", DefaultURL, ip, tailnetPrefixes)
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
	// Auth, Issuer and Subject describe a workload's proof on the public listener.
	Auth    string `json:"auth"`
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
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
	switch {
	case c.Prover != nil:
		h, err := c.Prover.Authorization(ctx)
		if err != nil {
			return fmt.Errorf("proof: %w", err)
		}
		req.Header.Set("Authorization", h)
	case c.Handle != "":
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
