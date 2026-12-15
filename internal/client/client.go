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

	"github.com/Les-Sherpas/sesame/internal/stepup"
)

// DefaultURL is the broker's fully qualified MagicDNS name (Headscale base_domain
// nodes.sherpas.com). A single-label name would go through the network's search
// domain whenever MagicDNS is off, and a hostile network could answer it. HTTPS: the
// broker's port 443 serves a public Let's Encrypt certificate for this name.
const DefaultURL = "https://sesame.nodes.sherpas.com"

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
	// StepUp, when set, signs every request for the operator's break_glass grants.
	StepUp stepup.Signer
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
		// base is the audience of every proof and the prefix of every request path: an
		// origin alone, as the broker's PUBLIC_URL is.
		if u, err := url.Parse(base); base == "" || err != nil || u.Scheme != "https" || u.Host == "" ||
			u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.User != nil || u.Fragment != "" {
			return nil, errors.New("SESAME_AUTH needs SESAME_URL, the broker's public https:// origin with no path")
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

type AptSignature struct {
	InRelease   string `json:"inrelease"`
	ReleaseGPG  string `json:"release_gpg"`
	Fingerprint string `json:"fingerprint"`
	Suite       string `json:"suite"`
	Repo        string `json:"repo"`
	Tag         string `json:"tag"`
	Commit      string `json:"commit"`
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

// AptSign has the broker sign an apt Release file with the gpg-key static secret key.
// The release is named by repo (empty: the client's own), tag and the commit the tag points at.
func (c *Client) AptSign(ctx context.Context, key, repo, tag, commit string, release []byte) (*AptSignature, error) {
	var out AptSignature
	return &out, c.do(ctx, http.MethodPost, "/v1/apt/sign", map[string]any{"key": key, "release": release, "repo": repo, "tag": tag, "commit": commit}, &out)
}

func (c *Client) WhoAmI(ctx context.Context) (*WhoAmI, error) {
	var out WhoAmI
	return &out, c.do(ctx, http.MethodGet, "/v1/whoami", nil, &out)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var b []byte
	if in != nil {
		var err error
		if b, err = json.Marshal(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	if c.StepUp != nil {
		if err := stepup.Sign(req, b, c.StepUp, time.Now()); err != nil {
			return err
		}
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
	// An apt signature answer carries the InRelease file: up to 1 MiB of Release.
	b, err = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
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
