package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestMint(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var installLookups atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		tok, err := jwt.Parse(bearer, func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
			jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer("6134022"))
		if err != nil || !tok.Valid {
			http.Error(w, `{"message":"bad jwt"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/Les-Sherpas/homebrew-tap/installation":
			installLookups.Add(1)
			w.Write([]byte(`{"id":190870816,"account":{"id":1}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/190870816/access_tokens":
			var body struct {
				Repositories []string          `json:"repositories"`
				Permissions  map[string]string `json:"permissions"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			if len(body.Repositories) != 1 || body.Repositories[0] != "homebrew-tap" || body.Permissions["contents"] != "write" || len(body.Permissions) != 1 {
				http.Error(w, `{"message":"unexpected body"}`, http.StatusUnprocessableEntity)
				return
			}
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"token":"ghs_abc","expires_at":"2026-12-12T11:00:00Z","permissions":{"contents":"write","metadata":"read"},"repository_selection":"selected","repositories":[{"name":"homebrew-tap"}]}`))
		default:
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	now := time.Now()
	m := &Minter{BaseURL: srv.URL, Owner: "Les-Sherpas", AppID: 6134022, HTTP: srv.Client(), Now: func() time.Time { return now }}
	for i := 0; i < 2; i++ {
		got, err := m.Mint(context.Background(), key, "homebrew-tap", map[string]string{"contents": "write"})
		if err != nil {
			t.Fatal(err)
		}
		if got.Token != "ghs_abc" || got.Permissions["contents"] != "write" || got.ExpiresAt.IsZero() {
			t.Fatalf("token = %+v", got)
		}
	}
	if n := installLookups.Load(); n != 1 {
		t.Fatalf("installation looked up %d times, want 1 (cached)", n)
	}
	now = now.Add(installTTL)
	if _, err := m.Mint(context.Background(), key, "homebrew-tap", map[string]string{"contents": "write"}); err != nil {
		t.Fatal(err)
	}
	if n := installLookups.Load(); n != 2 {
		t.Fatalf("installation looked up %d times after the TTL, want 2", n)
	}

	_, err = m.Mint(context.Background(), key, "missing", map[string]string{"contents": "read"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") || !strings.Contains(err.Error(), "Not Found") {
		t.Fatalf("err = %v, want HTTP 404 with GitHub's message", err)
	}
}

// GitHub's answer is checked, not trusted: a token covering more than was asked is refused.
func TestMintRefusesWiderToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, resp := range map[string]string{
		"all repositories":      `{"token":"t","permissions":{"contents":"read"},"repository_selection":"all"}`,
		"another repository":    `{"token":"t","permissions":{"contents":"read"},"repository_selection":"selected","repositories":[{"name":"other"}]}`,
		"two repositories":      `{"token":"t","permissions":{"contents":"read"},"repository_selection":"selected","repositories":[{"name":"r"},{"name":"other"}]}`,
		"write instead of read": `{"token":"t","permissions":{"contents":"write"},"repository_selection":"selected","repositories":[{"name":"r"}]}`,
		"an extra permission":   `{"token":"t","permissions":{"contents":"read","issues":"write"},"repository_selection":"selected","repositories":[{"name":"r"}]}`,
		"a missing permission":  `{"token":"t","permissions":{},"repository_selection":"selected","repositories":[{"name":"r"}]}`,
		"no token":              `{"permissions":{"contents":"read"},"repository_selection":"selected","repositories":[{"name":"r"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.Write([]byte(`{"id":1}`))
					return
				}
				w.WriteHeader(http.StatusCreated)
				w.Write([]byte(resp))
			}))
			defer srv.Close()
			m := &Minter{BaseURL: srv.URL, Owner: "Les-Sherpas", AppID: 1, HTTP: srv.Client(), Now: time.Now}
			if tok, err := m.Mint(context.Background(), key, "r", map[string]string{"contents": "read"}); err == nil {
				t.Fatalf("accepted %+v", tok)
			}
		})
	}
}
