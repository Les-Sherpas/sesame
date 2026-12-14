// Package workload authenticates the callers of the broker's public listener: a token of
// a registered OIDC issuer, an assertion signed by a workload's Ed25519 key, or a signed
// STS GetCallerIdentity request. Every proof names the broker's public URL as its
// audience and resolves to one kind: workload client of the registry, or a refusal.
package workload

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Les-Sherpas/sesame/internal/identity"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	AuthOIDC      = "oidc"
	AuthAssertion = "assertion"
	AuthAWS       = "aws"
	// AWSScheme is the Authorization scheme of a signed GetCallerIdentity request.
	AWSScheme = "Sesame-AWS-STS"
)

// Identity is what a proof established, for the audit line and whoami: how the caller
// authenticated, who vouched (issuer URL, the workload itself, or the STS host) and the
// subject (token sub, workload name, or STS ARN).
type Identity struct {
	Auth    string `json:"auth,omitempty"`
	Issuer  string `json:"issuer,omitempty"`
	Subject string `json:"subject,omitempty"`
}

type Verifier struct {
	// Audience is the broker's public URL; every proof must name it.
	Audience string
	Now      func() time.Time
	// Started is when the broker started: the jti memory begins then.
	Started time.Time
	// JWKS serves the issuers declared with jwks_uri.
	JWKS *RemoteKeys
	// STS sends the signed GetCallerIdentity requests; it should refuse redirects.
	STS *http.Client

	jtis jtiCache
}

// Resolve authenticates r against the registry in snap. A refusal is an *identity.Denied:
// 401 for a missing or invalid proof, 403 for a valid proof no workload claims.
func (v *Verifier) Resolve(r *http.Request, snap *material.Snapshot) (*registry.Client, Identity, error) {
	auth := r.Header.Get("Authorization")
	if raw, ok := strings.CutPrefix(auth, "Bearer "); ok && raw != "" {
		return v.bearer(r.Context(), raw, snap.Registry)
	}
	if enc, ok := strings.CutPrefix(auth, AWSScheme+" "); ok && enc != "" {
		return v.awsProof(r.Context(), enc, snap.Registry)
	}
	return nil, Identity{}, unauthorized("present a workload proof: Bearer <token> or " + AWSScheme + " <signed request>")
}

// quote renders a value an unauthenticated caller chose, cut to 64 bytes, for a refusal
// reason: the reason reaches both the response and the audit log.
func quote(s string) string {
	const limit = 64
	if len(s) > limit {
		return strconv.Quote(s[:limit]) + "…"
	}
	return strconv.Quote(s)
}

func unauthorized(reason string) error {
	return &identity.Denied{Status: http.StatusUnauthorized, Reason: reason}
}

func forbidden(reason string) error {
	return &identity.Denied{Status: http.StatusForbidden, Reason: reason}
}

// workloadFor returns the workload client with a federation entry match accepts. The
// registry allows each identity in one entry only, so there is at most one.
func workloadFor(reg *registry.Registry, match func(registry.Federation) bool) (*registry.Client, bool) {
	for i := range reg.Clients {
		c := &reg.Clients[i]
		if c.Kind != registry.KindWorkload {
			continue
		}
		for _, f := range c.Federation {
			if match(f) {
				return c, true
			}
		}
	}
	return nil, false
}

// jtiCache remembers each assertion until it expires, so that it is accepted once.
type jtiCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// use records the client's jti until exp (plus the leeway the parser grants) and reports
// whether it was new. Expired entries are dropped on the way.
func (j *jtiCache) use(client, jti string, exp, now time.Time) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.seen == nil {
		j.seen = map[string]time.Time{}
	}
	for k, until := range j.seen {
		if now.After(until) {
			delete(j.seen, k)
		}
	}
	key := client + "\x00" + jti
	if _, dup := j.seen[key]; dup {
		return false
	}
	j.seen[key] = exp.Add(leeway)
	return true
}
