package workload

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	leeway           = 30 * time.Second
	maxTokenLife     = time.Hour
	maxAssertionLife = 5 * time.Minute
	maxJTILength     = 128
)

// bearer routes a JWT by its unverified iss: a registered issuer's URL, or the name of a
// workload holding a key. Nothing else in the token is read before its signature checks.
func (v *Verifier) bearer(ctx context.Context, raw string, reg *registry.Registry) (*registry.Client, Identity, error) {
	var peek jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &peek); err != nil {
		return nil, Identity{}, unauthorized("malformed token: " + err.Error())
	}
	if is, ok := reg.IssuerByURL(peek.Issuer); ok {
		return v.issuerToken(ctx, raw, is, reg)
	}
	if c, ok := reg.Client(peek.Issuer); ok && c.Kind == registry.KindWorkload &&
		slices.ContainsFunc(c.Federation, func(f registry.Federation) bool { return f.Key != nil }) {
		return v.assertion(raw, c)
	}
	return nil, Identity{}, unauthorized(fmt.Sprintf("iss %s is neither a registered issuer nor a workload with a key", quote(peek.Issuer)))
}

func (v *Verifier) parser(methods []string, extra ...jwt.ParserOption) *jwt.Parser {
	return jwt.NewParser(append([]jwt.ParserOption{
		jwt.WithValidMethods(methods), jwt.WithAudience(v.Audience), jwt.WithLeeway(leeway),
		jwt.WithTimeFunc(v.Now), jwt.WithExpirationRequired(), jwt.WithIssuedAt(),
	}, extra...)...)
}

func (v *Verifier) issuerToken(ctx context.Context, raw string, is *registry.Issuer, reg *registry.Registry) (*registry.Client, Identity, error) {
	id := Identity{Auth: AuthOIDC, Issuer: is.URL}
	claims := jwt.MapClaims{}
	_, err := v.parser([]string{"RS256", "ES256"}, jwt.WithIssuer(is.URL)).ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return v.issuerKeys(ctx, is, kid)
	})
	if err == nil {
		err = lifetime(claims, maxTokenLife)
	}
	if err != nil {
		return nil, id, unauthorized("token: " + err.Error())
	}
	id.Subject, _ = claims.GetSubject()
	c, ok := workloadFor(reg, func(f registry.Federation) bool {
		return f.OIDC != nil && f.OIDC.Issuer == is.Name && f.OIDC.Subject == id.Subject && claimsMatch(claims, f.OIDC.Claims) &&
			workflowMatches(claims, f.OIDC.Workflow)
	})
	if !ok {
		return nil, id, unauthorized(fmt.Sprintf("no workload federates subject %q of issuer %s with these claims", id.Subject, is.Name))
	}
	if is.URL == registry.GitHubActionsIssuerURL {
		id.Run = actionsRun(claims)
	}
	return c, id, nil
}

// issuerKeys returns the key named kid, or every key when the token names none.
func (v *Verifier) issuerKeys(ctx context.Context, is *registry.Issuer, kid string) (any, error) {
	set := is.Keys
	if set == nil {
		var err error
		if set, err = v.JWKS.Keys(ctx, is.JWKSURI, kid); err != nil {
			return nil, err
		}
	}
	all := jwt.VerificationKeySet{}
	if kid != "" {
		keys, ok := set[kid]
		if !ok {
			return nil, fmt.Errorf("issuer %s has no key %s", is.Name, quote(kid))
		}
		for _, k := range keys {
			all.Keys = append(all.Keys, k)
		}
		return all, nil
	}
	for _, keys := range set {
		for _, k := range keys {
			all.Keys = append(all.Keys, k)
		}
	}
	return all, nil
}

func (v *Verifier) assertion(raw string, c *registry.Client) (*registry.Client, Identity, error) {
	id := Identity{Auth: AuthAssertion, Issuer: c.Name}
	keys := jwt.VerificationKeySet{}
	for _, f := range c.Federation {
		if f.Key != nil {
			keys.Keys = append(keys.Keys, f.Key.Key)
		}
	}
	var claims jwt.RegisteredClaims
	_, err := v.parser([]string{"EdDSA"}, jwt.WithSubject(c.Name)).ParseWithClaims(raw, &claims, func(*jwt.Token) (any, error) { return keys, nil })
	if err == nil {
		err = lifetime(&claims, maxAssertionLife)
	}
	if err == nil {
		switch {
		case claims.ID == "" || len(claims.ID) > maxJTILength:
			err = fmt.Errorf("jti must hold 1 to %d characters", maxJTILength)
		case claims.IssuedAt.Before(v.Started):
			err = errors.New("issued before the broker started, whose jti memory begins then")
		}
	}
	if err != nil {
		return nil, id, unauthorized("assertion: " + err.Error())
	}
	if !v.jtis.use(c.Name, claims.ID, claims.ExpiresAt.Time, v.Now()) {
		return nil, id, unauthorized("assertion: jti already used")
	}
	id.Subject = c.Name
	return c, id, nil
}

// lifetime requires iat and bounds exp - iat (the parser has required exp).
func lifetime(c jwt.Claims, limit time.Duration) error {
	iat, err := c.GetIssuedAt()
	if err != nil || iat == nil {
		return errors.New("token has no iat")
	}
	exp, err := c.GetExpirationTime()
	if err != nil || exp == nil {
		return errors.New("token has no exp")
	}
	if life := exp.Sub(iat.Time); life > limit {
		return fmt.Errorf("token lives %s, more than %s", life, limit)
	}
	return nil
}

// workflowMatches holds when no workflow is pinned, or when the token's job runs that
// workflow file of its own repository at the ref the run was triggered on:
// job_workflow_ref is <repository>/<workflow>@<ref>. It compares the triggering ref, not
// job_workflow_sha: the file is the one at that ref when the run started.
func workflowMatches(claims jwt.MapClaims, workflow string) bool {
	if workflow == "" {
		return true
	}
	repo, _ := claims["repository"].(string)
	ref, _ := claims["ref"].(string)
	got, _ := claims["job_workflow_ref"].(string)
	return repo != "" && ref != "" && got == repo+"/"+workflow+"@"+ref
}

// claimsMatch holds when every wanted claim is a string claim of the token with that value.
func claimsMatch(claims jwt.MapClaims, want map[string]string) bool {
	for k, v := range want {
		if got, ok := claims[k].(string); !ok || got != v {
			return false
		}
	}
	return true
}
