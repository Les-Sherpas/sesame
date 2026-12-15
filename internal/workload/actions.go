package workload

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ActionsRun is what a verified GitHub Actions token says of the job that asked for it
// (https://docs.github.com/en/actions/reference/openid-connect-reference). A claim the
// token lacks is empty.
type ActionsRun struct {
	Repository     string // owner/name
	Ref            string // refs/heads/<branch> or refs/tags/<tag>
	SHA            string // the commit the run was triggered on
	EventName      string
	JobWorkflowRef string // <repository>/<workflow file>@<ref>
	RunID          string
	JTI            string
	IssuedAt       time.Time
	ExpiresAt      time.Time
}

var fullSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

func actionsRun(claims jwt.MapClaims) *ActionsRun {
	str := func(k string) string { s, _ := claims[k].(string); return s }
	r := &ActionsRun{
		Repository: str("repository"), Ref: str("ref"), SHA: str("sha"), EventName: str("event_name"),
		JobWorkflowRef: str("job_workflow_ref"), RunID: str("run_id"), JTI: str("jti"),
	}
	if iat, err := claims.GetIssuedAt(); err == nil && iat != nil {
		r.IssuedAt = iat.Time
	}
	if exp, err := claims.GetExpirationTime(); err == nil && exp != nil {
		r.ExpiresAt = exp.Time
	}
	return r
}

// Tag is the tag the run was triggered on, when its ref is one.
func (r *ActionsRun) Tag() (string, bool) {
	tag, ok := strings.CutPrefix(r.Ref, "refs/tags/")
	if !ok {
		return "", false
	}
	return tag, true
}

// SigningRun admits id's token to have one apt Release signed for client and returns
// its run. The token must be a GitHub Actions token of a branch or tag run, never a pull
// request's, naming its repository and commit; each token signs once, and only one issued
// since the broker started, whose memory of used tokens begins then.
func (v *Verifier) SigningRun(id Identity, client string) (*ActionsRun, error) {
	r := id.Run
	switch {
	case r == nil:
		return nil, errors.New("a Release is signed for a GitHub Actions token only")
	case strings.HasPrefix(r.EventName, "pull_request"):
		return nil, fmt.Errorf("the token is of a %s run: a pull request's job signs nothing", r.EventName)
	case !strings.HasPrefix(r.Ref, "refs/heads/") && !strings.HasPrefix(r.Ref, "refs/tags/"):
		return nil, fmt.Errorf("the token's ref %s is neither a branch nor a tag", quote(r.Ref))
	case strings.Count(r.Repository, "/") != 1:
		return nil, fmt.Errorf("the token's repository %s is not owner/name", quote(r.Repository))
	case !fullSHA.MatchString(r.SHA):
		return nil, fmt.Errorf("the token's sha %s is not a full commit hash", quote(r.SHA))
	case r.JTI == "" || len(r.JTI) > maxJTILength:
		return nil, fmt.Errorf("the token's jti must hold 1 to %d characters", maxJTILength)
	case r.IssuedAt.Before(v.Started):
		return nil, errors.New("the token was issued before the broker started, whose memory of used tokens begins then")
	}
	if !v.jtis.use("apt_sign\x00"+client, r.JTI, r.ExpiresAt, v.Now()) {
		return nil, errors.New("the token already had a Release signed: each token signs once")
	}
	return r, nil
}
