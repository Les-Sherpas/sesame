package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Les-Sherpas/sesame/internal/aptsign"
	"github.com/Les-Sherpas/sesame/internal/authz"
	"github.com/Les-Sherpas/sesame/internal/github"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

// aptSign is the apt signing oracle: it signs a Release file with a gpg-key static secret
// the caller may sign with (an apt_sign grant covering the Release's Suite and Codename)
// and returns InRelease and Release.gpg. The key never leaves the broker.
//
// Every request is of a release: repo, tag and commit. A CI client names them (repo is
// its own, which it may omit); a workload's come from its GitHub Actions token (see
// runRelease). The broker signs only when GitHub shows that tag pointing at commit, commit
// on the repository's default branch, and that branch changing only through pull requests
// (github.VerifyRelease). The audit line of every signature holds the repository, tag,
// commit, suite, Release digest and key fingerprint.
func (s *Server) aptSign(w http.ResponseWriter, r *http.Request, auth authenticator) {
	c, ok := auth(w, r, "apt_sign", "", maxSignBody)
	if !ok {
		return
	}
	var in struct {
		Key     string `json:"key"`
		Release []byte `json:"release"` // base64 in JSON
		Repo    string `json:"repo"`
		Tag     string `json:"tag"`
		Commit  string `json:"commit"`
	}
	if !s.decode(w, c, &in) {
		return
	}
	c.event.Target = in.Key
	sum := sha256.Sum256(in.Release)
	c.event.Scope = map[string]string{"release_sha256": hex.EncodeToString(sum[:]), "repo": in.Repo, "tag": in.Tag, "commit": in.Commit}
	if c.client.IsCI() {
		own := registry.RepoOf(c.client.Name)
		if in.Repo != "" && in.Repo != own {
			s.refuse(w, c.event, http.StatusForbidden, fmt.Sprintf("client %s signs releases of %s only, not %s", c.client.Name, own, in.Repo))
			return
		}
		in.Repo = own
		c.event.Scope["repo"] = own
	}
	suites, err := aptsign.Suites(in.Release)
	if err != nil {
		s.refuse(w, c.event, http.StatusBadRequest, "release: "+err.Error())
		return
	}
	c.event.Scope["suite"] = strings.Join(suites, ",")
	if err := authz.AptSign(c.client, c.stepUp, in.Key, suites); err != nil {
		s.refuse(w, c.event, http.StatusForbidden, err.Error())
		return
	}
	// After authorization, so that a request refused for its key or suite keeps the token.
	if c.client.Kind == registry.KindWorkload {
		repo, tag, commit, err := s.runRelease(c, in.Repo, in.Tag, in.Commit)
		if err != nil {
			s.refuse(w, c.event, http.StatusForbidden, err.Error())
			return
		}
		in.Repo, in.Tag, in.Commit = repo, tag, commit
		c.event.Scope["repo"], c.event.Scope["tag"], c.event.Scope["commit"] = repo, tag, commit
	}
	if !registry.ValidRepo(in.Repo) || in.Tag == "" || in.Commit == "" {
		s.refuse(w, c.event, http.StatusBadRequest, "bad request: repo, tag and commit name the release being signed")
		return
	}
	if !s.throttle(w, c) {
		return
	}
	key, ok := c.snap.AptKeys[in.Key]
	if !ok {
		s.refuse(w, c.event, http.StatusServiceUnavailable, fmt.Sprintf("the signing key %s is not loaded", in.Key))
		return
	}
	if c.snap.AppKey == nil {
		s.refuse(w, c.event, http.StatusServiceUnavailable, "the App key is not loaded: the release cannot be checked")
		return
	}
	rel, err := s.GitHub.VerifyRelease(r.Context(), c.snap.AppKey, in.Repo, in.Tag, in.Commit)
	if err != nil {
		var refusal *github.ReleaseRefusal
		if errors.As(err, &refusal) {
			s.refuse(w, c.event, http.StatusForbidden, "release: "+refusal.Reason)
			return
		}
		s.upstreamError(w, c, "GitHub", err)
		return
	}
	c.event.Scope["branch"], c.event.Scope["branch_head"] = rel.Branch, rel.BranchHead
	c.event.Scope["fingerprint"] = aptsign.Fingerprint(key)
	inRelease, releaseGPG, err := aptsign.Sign(key, in.Release, s.Now())
	if err != nil {
		c.event.Event, c.event.Status, c.event.Reason = "error", http.StatusInternalServerError, "sign: "+err.Error()
		s.Audit.Log(c.event)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "signing failed: see the broker's audit log, request_id " + c.event.Request})
		return
	}
	s.grant(w, c.event, map[string]string{
		"inrelease":   string(inRelease),
		"release_gpg": string(releaseGPG),
		"fingerprint": c.event.Scope["fingerprint"],
		"suite":       suites[0],
		"repo":        in.Repo,
		"tag":         in.Tag,
		"commit":      in.Commit,
	})
}

// runRelease is the release a workload's GitHub Actions job signs: the repository and
// commit its token names (repository, sha), and the tag its run was triggered on, or,
// for a run on a branch, the tag the request names, which VerifyRelease must then find
// pointing at that commit. A request naming another repository, commit or tag than the
// token is refused: nothing in it replaces what the token says. The token signs once
// (workload.SigningRun).
func (s *Server) runRelease(c *call, repo, tag, commit string) (string, string, string, error) {
	run, err := s.Workload.SigningRun(c.proof, c.client.Name)
	if err != nil {
		return "", "", "", err
	}
	c.event.Scope["workflow"], c.event.Scope["run_id"] = run.JobWorkflowRef, run.RunID
	owner, name, _ := strings.Cut(run.Repository, "/")
	if owner != s.Owner {
		return "", "", "", fmt.Errorf("the token's repository %s is not of %s", run.Repository, s.Owner)
	}
	if repo != "" && repo != name || commit != "" && commit != run.SHA {
		return "", "", "", fmt.Errorf("the request names %s at %s, the token %s at %s: the repository and commit come from the token", repo, commit, name, run.SHA)
	}
	if t, ok := run.Tag(); ok {
		if tag != "" && tag != t {
			return "", "", "", fmt.Errorf("the request names tag %s, the token's run is of tag %s", tag, t)
		}
		tag = t
	}
	return name, tag, run.SHA, nil
}
