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
// Every request names the release it publishes: repo (a CI client's own repository,
// which it may omit), tag and commit. The broker signs only when GitHub shows that tag
// pointing at commit, commit on the repository's default branch, and that branch
// changing only through pull requests (github.VerifyRelease). The audit line of every
// signature holds the repository, tag, commit, suite, Release digest and key fingerprint.
func (s *Server) aptSign(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authenticate(w, r, "apt_sign", "", maxSignBody)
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
	if !registry.ValidRepo(in.Repo) || in.Tag == "" || in.Commit == "" {
		s.refuse(w, c.event, http.StatusBadRequest, "bad request: repo, tag and commit name the release being signed")
		return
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
