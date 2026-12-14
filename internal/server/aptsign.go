package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"github.com/Les-Sherpas/sesame/internal/aptsign"
	"github.com/Les-Sherpas/sesame/internal/authz"
)

// aptSign is the apt signing oracle: it signs a Release file with a gpg-key static secret
// the caller may sign with (an apt_sign grant covering the Release's Suite and Codename)
// and returns InRelease and Release.gpg. The key never leaves the broker.
func (s *Server) aptSign(w http.ResponseWriter, r *http.Request) {
	c, ok := s.authenticate(w, r, "apt_sign", "", maxSignBody)
	if !ok {
		return
	}
	var in struct {
		Key     string `json:"key"`
		Release []byte `json:"release"` // base64 in JSON
	}
	if !s.decode(w, c, &in) {
		return
	}
	c.event.Target = in.Key
	sum := sha256.Sum256(in.Release)
	suites, err := aptsign.Suites(in.Release)
	if err != nil {
		s.refuse(w, c.event, http.StatusBadRequest, "release: "+err.Error())
		return
	}
	c.event.Scope = map[string]string{"suite": strings.Join(suites, ","), "release_sha256": hex.EncodeToString(sum[:])}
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
		"fingerprint": aptsign.Fingerprint(key),
		"suite":       suites[0],
	})
}
