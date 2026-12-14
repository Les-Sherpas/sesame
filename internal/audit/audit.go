// Package audit writes one JSON line per broker event to stdout, which the k3s log
// collector ships to VictoriaLogs. No field ever holds a credential value.
//
// Lines are numbered from 1 at each start (seq) and chained: prev is the SHA-256 of the
// previous line's bytes. A gap in seq, or a prev that does not match, shows a line that
// was dropped or altered between the broker and the log store.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
)

// Event values: grant, deny, error, whoami, reload, reload_failed, tls_reload,
// tls_reload_failed, rotate_by_breach, registry_warning, heartbeat.
type Event struct {
	Time    time.Time `json:"ts"`
	Seq     uint64    `json:"seq"`
	Prev    string    `json:"prev"`
	Event   string    `json:"event"`
	Request string    `json:"request_id,omitempty"`
	Peer    string    `json:"peer,omitempty"`
	Node    string    `json:"node,omitempty"`
	NodeKey string    `json:"node_key,omitempty"`
	Tags    []string  `json:"tags,omitempty"`
	Login   string    `json:"login,omitempty"`
	// Listener is "public" on every event of the public listener, empty on the tailnet's.
	Listener string `json:"listener,omitempty"`
	// Auth, Issuer and Subject name a public-listener caller (workload.Identity);
	// ForwardedFor is the X-Forwarded-For the ingress sets, informational only.
	Auth         string `json:"auth,omitempty"`
	Issuer       string `json:"issuer,omitempty"`
	Subject      string `json:"subject,omitempty"`
	ForwardedFor string `json:"forwarded_for,omitempty"`
	Client       string `json:"client,omitempty"`
	// StepUp is the fingerprint of the step-up key of a break-glass request.
	StepUp string            `json:"step_up,omitempty"`
	Engine string            `json:"engine,omitempty"`
	Target string            `json:"target,omitempty"`
	Scope  map[string]string `json:"scope,omitempty"`
	Status int               `json:"status,omitempty"`
	Reason string            `json:"reason,omitempty"`
	// What a grant handed out, to tie it to the GitHub audit log or CloudTrail: the
	// credential's expiry, the first 16 hex of SHA-256(token) for a GitHub token, the
	// STS AssumedRoleId and session duration for AWS.
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	TokenSHA256     string     `json:"token_sha256,omitempty"`
	AssumedRoleID   string     `json:"assumed_role_id,omitempty"`
	DurationSeconds int32      `json:"duration_seconds,omitempty"`
	// Digest, RegistrySHA256, Handles and the signing times describe the snapshot a
	// reload put in service; for tls_reload, Digest is the SHA-256 of the certificate's
	// DER. Version and Commit name the broker that started.
	Digest           string     `json:"digest,omitempty"`
	RegistrySHA256   string     `json:"registry_sha256,omitempty"`
	Handles          *int       `json:"handles,omitempty"`
	RegistrySignedAt *time.Time `json:"registry_signed_at,omitempty"`
	HandlesSignedAt  *time.Time `json:"handles_signed_at,omitempty"`
	Version          string     `json:"version,omitempty"`
	Commit           string     `json:"commit,omitempty"`
}

type Logger struct {
	W   io.Writer
	Now func() time.Time
	// Err receives a line about every event that could not be written to W (stderr in
	// the broker: the container's other stream).
	Err io.Writer

	mu   sync.Mutex
	seq  uint64
	prev [sha256.Size]byte
}

func (l *Logger) Log(e Event) {
	e.Time = l.Now().UTC()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e.Seq, e.Prev = l.seq, hex.EncodeToString(l.prev[:])
	b, err := json.Marshal(e)
	if err != nil {
		l.fail(e, err)
		return
	}
	b = append(b, '\n')
	if _, err := l.W.Write(b); err != nil {
		l.fail(e, err)
		return
	}
	l.prev = sha256.Sum256(b)
}

// fail reports an event that was not written; its seq stays used, so the gap shows.
func (l *Logger) fail(e Event, err error) {
	if l.Err != nil {
		fmt.Fprintf(l.Err, "audit: event %d (%s) not written: %v\n", e.Seq, e.Event, err)
	}
}
