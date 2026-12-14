// Package audit writes one JSON line per broker event to stdout, which the k3s log
// collector ships to VictoriaLogs. No field ever holds a credential value.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Event values: grant, deny, error, whoami, reload, reload_failed, rotate_by_breach, heartbeat.
type Event struct {
	Time    time.Time `json:"ts"`
	Event   string    `json:"event"`
	Peer    string    `json:"peer,omitempty"`
	Node    string    `json:"node,omitempty"`
	NodeKey string    `json:"node_key,omitempty"`
	Tags    []string  `json:"tags,omitempty"`
	Login   string    `json:"login,omitempty"`
	// Auth, Issuer and Subject name a public-listener caller (workload.Identity);
	// ForwardedFor is the X-Forwarded-For the ingress sets, informational only.
	Auth         string            `json:"auth,omitempty"`
	Issuer       string            `json:"issuer,omitempty"`
	Subject      string            `json:"subject,omitempty"`
	ForwardedFor string            `json:"forwarded_for,omitempty"`
	Client       string            `json:"client,omitempty"`
	Engine       string            `json:"engine,omitempty"`
	Target       string            `json:"target,omitempty"`
	Scope        map[string]string `json:"scope,omitempty"`
	Status       int               `json:"status,omitempty"`
	Reason       string            `json:"reason,omitempty"`
	// Digest, RegistrySHA256 and Handles describe the snapshot a reload put in service.
	Digest         string `json:"digest,omitempty"`
	RegistrySHA256 string `json:"registry_sha256,omitempty"`
	Handles        *int   `json:"handles,omitempty"`
}

type Logger struct {
	W   io.Writer
	Now func() time.Time
	mu  sync.Mutex
}

func (l *Logger) Log(e Event) {
	e.Time = l.Now().UTC()
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.W.Write(append(b, '\n'))
}
