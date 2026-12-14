// Package identity names the tailnet peer behind a connection and maps it, with its
// bearer handle if it is a CI node, to one registry client.
package identity

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"tailscale.com/client/tailscale/apitype"

	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	TagWoodpecker = "tag:woodpecker"
	// ReasonNotPinned starts every refusal of an operator login from an unpinned device.
	ReasonNotPinned = "operator node not pinned"
)

type Peer struct {
	Addr string `json:"addr"`
	Node string `json:"node"`
	// NodeKey is the node's WireGuard public key ("nodekey:<hex>"), which the tailnet
	// proves on every packet: a Headscale API key can rename a node or its user, not
	// forge another node's key.
	NodeKey string   `json:"node_key,omitempty"`
	Tags    []string `json:"tags"`
	Login   string   `json:"login"`
}

// WhoIser is the slice of tsnet's LocalClient the broker uses.
type WhoIser interface {
	WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
}

func Lookup(ctx context.Context, w WhoIser, remoteAddr string) (Peer, error) {
	r, err := w.WhoIs(ctx, remoteAddr)
	if err != nil {
		return Peer{}, err
	}
	p := Peer{Addr: remoteAddr}
	if r.Node != nil {
		p.Node, p.Tags = r.Node.Name, r.Node.Tags
		if !r.Node.Key.IsZero() {
			p.NodeKey = r.Node.Key.String()
		}
	}
	// A tagged node's user profile is a placeholder, never a person.
	if len(p.Tags) == 0 && r.UserProfile != nil {
		p.Login = r.UserProfile.LoginName
	}
	return p, nil
}

type Denied struct {
	Status int
	Reason string
}

func (d *Denied) Error() string { return d.Reason }

func Resolve(p Peer, authorization string, snap *material.Snapshot) (*registry.Client, error) {
	if len(p.Tags) > 0 {
		// Exactly [tag:woodpecker]: a node that also carries another tag was given it by
		// someone who can tag nodes, and is not a CI node the ACLs were written for.
		if !slices.Equal(p.Tags, []string{TagWoodpecker}) {
			return nil, &Denied{http.StatusForbidden, fmt.Sprintf("node tags %v are not admitted: a CI node carries exactly [%s]", p.Tags, TagWoodpecker)}
		}
		handle, ok := strings.CutPrefix(authorization, "Bearer ")
		if !ok || handle == "" {
			return nil, &Denied{http.StatusUnauthorized, "a tag:woodpecker peer must present its broker handle"}
		}
		name, ok := snap.Handles[material.HashHandle(handle)]
		if !ok {
			return nil, &Denied{http.StatusUnauthorized, "unknown broker handle"}
		}
		c, ok := snap.Registry.Client(name)
		if !ok || !c.IsCI() {
			return nil, &Denied{http.StatusUnauthorized, "unknown broker handle"}
		}
		return c, nil
	}
	if authorization != "" {
		return nil, &Denied{http.StatusForbidden, "an operator peer acts as itself and presents no bearer"}
	}
	c, ok := snap.Registry.OperatorByLogin(p.Login)
	if !ok {
		return nil, &Denied{http.StatusForbidden, fmt.Sprintf("login %q is not a registered operator", p.Login)}
	}
	// The login alone is a name anyone holding the Headscale API key can give a node:
	// the operator is admitted only from a device whose node key it pins.
	if len(c.NodeKeys) == 0 {
		return nil, &Denied{http.StatusForbidden, ReasonNotPinned}
	}
	if p.NodeKey == "" || !slices.Contains(c.NodeKeys, p.NodeKey) {
		return nil, &Denied{http.StatusForbidden, fmt.Sprintf("%s: node key %q is not in the node_keys of %s", ReasonNotPinned, p.NodeKey, c.Name)}
	}
	return c, nil
}
