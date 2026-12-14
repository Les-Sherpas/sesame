package identity

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	pinnedKey = "nodekey:41a2aef0edb2533d56636dd40a3d2c1f8c5f52eb9f98d68d5a09e25f28dc3122"
	otherKey  = "nodekey:3c9df4fa5cfba5bd47b6dd5bde4572a75143eb6ce87522a251fded89547f31b9"
)

func nodeKey(t *testing.T, s string) key.NodePublic {
	t.Helper()
	var k key.NodePublic
	if err := k.UnmarshalText([]byte(s)); err != nil {
		t.Fatal(err)
	}
	return k
}

type fake map[string]*apitype.WhoIsResponse

func (f fake) WhoIs(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
	if r, ok := f[addr]; ok {
		return r, nil
	}
	return nil, errors.New("no peer")
}

func TestLookup(t *testing.T) {
	w := fake{
		"a": {Node: &tailcfg.Node{Name: "r1.", Tags: []string{TagWoodpecker}}, UserProfile: &tailcfg.UserProfile{LoginName: "tagged-devices"}},
		"b": {Node: &tailcfg.Node{Name: "laptop.", Key: nodeKey(t, pinnedKey)}, UserProfile: &tailcfg.UserProfile{LoginName: "loup"}},
	}
	p, err := Lookup(context.Background(), w, "a")
	if err != nil || p.Login != "" || p.Node != "r1." || p.Tags[0] != TagWoodpecker {
		t.Fatalf("tagged peer = %+v, %v", p, err)
	}
	p, err = Lookup(context.Background(), w, "b")
	if err != nil || p.Login != "loup" || len(p.Tags) != 0 || p.NodeKey != pinnedKey {
		t.Fatalf("user peer = %+v, %v", p, err)
	}
	if _, err := Lookup(context.Background(), w, "c"); err == nil {
		t.Fatal("unknown peer must fail")
	}
}

func TestResolve(t *testing.T) {
	reg, err := registry.Load("../registry/testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	snap := &material.Snapshot{Registry: reg, Handles: map[string]string{material.HashHandle("bh_omp"): "oh-my-pi", material.HashHandle("bh_wl"): "deploy-bot"}}
	wp := Peer{Tags: []string{TagWoodpecker}}
	cases := []struct {
		name   string
		peer   Peer
		auth   string
		client string
		status int
	}{
		{"handle", wp, "Bearer bh_omp", "oh-my-pi", 0},
		{"no handle", wp, "", "", 401},
		{"unknown handle", wp, "Bearer bh_nope", "", 401},
		{"handle naming a workload", wp, "Bearer bh_wl", "", 401},
		{"not a bearer", wp, "Basic bh_omp", "", 401},
		{"tag:ci", Peer{Tags: []string{"tag:ci"}}, "Bearer bh_omp", "", 403},
		{"tag:woodpecker plus another tag", Peer{Tags: []string{TagWoodpecker, "tag:server"}}, "Bearer bh_omp", "", 403},
		{"another tag then tag:woodpecker", Peer{Tags: []string{"tag:ci", TagWoodpecker}}, "Bearer bh_omp", "", 403},
		{"tag:woodpecker twice", Peer{Tags: []string{TagWoodpecker, TagWoodpecker}}, "Bearer bh_omp", "", 403},
		{"operator", Peer{Login: "loup", NodeKey: pinnedKey}, "", "loup", 0},
		{"operator on another device", Peer{Login: "loup", NodeKey: otherKey}, "", "", 403},
		{"operator without node key", Peer{Login: "loup"}, "", "", 403},
		{"operator with bearer", Peer{Login: "loup", NodeKey: pinnedKey}, "Bearer bh_omp", "", 403},
		{"unregistered login", Peer{Login: "denis", NodeKey: pinnedKey}, "", "", 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Resolve(tc.peer, tc.auth, snap)
			if tc.status == 0 {
				if err != nil || c.Name != tc.client {
					t.Fatalf("got %v, %v; want %s", c, err, tc.client)
				}
				return
			}
			var d *Denied
			if !errors.As(err, &d) || d.Status != tc.status {
				t.Fatalf("err = %v, want status %d", err, tc.status)
			}
		})
	}
}

func TestResolveRefusesUnpinnedOperator(t *testing.T) {
	reg, err := registry.Load("../registry/testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// The same registry with loup's node_keys removed: the login still matches, the
	// operator must be refused whatever node it comes from.
	unpinned := *reg
	unpinned.Clients = slices.Clone(reg.Clients)
	for i := range unpinned.Clients {
		unpinned.Clients[i].NodeKeys = nil
	}
	snap := &material.Snapshot{Registry: &unpinned}
	for _, nk := range []string{pinnedKey, otherKey, ""} {
		_, err := Resolve(Peer{Login: "loup", NodeKey: nk}, "", snap)
		var d *Denied
		if !errors.As(err, &d) || d.Status != 403 || d.Reason != ReasonNotPinned {
			t.Fatalf("node %q: err = %v, want 403 %q", nk, err, ReasonNotPinned)
		}
	}
	_, err = Resolve(Peer{Login: "loup", NodeKey: otherKey}, "", &material.Snapshot{Registry: reg})
	if err == nil || !strings.HasPrefix(err.Error(), ReasonNotPinned) {
		t.Fatalf("foreign device: err = %v, want reason starting %q", err, ReasonNotPinned)
	}
}
