package identity

import (
	"context"
	"errors"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"

	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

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
		"b": {Node: &tailcfg.Node{Name: "laptop."}, UserProfile: &tailcfg.UserProfile{LoginName: "loup"}},
	}
	p, err := Lookup(context.Background(), w, "a")
	if err != nil || p.Login != "" || p.Node != "r1." || p.Tags[0] != TagWoodpecker {
		t.Fatalf("tagged peer = %+v, %v", p, err)
	}
	p, err = Lookup(context.Background(), w, "b")
	if err != nil || p.Login != "loup" || len(p.Tags) != 0 {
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
	snap := &material.Snapshot{Registry: reg, Handles: map[string]string{material.HashHandle("bh_omp"): "oh-my-pi"}}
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
		{"not a bearer", wp, "Basic bh_omp", "", 401},
		{"tag:ci", Peer{Tags: []string{"tag:ci"}}, "Bearer bh_omp", "", 403},
		{"operator", Peer{Login: "loup"}, "", "loup", 0},
		{"operator with bearer", Peer{Login: "loup"}, "Bearer bh_omp", "", 403},
		{"unregistered login", Peer{Login: "denis"}, "", "", 403},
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
