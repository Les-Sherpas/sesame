package main

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/Les-Sherpas/sesame/internal/audit"
	"github.com/Les-Sherpas/sesame/internal/material"
)

func TestPublicAudience(t *testing.T) {
	for _, tc := range []struct {
		addr, origin, want string
		ok                 bool
	}{
		{"", "", "", true},
		{":8080", "https://sesame.sherpas.com", "https://sesame.sherpas.com", true},
		{":8080", "https://sesame.sherpas.com/", "", false},
		{":8080", "http://sesame.sherpas.com", "", false},
		{":8080", "https://sesame.sherpas.com/v1", "", false},
		{":8080", "https://sesame.sherpas.com?x=1", "", false},
		{":8080", "", "", false},
		{"", "https://sesame.sherpas.com", "", false},
	} {
		got, err := publicAudience(tc.addr, tc.origin)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("publicAudience(%q, %q) = %q, %v", tc.addr, tc.origin, got, err)
		}
	}
}

func TestReloadEventCarriesTheRegistrySHA256(t *testing.T) {
	var out bytes.Buffer
	log := &audit.Logger{W: &out, Now: time.Now}
	snap := &material.Snapshot{Digest: "d1", RegistrySHA256: "ab12", Handles: map[string]string{"h": "c"}}
	for _, event := range []string{"reload", "reload_failed"} {
		out.Reset()
		log.Log(reloadEvent(event, "r", snap))
		var line map[string]any
		if err := json.Unmarshal(out.Bytes(), &line); err != nil {
			t.Fatal(err)
		}
		if line["event"] != event || line["registry_sha256"] != "ab12" || line["digest"] != "d1" || line["handles"] != 1.0 {
			t.Fatalf("%s line = %s", event, out.String())
		}
	}
}
