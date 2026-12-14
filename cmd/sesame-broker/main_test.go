package main

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/Les-Sherpas/sesame/internal/audit"
	"github.com/Les-Sherpas/sesame/internal/material"
)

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
