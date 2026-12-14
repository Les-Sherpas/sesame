package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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

// Every phase of a connection is bounded, so an admitted peer cannot hold connections
// open forever (CODE-5).
func TestHTTPServerTimeouts(t *testing.T) {
	hs := newHTTPServer(nil)
	if hs.ReadHeaderTimeout == 0 || hs.ReadTimeout == 0 || hs.WriteTimeout == 0 || hs.IdleTimeout == 0 || hs.MaxHeaderBytes == 0 {
		t.Fatalf("unbounded server: %+v", hs)
	}
}

func TestMaterialOptions(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	o, err := materialOptions(env(nil))
	if err != nil || o.SigningKey != nil {
		t.Fatalf("unset: %+v, %v", o, err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	o, err = materialOptions(env(map[string]string{"MATERIAL_SIGNING_PUBLIC_KEY": pemKey, "MATERIAL_SIGNATURE_MAX_AGE": "36h"}))
	if err != nil || o.SigningKey == nil || o.MaxAge != 36*time.Hour {
		t.Fatalf("set: %+v, %v", o, err)
	}
	for _, bad := range []map[string]string{
		{"MATERIAL_SIGNING_PUBLIC_KEY": "not a key"},
		{"MATERIAL_SIGNATURE_MAX_AGE": "-1h"},
		{"MATERIAL_SIGNATURE_MAX_AGE": "a week"},
	} {
		if _, err := materialOptions(env(bad)); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
}
