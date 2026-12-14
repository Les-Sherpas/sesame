package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Les-Sherpas/sesame/internal/audit"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/tlscert"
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

// TestServeSeesThePeerOnBothPorts serves one handler on a plain and a TLS listener, as
// the broker does on 80 and 443: on both, r.RemoteAddr (what WhoIs is asked about) is the
// client's own address, and cancelling ctx shuts both down.
func TestServeSeesThePeerOnBothPorts(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"sesame.nodes.sherpas.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(filepath.Join(dir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600)
	cert, err := tlscert.Load(dir)
	if err != nil {
		t.Fatal(err)
	}

	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.RemoteAddr) }), ReadHeaderTimeout: 10 * time.Second}
	go func() { done <- serve(ctx, hs, plainLn, tlsListener(tlsLn, cert)) }()

	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf())
	for _, tc := range []struct {
		addr string
		dial func(network, addr string) (net.Conn, error)
	}{
		{plainLn.Addr().String(), net.Dial},
		{tlsLn.Addr().String(), func(network, addr string) (net.Conn, error) {
			return tls.Dial(network, addr, &tls.Config{ServerName: "sesame.nodes.sherpas.com", RootCAs: roots})
		}},
	} {
		c, err := tc.dial("tcp", tc.addr)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: sesame\r\nConnection: close\r\n\r\n")
		res, err := io.ReadAll(c)
		c.Close()
		if err != nil || !bytes.HasSuffix(res, []byte("\r\n\r\n"+c.LocalAddr().String())) {
			t.Fatalf("%s: response %q, %v; want the peer %s", tc.addr, res, err, c.LocalAddr())
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve after cancel = %v", err)
	}
	for _, ln := range []net.Listener{plainLn, tlsLn} {
		if c, err := net.Dial("tcp", ln.Addr().String()); err == nil {
			c.Close()
			t.Errorf("%s still accepts after shutdown", ln.Addr())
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
	if err != nil || o.SigningKey != nil || o.EnforceTagOnlyWrites {
		t.Fatalf("unset: %+v, %v", o, err)
	}
	if o, err := materialOptions(env(map[string]string{"REGISTRY_ENFORCE_TAG_ONLY_WRITES": "true"})); err != nil || !o.EnforceTagOnlyWrites {
		t.Fatalf("enforce: %+v, %v", o, err)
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
		{"REGISTRY_ENFORCE_TAG_ONLY_WRITES": "yes please"},
	} {
		if _, err := materialOptions(env(bad)); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
}
