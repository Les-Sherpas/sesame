package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckTailnet(t *testing.T) {
	for _, ok := range []string{"100.64.0.1:80", "100.127.255.254:80", "[fd7a:115c:a1e0::1]:80", "[::ffff:100.64.0.7]:80"} {
		if err := CheckTailnet(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"100.128.0.1:80", "100.63.255.255:80", "192.168.1.10:80", "127.0.0.1:80", "172.17.0.1:1055", "[::1]:80", "[fd7a:115c:a1e1::1]:80", "sesame:80"} {
		if err := CheckTailnet(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestDefaultURLConnectsOnlyInsideTheTailnet(t *testing.T) {
	// A broker look-alike on a non-tailnet address: what a hostile network's resolver
	// would point the default name at.
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"addr":"a"}`))
	})
	tlsSrv := httptest.NewTLSServer(handler)
	t.Cleanup(tlsSrv.Close)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	c, err := FromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "https://sesame.nodes.sherpas.com" {
		t.Fatalf("default URL = %s", c.BaseURL)
	}
	// Same guarded transport, resolved to 127.0.0.1: refused before any TLS handshake.
	for _, u := range []string{tlsSrv.URL, srv.URL} {
		c.BaseURL = u
		if _, err := c.WhoAmI(context.Background()); err == nil || !strings.Contains(err.Error(), "outside the tailnet") {
			t.Fatalf("guarded default reached %s: err = %v", u, err)
		}
	}

	explicit, err := FromEnv(func(k string) string {
		if k == "SESAME_URL" {
			return srv.URL + "/"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := explicit.WhoAmI(context.Background()); err != nil {
		t.Fatalf("an explicit SESAME_URL is used as given: %v", err)
	}
}
