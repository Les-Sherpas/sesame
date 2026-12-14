package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestUpstreamSpeaksTLSToTheTarget forwards a CI step's plain HTTP to a TLS broker. The
// dialer stands in for tsnet: it reaches the test server whatever address it is given,
// so the certificate must be verified for --target's host (httptest's certificate names
// example.com), not for the address dialled.
func TestUpstreamSpeaksTLSToTheTarget(t *testing.T) {
	broker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "broker "+r.URL.Path)
	}))
	defer broker.Close()
	roots := x509.NewCertPool()
	roots.AddCert(broker.Certificate())
	var mu sync.Mutex
	var dialled []string
	tsDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, address)
		mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, network, broker.Listener.Addr().String())
	}

	dial, err := upstream(tsDial, "example.com:443", false, roots)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serveProxy(ctx, ln, dial, io.Discard)
	defer ln.Close()
	res, err := http.Get("http://" + ln.Addr().String() + "/v1/whoami")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	mu.Lock()
	if string(body) != "broker /v1/whoami" || len(dialled) != 1 || dialled[0] != "example.com:443" {
		t.Fatalf("body %q, dialled %v", body, dialled)
	}
	mu.Unlock()

	for name, bad := range map[string]func() (func(context.Context) (net.Conn, error), error){
		"another name": func() (func(context.Context) (net.Conn, error), error) {
			return upstream(tsDial, "sesame.example.org:443", false, roots)
		},
		"untrusted root": func() (func(context.Context) (net.Conn, error), error) {
			return upstream(tsDial, "example.com:443", false, x509.NewCertPool())
		},
	} {
		d, err := bad()
		if err != nil {
			t.Fatal(err)
		}
		if c, err := d(context.Background()); err == nil {
			c.Close()
			t.Errorf("%s: handshake succeeded", name)
		}
	}
}

func TestUpstreamPlainAndTargetWithoutPort(t *testing.T) {
	if _, err := upstream(nil, "sesame.nodes.sherpas.com", false, nil); err == nil || !strings.Contains(err.Error(), "--target") {
		t.Fatalf("TLS target without a port: %v", err)
	}
	if _, err := upstream(nil, "sesame.nodes.sherpas.com:443", true, nil); err == nil || !strings.Contains(err.Error(), "--plain") {
		t.Fatalf("plain to the TLS port: %v", err)
	}
	var dialled string
	dial, err := upstream(func(_ context.Context, _, address string) (net.Conn, error) {
		dialled = address
		c, _ := net.Pipe()
		return c, nil
	}, "sesame:80", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := dial(context.Background())
	if err != nil || dialled != "sesame:80" {
		t.Fatalf("plain dial: %v, dialled %q", err, dialled)
	}
	c.Close()
}

func TestServeProxyForwardsBothWays(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }() // echo
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveProxy(ctx, ln, func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upstream.Addr().String())
		}, io.Discard)
	}()
	for range 2 { // two connections: each gets its own upstream
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("ping\n"))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || line != "ping\n" {
			t.Fatalf("echo = %q, %v", line, err)
		}
		c.Close()
	}
	cancel()
	ln.Close()
	if err := <-done; err != nil {
		t.Fatalf("serveProxy after cancel = %v, want nil", err)
	}
}
