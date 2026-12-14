package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strings"

	"tailscale.com/tsnet"
)

// cmdProxy joins the tailnet as this CI node (tag:woodpecker, from the preauth key) and
// forwards a local port to the broker, so CI steps reach it with SESAME_URL and no
// tailscaled, routes or iptables on the host (plan-level decision 1). The local side
// stays plain HTTP; the tailnet side is TLS to the broker's port 443 unless --plain.
func cmdProxy(ctx context.Context, args []string, stderr io.Writer) error {
	f := flag.NewFlagSet("proxy", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	authKeyFile := f.String("authkey-file", "", "file holding the Headscale preauth key; optional once --state-dir holds a node")
	consume := f.Bool("consume-authkey", false, "delete --authkey-file once the node is up")
	hostname := f.String("hostname", "", "tailnet hostname of this node")
	stateDir := f.String("state-dir", "", "tsnet state directory; empty = a temporary one")
	ephemeral := f.Bool("ephemeral", false, "register an ephemeral node")
	listen := f.String("listen", "127.0.0.1:1055", "local address CI steps use as SESAME_URL")
	target := f.String("target", "sesame.nodes.sherpas.com:443", "the broker on the tailnet")
	plain := f.Bool("plain", false, "speak plain TCP to --target instead of TLS; set --target to the broker's port 80 too (--target sesame:80 --plain)")
	control := f.String("control-url", "https://headscale.sherpas.com", "Headscale")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *hostname == "" {
		return errors.New("--hostname is required")
	}
	var key string
	if *authKeyFile != "" {
		b, err := os.ReadFile(*authKeyFile)
		switch {
		case err == nil:
			key = strings.TrimSpace(string(b))
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}
	}
	dir := *stateDir
	if dir == "" {
		d, err := os.MkdirTemp("", "sesame-proxy-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(d)
		dir = d
	}
	ts := &tsnet.Server{Dir: dir, Hostname: *hostname, ControlURL: *control, AuthKey: key, Ephemeral: *ephemeral, Logf: func(string, ...any) {}}
	defer ts.Close()
	dial, err := upstream(ts.Dial, *target, *plain, nil)
	if err != nil {
		return err
	}
	if _, err := ts.Up(ctx); err != nil {
		return fmt.Errorf("tailnet: %w", err)
	}
	if *consume && key != "" {
		if err := os.Remove(*authKeyFile); err != nil {
			return err
		}
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); ln.Close() }()
	mode := "tls"
	if *plain {
		mode = "plain"
	}
	fmt.Fprintf(stderr, "sesame proxy: %s -> %s (%s) over the tailnet as %s\n", *listen, *target, mode, *hostname)
	return serveProxy(ctx, ln, dial, stderr)
}

// upstream dials target through dial, then, unless plain, completes a TLS handshake
// verifying the certificate for target's host against roots (nil: the system's).
func upstream(dial func(ctx context.Context, network, address string) (net.Conn, error), target string, plain bool, roots *x509.CertPool) (func(context.Context) (net.Conn, error), error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("--target: %w", err)
	}
	if plain {
		// The broker's :443 speaks only TLS: plain bytes there fail every request.
		if port == "443" {
			return nil, errors.New("--plain needs --target on the broker's plain port, e.g. --target sesame:80")
		}
		return func(ctx context.Context) (net.Conn, error) { return dial(ctx, "tcp", target) }, nil
	}
	cfg := &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}
	return func(ctx context.Context) (net.Conn, error) {
		c, err := dial(ctx, "tcp", target)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(c, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, err
		}
		return tc, nil
	}, nil
}

// serveProxy forwards every accepted connection to a fresh upstream connection until
// ctx ends, then returns nil.
func serveProxy(ctx context.Context, ln net.Listener, dial func(context.Context) (net.Conn, error), stderr io.Writer) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer c.Close()
			up, err := dial(ctx)
			if err != nil {
				fmt.Fprintf(stderr, "sesame proxy: dial: %v\n", err)
				return
			}
			defer up.Close()
			done := make(chan struct{}, 2)
			go func() { io.Copy(up, c); done <- struct{}{} }()
			go func() { io.Copy(c, up); done <- struct{}{} }()
			<-done
		}()
	}
}
