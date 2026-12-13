package main

import (
	"context"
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
// tailscaled, routes or iptables on the host (plan-level decision 1).
func cmdProxy(ctx context.Context, args []string, stderr io.Writer) error {
	f := flag.NewFlagSet("proxy", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	authKeyFile := f.String("authkey-file", "", "file holding the Headscale preauth key; optional once --state-dir holds a node")
	consume := f.Bool("consume-authkey", false, "delete --authkey-file once the node is up")
	hostname := f.String("hostname", "", "tailnet hostname of this node")
	stateDir := f.String("state-dir", "", "tsnet state directory; empty = a temporary one")
	ephemeral := f.Bool("ephemeral", false, "register an ephemeral node")
	listen := f.String("listen", "127.0.0.1:1055", "local address CI steps use as SESAME_URL")
	target := f.String("target", "sesame:80", "the broker on the tailnet")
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
	fmt.Fprintf(stderr, "sesame proxy: %s -> %s over the tailnet as %s\n", *listen, *target, *hostname)
	return serveProxy(ctx, ln, func(ctx context.Context) (net.Conn, error) { return ts.Dial(ctx, "tcp", *target) }, stderr)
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
