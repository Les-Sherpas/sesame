// Command sesame-broker is the machine credential broker: a Headscale node (tsnet, tag:sesame)
// serving the API of internal/server on port 80 of its tailnet address and, with
// PUBLIC_ADDR set, the workload routes on a public listener behind the cluster's ingress.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"tailscale.com/tsnet"

	"github.com/Les-Sherpas/sesame/internal/audit"
	"github.com/Les-Sherpas/sesame/internal/awssts"
	"github.com/Les-Sherpas/sesame/internal/github"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/server"
	"github.com/Les-Sherpas/sesame/internal/ui"
	"github.com/Les-Sherpas/sesame/internal/workload"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "broker:", err)
		os.Exit(1)
	}
}

// reloadEvent names the snapshot in service: its digest, the SHA-256 of the registry it
// enforces and how many handles it admits.
func reloadEvent(event, reason string, s *material.Snapshot) audit.Event {
	e := audit.Event{Event: event, Reason: reason}
	if s != nil {
		n := len(s.Handles)
		e.Digest, e.RegistrySHA256, e.Handles = s.Digest, s.RegistrySHA256, &n
	}
	return e
}

// publicAudience checks the public listener's settings: both empty (no public listener),
// or an address and the https:// origin every proof must name as its audience.
func publicAudience(addr, origin string) (string, error) {
	if addr == "" {
		if origin != "" {
			return "", errors.New("PUBLIC_URL is set without PUBLIC_ADDR")
		}
		return "", nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("PUBLIC_URL %q must be an https:// origin with no path", origin)
	}
	return origin, nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func run() error {
	policyDir := env("POLICY_DIR", "/etc/sesame/policy")
	runtimeDir := env("RUNTIME_DIR", "/etc/sesame/runtime")
	appID, err := strconv.ParseInt(env("GITHUB_APP_ID", "6134022"), 10, 64)
	if err != nil {
		return fmt.Errorf("GITHUB_APP_ID: %w", err)
	}
	publicAddr := os.Getenv("PUBLIC_ADDR")
	audience, err := publicAudience(publicAddr, os.Getenv("PUBLIC_URL"))
	if err != nil {
		return err
	}
	log := &audit.Logger{W: os.Stdout, Now: time.Now}

	store := &material.Store{}
	snap, err := material.Load(policyDir, runtimeDir)
	if err != nil {
		return fmt.Errorf("initial load: %w", err)
	}
	store.Set(snap)
	log.Log(reloadEvent("reload", "start", snap))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	// The preauth key is only used for the first registration; afterwards the node key
	// in STATE_DIR identifies the broker and the file may hold anything.
	authKey, _ := os.ReadFile(filepath.Join(runtimeDir, "tsnet.authkey"))
	ts := &tsnet.Server{
		Dir:        env("STATE_DIR", "/var/lib/sesame"),
		Hostname:   env("TS_HOSTNAME", "sesame"),
		ControlURL: env("CONTROL_URL", "https://headscale.sherpas.com"),
		AuthKey:    strings.TrimSpace(string(authKey)),
		Logf:       func(string, ...any) {},
	}
	defer ts.Close()
	// Up waits for ipn.Running and treats NeedsLogin as still starting, so a missing or
	// refused tsnet.authkey, or an unreachable Headscale, would block it forever. Bound
	// the join: such a broker exits "broker: tailnet: …" and crash-loops, which the
	// "sesame down" alert sees (Task 19).
	upCtx, cancelUp := context.WithTimeout(ctx, 5*time.Minute)
	defer cancelUp()
	if _, err := ts.Up(upCtx); err != nil {
		return fmt.Errorf("tailnet: %w", err)
	}
	ln, err := ts.Listen("tcp", ":80")
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	lc, err := ts.LocalClient()
	if err != nil {
		return fmt.Errorf("local client: %w", err)
	}

	// Kubelet re-projects a changed Secret within about 90 s; a 5 s poll keeps the
	// whole path (association run, kubelet sync, reload) inside 2 minutes.
	// A failed reload still serves the handles it read (see material.Reload): its
	// event carries the digest and handle count now in service.
	go material.Watch(ctx, policyDir, runtimeDir, 5*time.Second, store, func(s *material.Snapshot, err error) {
		if err != nil {
			log.Log(reloadEvent("reload_failed", err.Error(), s))
			return
		}
		log.Log(reloadEvent("reload", "mounted files changed", s))
	})

	owner := env("GITHUB_OWNER", "Les-Sherpas")
	api := &server.Server{
		Store: store,
		WhoIs: lc,
		Owner: owner,
		Audit: log,
		Now:   time.Now,
		UI:    ui.Handler(ui.Dist()),
		GitHub: &github.Minter{
			BaseURL: "https://api.github.com", Owner: owner, AppID: appID,
			HTTP: &http.Client{Timeout: 20 * time.Second}, Now: time.Now,
		},
		AWS: &awssts.Vendor{AccountID: env("AWS_ACCOUNT_ID", "226016658082"), Region: env("AWS_REGION", "eu-west-3")},
	}
	// One client for STS and the issuers' key sets: a redirect would send the request to
	// a host the broker did not check.
	outbound := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	api.Workload = &workload.Verifier{
		Audience: audience, Now: time.Now, Started: time.Now(), STS: outbound,
		JWKS: &workload.RemoteKeys{HTTP: outbound, Now: time.Now, OnError: func(uri string, err error) {
			log.Log(audit.Event{Event: "error", Engine: "jwks", Target: uri, Reason: err.Error()})
		}},
	}
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		api.CheckRotation(time.Now())
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				api.CheckRotation(now)
			}
		}
	}()
	go api.Heartbeat(ctx, 5*time.Minute, func(ctx context.Context) (string, string, error) {
		st, err := lc.Status(ctx)
		if err != nil {
			return "", "", err
		}
		if st.Self == nil {
			return "", st.BackendState, nil
		}
		return st.Self.DNSName, st.BackendState, nil
	})

	servers := []*http.Server{{Handler: api.Handler(), ReadHeaderTimeout: 10 * time.Second}}
	listeners := []net.Listener{ln}
	if audience != "" {
		pln, err := net.Listen("tcp", publicAddr)
		if err != nil {
			return fmt.Errorf("public listen: %w", err)
		}
		servers = append(servers, &http.Server{Handler: api.PublicHandler(), ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10})
		listeners = append(listeners, pln)
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, hs := range servers {
			_ = hs.Shutdown(shutdown)
		}
	}()
	errs := make(chan error, len(servers))
	for i, hs := range servers {
		go func() { errs <- hs.Serve(listeners[i]) }()
	}
	for range servers {
		if err := <-errs; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	return nil
}
