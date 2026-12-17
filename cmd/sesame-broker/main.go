// Command sesame-broker is the machine credential broker: a Headscale node (tsnet, tag:sesame)
// serving the API of internal/server on its tailnet address: port 80, and with TLS_DIR
// set also port 443 with the certificate cert-manager writes there. With PUBLIC_ADDR set
// it also serves the workload routes on a public listener behind the cluster's ingress.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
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

	"golang.org/x/net/netutil"
	"tailscale.com/tsnet"

	"github.com/Les-Sherpas/sesame/internal/audit"
	"github.com/Les-Sherpas/sesame/internal/awssts"
	"github.com/Les-Sherpas/sesame/internal/github"
	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/server"
	"github.com/Les-Sherpas/sesame/internal/stepup"
	"github.com/Les-Sherpas/sesame/internal/tlscert"
	"github.com/Les-Sherpas/sesame/internal/ui"
	"github.com/Les-Sherpas/sesame/internal/workload"
)

// version and commit are stamped by the release build (-X main.version, -X main.commit).
var version, commit = "dev", "unknown"

// maxConns caps the tailnet connections served at once: an admitted peer holding
// connections open cannot exhaust the pod (CODE-5).
const maxConns = 256

// newHTTPServer bounds every phase of a connection: headers, body, response and idle
// keep-alive. The longest request is a GitHub mint (its client times out at 20 s) or a
// Release file of up to 1 MiB.
func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

// materialOptions reads how to trust the mounted files: MATERIAL_SIGNING_PUBLIC_KEY, the
// PEM public key of KMS alias/sesame-material-signing, makes the registry and handles
// signatures mandatory; MATERIAL_SIGNATURE_MAX_AGE (a Go duration) bounds their age.
// REGISTRY_ENFORCE_TAG_ONLY_WRITES=true refuses a registry that gives a write static to a
// client on push, cron or pull_request events (registry.TagOnlyWrites); unset, the broker
// logs a registry_warning event for each.
func materialOptions(getenv func(string) string) (material.Options, error) {
	o := material.Options{Now: time.Now}
	if pemKey := getenv("MATERIAL_SIGNING_PUBLIC_KEY"); pemKey != "" {
		k, err := material.ParseSigningKey([]byte(pemKey))
		if err != nil {
			return o, fmt.Errorf("MATERIAL_SIGNING_PUBLIC_KEY: %w", err)
		}
		o.SigningKey = k
	}
	if v := getenv("MATERIAL_SIGNATURE_MAX_AGE"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return o, fmt.Errorf("MATERIAL_SIGNATURE_MAX_AGE %q is not a positive duration", v)
		}
		o.MaxAge = d
	}
	if v := getenv("REGISTRY_ENFORCE_TAG_ONLY_WRITES"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return o, fmt.Errorf("REGISTRY_ENFORCE_TAG_ONLY_WRITES %q is not a boolean", v)
		}
		o.EnforceTagOnlyWrites = b
	}
	return o, nil
}

// logRegistryWarnings logs one registry_warning event per fault the broker serves anyway.
func logRegistryWarnings(log *audit.Logger, s *material.Snapshot) {
	for _, w := range s.RegistryWarnings {
		log.Log(audit.Event{Event: "registry_warning", RegistrySHA256: s.RegistrySHA256, Reason: w})
	}
}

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
		if !s.RegistrySignedAt.IsZero() {
			e.RegistrySignedAt = &s.RegistrySignedAt
		}
		if !s.HandlesSignedAt.IsZero() {
			e.HandlesSignedAt = &s.HandlesSignedAt
		}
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

// tlsEvent names the certificate in service: the SHA-256 of its DER and when it expires.
func tlsEvent(event, reason string, leaf *x509.Certificate) audit.Event {
	e := audit.Event{Event: event, Reason: reason}
	if leaf != nil {
		sum := sha256.Sum256(leaf.Raw)
		e.Digest = hex.EncodeToString(sum[:])
		e.Reason += "; serving " + strings.Join(leaf.DNSNames, ",") + " until " + leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	return e
}

// tlsListener terminates TLS in the broker itself: the server authorizes each request by
// WhoIs on r.RemoteAddr, which a *tls.Conn takes from the tsnet connection beneath it,
// whereas a proxy in front would hide the peer.
func tlsListener(ln net.Listener, cert *tlscert.Cert) net.Listener {
	return tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cert.GetCertificate})
}

// serve runs hs on every listener until ctx ends or one of them fails, then shuts hs
// down, letting in-flight requests finish for up to 10 s.
func serve(ctx context.Context, hs *http.Server, lns ...net.Listener) error {
	errs := make(chan error, len(lns))
	for _, ln := range lns {
		go func() { errs <- hs.Serve(netutil.LimitListener(ln, maxConns)) }()
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = hs.Shutdown(shutdown)
	return err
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
	log := &audit.Logger{W: os.Stdout, Err: os.Stderr, Now: time.Now}
	opts, err := materialOptions(os.Getenv)
	if err != nil {
		return err
	}

	store := &material.Store{}
	snap, err := opts.Load(policyDir, runtimeDir)
	if err != nil {
		return fmt.Errorf("initial load: %w", err)
	}
	store.Set(snap)
	start := reloadEvent("reload", "start", snap)
	start.Version, start.Commit = version, commit
	if opts.SigningKey == nil {
		start.Reason = "start (material signatures not checked: MATERIAL_SIGNING_PUBLIC_KEY is unset)"
	}
	log.Log(start)
	logRegistryWarnings(log, snap)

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
	lns := []net.Listener{ln}
	if dir := os.Getenv("TLS_DIR"); dir != "" {
		cert, err := tlscert.Load(dir)
		if err != nil {
			return fmt.Errorf("TLS_DIR: %w", err)
		}
		log.Log(tlsEvent("tls_reload", "start", cert.Leaf()))
		// cert-manager renews 30 days ahead and kubelet re-projects within about 90 s;
		// a failed reload keeps serving the last good pair.
		go cert.Watch(ctx, 30*time.Second, func(leaf *x509.Certificate, err error) {
			if err != nil {
				log.Log(tlsEvent("tls_reload_failed", err.Error(), leaf))
				return
			}
			log.Log(tlsEvent("tls_reload", "mounted files changed", leaf))
		})
		ln443, err := ts.Listen("tcp", ":443")
		if err != nil {
			return fmt.Errorf("listen: %w", err)
		}
		lns = append(lns, tlsListener(ln443, cert))
	}
	lc, err := ts.LocalClient()
	if err != nil {
		return fmt.Errorf("local client: %w", err)
	}

	// Kubelet re-projects a changed Secret within about 90 s; a 5 s poll keeps the
	// whole path (material writer run, kubelet sync, reload) inside 2 minutes.
	// A failed reload still serves the handles it read (see material.Reload): its
	// event carries the digest and handle count now in service.
	go opts.Watch(ctx, policyDir, runtimeDir, 5*time.Second, store, func(s *material.Snapshot, err error) {
		if err != nil {
			log.Log(reloadEvent("reload_failed", err.Error(), s))
			return
		}
		log.Log(reloadEvent("reload", "mounted files changed", s))
		logRegistryWarnings(log, s)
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
		// AWS_SET_SOURCE_IDENTITY=true once every /sesame/ trust policy allows
		// sts:SetSourceIdentity (sherpas-infrastructure#751): AssumeRole fails before.
		AWS: &awssts.Vendor{
			AccountID: env("AWS_ACCOUNT_ID", "226016658082"), Region: env("AWS_REGION", "eu-west-3"),
			SourceIdentity: os.Getenv("AWS_SET_SOURCE_IDENTITY") == "true",
		},
		StepUp: &stepup.Verifier{Now: time.Now},
		Limits: server.DefaultRateLimits(),
	}
	// One client for STS and the issuers' key sets: a redirect would send the request to
	// a host the broker did not check.
	outbound := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Each signed STS request and each key set fetch is an outbound call an unauthenticated
	// caller triggers: global buckets bound them before anyone is authenticated.
	api.Workload = &workload.Verifier{
		Audience: audience, Now: time.Now, Started: time.Now(), STS: outbound, STSLimit: workload.DefaultSTSLimit(),
		JWKS: &workload.RemoteKeys{HTTP: outbound, Now: time.Now, Limit: workload.DefaultJWKSLimit(), OnError: func(uri string, err error) {
			log.Log(audit.Event{Event: "error", Listener: server.PublicListener, Engine: "jwks", Target: uri, Reason: err.Error()})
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

	if audience == "" {
		return serve(ctx, newHTTPServer(api.Handler()), lns...)
	}
	pln, err := net.Listen("tcp", publicAddr)
	if err != nil {
		return fmt.Errorf("public listen: %w", err)
	}
	// A workload proof (a JWT, a signed STS request) is a few KB of headers.
	public := newHTTPServer(api.PublicHandler())
	public.MaxHeaderBytes = 64 << 10
	// Either listener failing stops both.
	srvCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	publicErr := make(chan error, 1)
	go func() {
		publicErr <- serve(srvCtx, public, pln)
		cancel()
	}()
	err = serve(srvCtx, newHTTPServer(api.Handler()), lns...)
	cancel()
	if perr := <-publicErr; err == nil {
		err = perr
	}
	return err
}
