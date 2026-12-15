package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Les-Sherpas/sesame/internal/aptsign"
	"github.com/Les-Sherpas/sesame/internal/client"
	"github.com/Les-Sherpas/sesame/internal/registry"
	"github.com/Les-Sherpas/sesame/internal/stepup"
)

const owner = "Les-Sherpas"

// stsValue is the alphabet of STS access key ids, secret keys and session tokens
// (base64): nothing in it is special to a POSIX shell inside single quotes.
var stsValue = regexp.MustCompile(`^[A-Za-z0-9/+=]+$`)

type permFlag map[string]string

func (p permFlag) String() string { return fmt.Sprint(map[string]string(p)) }

func (p permFlag) Set(v string) error {
	name, lvl, ok := strings.Cut(v, "=")
	if !ok || name == "" || (lvl != "read" && lvl != "write") {
		return fmt.Errorf("--perm %q: want name=read or name=write", v)
	}
	p[name] = lvl
	return nil
}

func flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// breakGlass adds --break-glass to a credential command: the request is signed with the
// operator's step-up key, held by the ssh-agent at SESAME_STEP_UP_AGENT (else
// SSH_AUTH_SOCK); SESAME_STEP_UP_KEY (SHA256:…) picks the key when it holds several.
func breakGlass(fs *flag.FlagSet) *bool {
	return fs.Bool("break-glass", false, "sign the request with the step-up key for the operator's break_glass grants")
}

func stepUp(c *client.Client, on bool, getenv func(string) string) {
	if !on {
		return
	}
	sock := getenv("SESAME_STEP_UP_AGENT")
	if sock == "" {
		sock = getenv("SSH_AUTH_SOCK")
	}
	c.StepUp = stepup.AgentSigner{Socket: sock, Fingerprint: getenv("SESAME_STEP_UP_KEY")}
}

// positional takes the leading word of args (flags follow it, Go's flag stops at it).
func positional(args []string, what string) (string, []string, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", nil, fmt.Errorf("missing %s", what)
	}
	return args[0], args[1:], nil
}

func cmdMint(ctx context.Context, c *client.Client, args []string, getenv func(string) string, stdout io.Writer) error {
	repo, rest, err := positional(args, "<repo>")
	if err != nil {
		return err
	}
	if o, name, ok := strings.Cut(repo, "/"); ok {
		if o != owner {
			return fmt.Errorf("%s: the broker mints for %s repositories only", repo, owner)
		}
		repo = name
	}
	perms := permFlag{}
	fs := flags("mint")
	fs.Var(perms, "perm", "name=read|write, repeatable")
	bg := breakGlass(fs)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	stepUp(c, *bg, getenv)
	if len(perms) == 0 {
		perms["contents"] = "read"
	}
	t, err := c.GitHubToken(ctx, repo, perms)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, t.Token)
	return nil
}

func cmdAWS(ctx context.Context, c *client.Client, args []string, getenv func(string) string, stdout io.Writer) error {
	role, rest, err := positional(args, "<role>")
	if err != nil {
		return err
	}
	fs := flags("aws")
	export := fs.Bool("export", false, "print shell export lines")
	duration := fs.Int("duration", 0, "seconds, 900..the role's maximum; 0 = maximum")
	bg := breakGlass(fs)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if *duration < 0 || *duration > math.MaxInt32 {
		return fmt.Errorf("--duration %d: want 0 (the role's maximum) or 900..the role's maximum", *duration)
	}
	stepUp(c, *bg, getenv)
	creds, err := c.AWSCreds(ctx, role, int32(*duration))
	if err != nil {
		return err
	}
	if *export {
		// The output is eval'd: a value outside the STS alphabet is refused, never quoted.
		for _, v := range []struct{ name, value string }{
			{"AWS_ACCESS_KEY_ID", creds.AccessKeyID},
			{"AWS_SECRET_ACCESS_KEY", creds.SecretAccessKey},
			{"AWS_SESSION_TOKEN", creds.SessionToken},
		} {
			if !stsValue.MatchString(v.value) {
				return fmt.Errorf("the broker returned an %s that is not an STS credential (empty, or outside [A-Za-z0-9/+=]): refusing to print it for eval", v.name)
			}
		}
		fmt.Fprintf(stdout, "export AWS_ACCESS_KEY_ID='%s'\nexport AWS_SECRET_ACCESS_KEY='%s'\nexport AWS_SESSION_TOKEN='%s'\n",
			creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken)
		return nil
	}
	// The AWS SDKs' credential_process format, so `sesame aws <role>` can back a profile.
	return json.NewEncoder(stdout).Encode(map[string]any{
		"Version": 1, "AccessKeyId": creds.AccessKeyID, "SecretAccessKey": creds.SecretAccessKey,
		"SessionToken": creds.SessionToken, "Expiration": creds.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

func cmdGet(ctx context.Context, c *client.Client, args []string, getenv func(string) string, stdout io.Writer) error {
	name, rest, err := positional(args, "<static-name>")
	if err != nil {
		return err
	}
	fs := flags("get")
	bg := breakGlass(fs)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	stepUp(c, *bg, getenv)
	s, err := c.Secret(ctx, name)
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, s.Value)
	return err
}

// cmdAptSign has the broker sign an apt Release file and writes InRelease and
// Release.gpg next to each other, both or neither.
func cmdAptSign(ctx context.Context, c *client.Client, args []string, getenv func(string) string, stdout io.Writer) error {
	key, rest, err := positional(args, "<key>")
	if err != nil {
		return err
	}
	fs := flags("apt-sign")
	release := fs.String("release", "", "the Release file to sign")
	inRelease := fs.String("inrelease", "", "where to write the clearsigned InRelease")
	releaseGPG := fs.String("release-gpg", "", "where to write the detached Release.gpg")
	tag := fs.String("tag", getenv("CI_COMMIT_TAG"), "the release tag being published (default $CI_COMMIT_TAG; a GitHub Actions job on a tag: that tag)")
	commit := fs.String("commit", getenv("CI_COMMIT_SHA"), "the commit the tag points at (default $CI_COMMIT_SHA; a GitHub Actions job: its token's sha)")
	repo := fs.String("repo", "", "the repository of the release (default: the client's own, or the job token's)")
	bg := breakGlass(fs)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if *release == "" || *inRelease == "" || *releaseGPG == "" || fs.NArg() != 0 {
		return errors.New("usage: sesame apt-sign <key> --release <path> --inrelease <out> --release-gpg <out>")
	}
	f, err := os.Open(*release)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, aptsign.MaxRelease+1))
	f.Close()
	if err != nil {
		return err
	}
	if len(b) > aptsign.MaxRelease {
		return fmt.Errorf("%s: over %d bytes", *release, aptsign.MaxRelease)
	}
	stepUp(c, *bg, getenv)
	// A workload's repository and commit, and its tag on a tag run, come from its token.
	if c.Prover == nil && (*tag == "" || *commit == "") {
		return errors.New("apt-sign needs the release tag and commit: run it in a tag pipeline, or pass --tag and --commit")
	}
	sig, err := c.AptSign(ctx, key, *repo, *tag, *commit, b)
	if err != nil {
		return err
	}
	if err := writeBoth(*inRelease, []byte(sig.InRelease), *releaseGPG, []byte(sig.ReleaseGPG)); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed suite %s with %s\n", sig.Suite, sig.Fingerprint)
	return nil
}

// writeBoth writes two files through temporary names and renames them into place, and
// removes the first again when the second cannot be placed.
func writeBoth(path1 string, b1 []byte, path2 string, b2 []byte) error {
	tmp1, err := writeTemp(path1, b1)
	if err != nil {
		return err
	}
	tmp2, err := writeTemp(path2, b2)
	if err != nil {
		os.Remove(tmp1)
		return err
	}
	if err := os.Rename(tmp1, path1); err != nil {
		os.Remove(tmp1)
		os.Remove(tmp2)
		return err
	}
	if err := os.Rename(tmp2, path2); err != nil {
		os.Remove(path1)
		os.Remove(tmp2)
		return err
	}
	return nil
}

func writeTemp(path string, b []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return "", err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func cmdWhoami(ctx context.Context, c *client.Client, stdout io.Writer) error {
	w, err := c.WhoAmI(ctx)
	if err != nil {
		return err
	}
	if w.Auth != "" {
		fmt.Fprintf(stdout, "auth:    %s\nissuer:  %s\nsubject: %s\n", w.Auth, w.Issuer, w.Subject)
	} else {
		// An operator pins node_key in the registry (node_keys) to be admitted from this device.
		fmt.Fprintf(stdout, "node:   %s\nkey:    %s\ntags:   %s\nlogin:  %s\n", w.Node, w.NodeKey, strings.Join(w.Tags, ","), w.Login)
	}
	if w.Denied != "" {
		fmt.Fprintf(stdout, "denied: %s\n", w.Denied)
		return errors.New("the broker would refuse this caller")
	}
	fmt.Fprintf(stdout, "client: %s\n", w.Client)
	return nil
}

func cmdRegistry(args []string, stdout io.Writer) error {
	if len(args) != 2 || (args[0] != "check" && args[0] != "grants") {
		return errors.New("usage: sesame registry check|grants <path>")
	}
	r, err := registry.Load(args[1])
	if err != nil {
		return err
	}
	if args[0] == "grants" {
		return printGrants(r, stdout)
	}
	for _, w := range r.Warnings() {
		fmt.Fprintln(stdout, "warning:", w)
	}
	if faults := r.TagOnlyWrites(); len(faults) != 0 {
		return fmt.Errorf("registry: write statics on tag or manual events only:\n%w", errors.Join(faults...))
	}
	if faults := r.CIGPGKeys(); len(faults) != 0 {
		return fmt.Errorf("registry: a CI client signs through apt_sign, never with a gpg-key it holds:\n%w", errors.Join(faults...))
	}
	fmt.Fprintf(stdout, "ok: %d issuers, %d clients, %d static secrets, %d aws roles, %d registered\n",
		len(r.Issuers), len(r.Clients), len(r.StaticSecrets), len(r.AWSRoles), len(r.Registered))
	return nil
}

func cmdLs(args []string, stdout io.Writer) error {
	fs := flags("ls")
	path := fs.String("registry", "machine-credentials.yaml", "registry file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	r, err := registry.Load(*path)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "CLIENT\tKIND\tEVENTS / LOGIN / IDENTITY\tGRANTS")
	for _, c := range r.Clients {
		who := strings.Join(c.HandleEvents, ",")
		switch c.Kind {
		case registry.KindOperator:
			who = c.HeadscaleLogin
		case registry.KindWorkload:
			who = federation(c)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", c.Name, c.Kind, who, grants(c))
	}
	fmt.Fprintln(w, "\nSTATIC SECRET\tKIND\tOWNER\tROTATE BY")
	for _, s := range r.StaticSecrets {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.Name, s.Kind, s.Owner, s.RotateBy)
	}
	fmt.Fprintln(w, "\nAWS ROLE\tMAX SESSION")
	for _, a := range r.AWSRoles {
		fmt.Fprintf(w, "%s\t%ds\n", a.Name, a.MaxSessionSeconds)
	}
	fmt.Fprintln(w, "\nREGISTERED\tKIND\tMATERIAL\tROTATE BY")
	for _, g := range r.Registered {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", g.Name, g.Kind, g.Material, g.RotateBy)
	}
	return w.Flush()
}

// federation lists a workload's identities: issuer:subject, a role ARN, or "key".
func federation(c registry.Client) string {
	var out []string
	for _, f := range c.Federation {
		switch {
		case f.OIDC != nil:
			out = append(out, f.OIDC.Issuer+":"+f.OIDC.Subject)
		case f.AWS != nil:
			out = append(out, f.AWS.RoleARN)
		case f.Key != nil:
			out = append(out, "key")
		}
	}
	return strings.Join(out, " ")
}

// cmdKeygen writes a workload's new Ed25519 key and prints the registry line for it.
func cmdKeygen(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: sesame keygen <private-key-file>")
	}
	pub, err := client.GenerateKey(args[0])
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "public_key: %s\n", pub)
	return nil
}

func grants(c registry.Client) string {
	var out []string
	for _, g := range c.Allow {
		out = append(out, grantString(g))
	}
	return strings.Join(out, " ")
}

// printGrants prints every grant each client holds once its role is expanded, one
// "<client> daily|break_glass <grant>" line each, sorted and without repeats: two
// registries that grant the same print the same lines, whatever their roles.
func printGrants(r *registry.Registry, stdout io.Writer) error {
	seen := map[string]bool{}
	for _, c := range r.Clients {
		for _, g := range c.Allow {
			seen[c.Name+" daily "+grantString(g)] = true
		}
		if c.BreakGlass != nil {
			for _, g := range c.BreakGlass.Allow {
				seen[c.Name+" break_glass "+grantString(g)] = true
			}
		}
	}
	lines := slices.Sorted(maps.Keys(seen))
	for _, l := range lines {
		if _, err := fmt.Fprintln(stdout, l); err != nil {
			return err
		}
	}
	return nil
}

func grantString(g registry.Grant) string {
	switch {
	case g.GitHub != nil:
		var p []string
		for k, v := range g.GitHub.Permissions {
			p = append(p, k+"="+v)
		}
		sort.Strings(p)
		return "github:" + g.GitHub.Repo + "(" + strings.Join(p, ",") + ")"
	case g.AWS != nil:
		return "aws:" + g.AWS.Role
	case g.Static != nil:
		return "static:" + g.Static.Name
	case g.AptSign != nil:
		return "apt_sign:" + g.AptSign.Key + "(" + strings.Join(g.AptSign.Suites, ",") + ")"
	}
	return ""
}
