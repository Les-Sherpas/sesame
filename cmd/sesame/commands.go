package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Les-Sherpas/sesame/internal/client"
	"github.com/Les-Sherpas/sesame/internal/registry"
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

// positional takes the leading word of args (flags follow it, Go's flag stops at it).
func positional(args []string, what string) (string, []string, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", nil, fmt.Errorf("missing %s", what)
	}
	return args[0], args[1:], nil
}

func cmdMint(ctx context.Context, c *client.Client, args []string, stdout io.Writer) error {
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
	if err := fs.Parse(rest); err != nil {
		return err
	}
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

func cmdAWS(ctx context.Context, c *client.Client, args []string, stdout io.Writer) error {
	role, rest, err := positional(args, "<role>")
	if err != nil {
		return err
	}
	fs := flags("aws")
	export := fs.Bool("export", false, "print shell export lines")
	duration := fs.Int("duration", 0, "seconds, 900..the role's maximum; 0 = maximum")
	if err := fs.Parse(rest); err != nil {
		return err
	}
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

func cmdGet(ctx context.Context, c *client.Client, args []string, stdout io.Writer) error {
	name, _, err := positional(args, "<static-name>")
	if err != nil {
		return err
	}
	s, err := c.Secret(ctx, name)
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, s.Value)
	return err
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
	if len(args) != 2 || args[0] != "check" {
		return errors.New("usage: sesame registry check <path>")
	}
	r, err := registry.Load(args[1])
	if err != nil {
		return err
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
		switch {
		case g.GitHub != nil:
			var p []string
			for k, v := range g.GitHub.Permissions {
				p = append(p, k+"="+v)
			}
			sort.Strings(p)
			out = append(out, "github:"+g.GitHub.Repo+"("+strings.Join(p, ",")+")")
		case g.AWS != nil:
			out = append(out, "aws:"+g.AWS.Role)
		case g.Static != nil:
			out = append(out, "static:"+g.Static.Name)
		}
	}
	return strings.Join(out, " ")
}
