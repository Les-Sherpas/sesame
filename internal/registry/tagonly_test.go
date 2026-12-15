package registry

import (
	"slices"
	"strings"
	"testing"
)

// statics holds one static secret of every shape the tag-only-writes rule tells apart.
const statics = `
static_secrets:
  - { name: pat-read,       kind: github-pat-classic, scopes: [read:packages],                    owner: o, rotate_by: 2027-06-01 }
  - { name: pat-read-all,   kind: github-pat-classic, scopes: [read:packages, read:org, read:user], owner: o, rotate_by: 2027-06-01 }
  - { name: pat-write,      kind: github-pat-classic, scopes: [write:packages],                   owner: o, rotate_by: 2027-06-01 }
  - { name: pat-mixed,      kind: github-pat-classic, scopes: [read:packages, write:packages],    owner: o, rotate_by: 2027-06-01 }
  - { name: pat-repo,       kind: github-pat-classic, scopes: [repo],                             owner: o, rotate_by: 2027-06-01 }
  - { name: pat-workflow,   kind: github-pat-classic, scopes: [workflow],                         owner: o, rotate_by: 2027-06-01 }
  - { name: pat-admin,      kind: github-pat-classic, scopes: [admin:org],                        owner: o, rotate_by: 2027-06-01 }
  - { name: pat-read-repo,  kind: github-pat-classic, scopes: ["read:repo_hook"],                 owner: o, rotate_by: 2027-06-01 }
  - { name: pat-unscoped,   kind: github-pat-classic,                                             owner: o, rotate_by: 2027-06-01 }
  - { name: gpg,            kind: gpg-key,                                                        owner: o, rotate_by: 2027-06-01 }
  - { name: unknown-read,   kind: npm-token,          scopes: [read:packages],                    owner: o, rotate_by: 2027-06-01 }
  - { name: signing,        kind: signing-identity,                                               owner: o, rotate_by: 2027-06-01 }
  - { name: npm-read,       kind: read-token,                                                     owner: o, rotate_by: 2027-06-01 }
clients:
`

func TestTagOnlyWrites(t *testing.T) {
	cases := []struct {
		name, events, static string
		refused              bool
	}{
		{"push read:packages", "push", "pat-read", false},
		{"push every read scope", "push, manual", "pat-read-all", false},
		{"cron read:packages", "cron", "pat-read", false},
		{"push write:packages", "push", "pat-write", true},
		{"push and manual write:packages", "push, manual", "pat-write", true},
		{"cron write:packages", "cron", "pat-write", true},
		{"cron among others", "manual, cron", "pat-write", true},
		{"push read and write scopes", "push", "pat-mixed", true},
		{"push repo", "push", "pat-repo", true},
		{"push workflow", "push", "pat-workflow", true},
		{"push admin:org", "push", "pat-admin", true},
		{"push read: scope outside the read list", "push", "pat-read-repo", true},
		{"push PAT without scopes", "push", "pat-unscoped", true},
		{"push gpg-key", "push", "gpg", true},
		{"push unknown kind with a read scope", "push", "unknown-read", true},
		{"push signing identity", "push", "signing", true},
		{"push read-token", "push", "npm-read", false},
		{"cron read-token", "cron", "npm-read", false},
		{"tag write:packages", "tag", "pat-write", false},
		{"tag and manual gpg-key", "tag, manual", "gpg", false},
		{"manual repo", "manual", "pat-repo", false},
		{"tag unknown kind", "tag", "unknown-read", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Parse([]byte(statics + `
  - { name: app, kind: ci-repo, handle_events: [` + tc.events + `], allow: [ { static: { name: ` + tc.static + ` } } ] }`))
			if err != nil {
				t.Fatal(err) // the broker loads it either way: the rule is TagOnlyWrites
			}
			faults := r.TagOnlyWrites()
			if refused := len(faults) != 0; refused != tc.refused {
				t.Fatalf("refused = %v, want %v: %v", refused, tc.refused, faults)
			}
			if !tc.refused {
				return
			}
			msg := faults[0].Error()
			for _, want := range []string{`client "app"`, `static "` + tc.static + `"`, "app:publish", "handle_events [tag]"} {
				if !strings.Contains(msg, want) {
					t.Fatalf("%q does not name %q", msg, want)
				}
			}
		})
	}
}

func TestTagOnlyWritesPullRequestClient(t *testing.T) {
	// Parse refuses a write static to a :pr client outright; a read one passes the rule.
	if _, err := Parse([]byte(statics + `
  - { name: app:pr, kind: ci-repo-pr, handle_events: [pull_request], allow: [ { static: { name: pat-write } } ] }`)); err == nil {
		t.Fatal("Parse gave a pull-request client a write static")
	}
	for _, static := range []string{"unknown-read", "pat-read-repo"} {
		if _, err := Parse([]byte(statics + `
  - { name: app:pr, kind: ci-repo-pr, handle_events: [pull_request], allow: [ { static: { name: ` + static + ` } } ] }`)); err == nil {
			t.Fatalf("Parse gave a pull-request client %s, which is not provably read-only", static)
		}
	}
	r, err := Parse([]byte(statics + `
  - { name: app:pr, kind: ci-repo-pr, handle_events: [pull_request], allow: [ { static: { name: pat-read } }, { static: { name: npm-read } } ] }`))
	if err != nil {
		t.Fatal(err)
	}
	if faults := r.TagOnlyWrites(); len(faults) != 0 {
		t.Fatal(faults)
	}
	// TagOnlyWrites does not lean on Parse: a pull_request handle with a write static is a fault.
	r.Clients[0].Allow = []Grant{{Static: &StaticGrant{Name: "pat-write"}}}
	if faults := r.TagOnlyWrites(); len(faults) != 1 || !strings.Contains(faults[0].Error(), "handle_events pull_request") {
		t.Fatalf("faults = %v", faults)
	}
}

func TestTagOnlyWritesWildcardStatic(t *testing.T) {
	// Parse keeps static "*" to operators; the rule refuses it on a branch event anyway.
	r := &Registry{Clients: []Client{
		{Name: "app", Kind: KindCIRepo, HandleEvents: []string{"push"}, Allow: []Grant{{Static: &StaticGrant{Name: Wildcard}}}},
		{Name: "rel", Kind: KindCIRepo, HandleEvents: []string{"tag"}, Allow: []Grant{{Static: &StaticGrant{Name: Wildcard}}}},
	}}
	faults := r.TagOnlyWrites()
	if len(faults) != 1 || !strings.Contains(faults[0].Error(), `client "app"`) || !strings.Contains(faults[0].Error(), `static "*"`) {
		t.Fatalf("faults = %v", faults)
	}
}

func TestTagOnlyWritesReportsEveryFault(t *testing.T) {
	r, err := Parse([]byte(statics + `
  - { name: a, kind: ci-repo, handle_events: [push], allow: [ { static: { name: pat-write } }, { static: { name: pat-read } }, { static: { name: gpg } } ] }
  - { name: b:publish, kind: ci-repo, handle_events: [tag], allow: [ { static: { name: pat-write } } ] }
  - { name: b:nightly, kind: ci-repo, handle_events: [cron], allow: [ { static: { name: pat-repo } } ] }`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range r.TagOnlyWrites() {
		got = append(got, f.Error())
	}
	if len(got) != 3 || !strings.Contains(got[0], `"pat-write"`) || !strings.Contains(got[1], `"gpg"`) ||
		!strings.Contains(got[2], `client "b:nightly"`) || !strings.Contains(got[2], "move it to a tag-only b:publish client") {
		t.Fatalf("faults = %q", got)
	}
}

func TestTagOnlyWritesOnAPublishClient(t *testing.T) {
	r, err := Parse([]byte(statics + `
  - { name: b:publish, kind: ci-repo, handle_events: [tag, push], allow: [ { static: { name: pat-write } } ] }`))
	if err != nil {
		t.Fatal(err)
	}
	if faults := r.TagOnlyWrites(); len(faults) != 1 || !strings.Contains(faults[0].Error(), "make b:publish tag-only") {
		t.Fatalf("faults = %v", faults)
	}
}

func TestWorkloadHoldsReadOnlyStaticsOnly(t *testing.T) {
	workload := func(static string) string {
		return issuersYAML(t) + statics + `
  - name: w
    kind: workload
    federation: [ { oidc: { issuer: k3s, subject: "system:serviceaccount:a:b" } } ]
    allow: [ { static: { name: ` + static + ` } } ]`
	}
	for _, static := range []string{"pat-write", "pat-mixed", "pat-repo", "pat-unscoped", "gpg", "unknown-read", "signing"} {
		_, err := Parse([]byte(workload(static)))
		if err == nil || !strings.Contains(err.Error(), `client "w"`) || !strings.Contains(err.Error(), `static "`+static+`"`) {
			t.Errorf("%s: err = %v", static, err)
		}
	}
	for _, static := range []string{"pat-read", "pat-read-all", "npm-read"} {
		if _, err := Parse([]byte(workload(static))); err != nil {
			t.Errorf("%s: %v", static, err)
		}
	}
}

// TestLiveRegistry pins what the rule says of the registry in service on 2026-12-14: the
// broker still loads it, the rule names the four push clients holding the owner's PAT,
// and moving each grant to a tag-only <repo>:publish client satisfies it.
func TestLiveRegistry(t *testing.T) {
	r, err := Load("testdata/live-2026-12-14.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var clients []string
	for _, f := range r.TagOnlyWrites() {
		msg := f.Error()
		name, _, _ := strings.Cut(strings.TrimPrefix(msg, `client "`), `"`)
		if !strings.Contains(msg, `static "github-packages-write"`) || !strings.Contains(msg, name+":publish") {
			t.Errorf("fault %q", msg)
		}
		clients = append(clients, name)
	}
	if want := []string{"periscope", "sherpas-api", "sherpas-flock", "sherpas-toolbox"}; !slices.Equal(clients, want) {
		t.Fatalf("faulted clients = %v, want %v", clients, want)
	}

	// The fix the errors name.
	for _, name := range clients {
		c, _ := r.Client(name)
		pub := Client{Name: name + ":publish", Kind: KindCIRepo, Owner: c.Owner, HandleEvents: []string{"tag"}}
		c.Allow = slices.DeleteFunc(c.Allow, func(g Grant) bool {
			if g.Static != nil && g.Static.Name == "github-packages-write" {
				pub.Allow = append(pub.Allow, g)
				return true
			}
			return false
		})
		r.Clients = append(r.Clients, pub)
	}
	if err := r.validate(); err != nil {
		t.Fatal(err)
	}
	if faults := r.TagOnlyWrites(); len(faults) != 0 {
		t.Fatal(faults)
	}
}

func TestAptSignIsTagOnlyAndNeverAStatic(t *testing.T) {
	base := `
static_secrets:
  - { name: apt-key, kind: gpg-key, owner: o, rotate_by: 2027-06-01 }
clients:
`
	for _, events := range []string{"[tag, manual]", "[manual]", "[push]", "[cron, tag]"} {
		_, err := Parse([]byte(base + `  - { name: mimic, kind: ci-repo, handle_events: ` + events + `, allow: [ { apt_sign: { key: apt-key, suites: [mimic] } } ] }`))
		if err == nil || !strings.Contains(err.Error(), "signs only from tag pipelines") {
			t.Errorf("handle_events %s: %v", events, err)
		}
	}
	if _, err := Parse([]byte(base + `  - { name: mimic:publish, kind: ci-repo, handle_events: [tag], allow: [ { apt_sign: { key: apt-key, suites: [mimic] } } ] }`)); err != nil {
		t.Fatal(err)
	}
	r, err := Parse([]byte(base + `  - { name: mimic, kind: ci-repo, handle_events: [tag], allow: [ { static: { name: apt-key } } ] }`))
	if err != nil {
		t.Fatal(err)
	}
	if f := r.CIGPGKeys(); len(f) != 1 || !strings.Contains(f[0].Error(), "mimic:publish") {
		t.Fatalf("CIGPGKeys = %v", f)
	}
}
