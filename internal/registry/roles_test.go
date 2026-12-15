package registry

import (
	"reflect"
	"strings"
	"testing"
)

func operatorWithRole(role, rest string) string {
	return `
  - name: op
    kind: operator
    headscale_login: op
    role: ` + role + rest
}

func TestRoleAdminGrantsWildcardsOnlyWithStepUp(t *testing.T) {
	key := p256Key(t)
	r, err := Parse([]byte(p2base + operatorWithRole("admin", `
    allow:
      - aws: { role: apt-publisher }
    break_glass:
      step_up_keys: ["`+key+`"]`)))
	if err != nil {
		t.Fatal(err)
	}
	op, _ := r.Client("op")
	daily := op.Grants(false)
	if len(daily) != 2 || !reflect.DeepEqual(daily[0], readEveryRepo()) || daily[1].AWS == nil || daily[1].AWS.Role != "apt-publisher" {
		t.Fatalf("daily grants = %+v, want read on every repository then aws apt-publisher", daily)
	}
	glass := op.Grants(true)[len(daily):]
	if len(glass) != 4 || glass[0].GitHub.Permissions["contents"] != "write" || glass[1].AWS.Role != Wildcard ||
		glass[2].Static.Name != Wildcard || glass[3].AptSign.Key != Wildcard {
		t.Fatalf("break-glass grants = %+v", glass)
	}
	if !op.FromRole(false, 0) || op.FromRole(false, 1) || !op.FromRole(true, 3) || op.FromRole(true, 4) {
		t.Fatal("FromRole does not mark exactly the role's grants")
	}
	if w := r.Warnings(); len(w) != 0 {
		t.Fatalf("warnings = %v", w)
	}
}

// An entry with role admin grants exactly what the same grants written out by hand do.
func TestRoleAdminEqualsItsGrantsWrittenOut(t *testing.T) {
	key := p256Key(t)
	byRole, err := Parse([]byte(p2base + operatorWithRole("admin", `
    break_glass:
      step_up_keys: ["`+key+`"]`)))
	if err != nil {
		t.Fatal(err)
	}
	byHand, err := Parse([]byte(p2base + `
  - name: op
    kind: operator
    headscale_login: op
    allow:
      - github: { repo: "*", permissions: { contents: read, metadata: read } }
    break_glass:
      step_up_keys: ["` + key + `"]
      allow:
        - github: { repo: "*", permissions: { contents: write } }
        - aws: { role: "*" }
        - static: { name: "*" }
        - apt_sign: { key: "*", suites: ["*"] }`))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := byRole.Client("op")
	b, _ := byHand.Client("op")
	for _, stepUp := range []bool{false, true} {
		if !reflect.DeepEqual(a.Grants(stepUp), b.Grants(stepUp)) {
			t.Fatalf("step-up %v: role admin grants %+v, written out %+v", stepUp, a.Grants(stepUp), b.Grants(stepUp))
		}
	}
}

func TestRoleUserAndReaderAccepted(t *testing.T) {
	r, err := Parse([]byte(p2base + operatorWithRole("user", `
    allow:
      - aws: { role: apt-publisher }
      - static: { name: pkg-read }`) + `
  - name: rd
    kind: operator
    headscale_login: rd
    role: reader
    allow:
      - github: { repo: sesame, permissions: { issues: read } }`))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{"op": 3, "rd": 2} {
		c, _ := r.Client(name)
		if got := c.Grants(true); len(got) != want || !reflect.DeepEqual(got[0], readEveryRepo()) {
			t.Fatalf("%s grants = %+v, want %d starting with read on every repository", name, got, want)
		}
	}
}

func TestRoleDuplicateGrantWarns(t *testing.T) {
	r, err := Parse([]byte(p2base + operatorWithRole("admin", `
    break_glass:
      step_up_keys: ["`+p256Key(t)+`"]
      allow:
        - aws: { role: "*" }`)))
	if err != nil {
		t.Fatal(err)
	}
	if w := r.Warnings(); len(w) != 1 || !strings.Contains(w[0], `break_glass.allow[0] repeats a grant of role admin`) {
		t.Fatalf("warnings = %v", w)
	}
}

func TestRejectsRoles(t *testing.T) {
	key := p256Key(t)
	glass := `
    break_glass:
      step_up_keys: ["` + key + `"]`
	cases := map[string]string{
		"role on a CI client": `
  - { name: a, kind: ci-repo, handle_events: [tag], role: user, allow: [] }`,
		"unknown role":                       operatorWithRole("owner", ``),
		"reader with an AWS role":            operatorWithRole("reader", "\n    allow: [ { aws: { role: apt-publisher } } ]"),
		"reader with a static":               operatorWithRole("reader", "\n    allow: [ { static: { name: pkg-read } } ]"),
		"reader with a GitHub write":         operatorWithRole("reader", "\n    allow: [ { github: { repo: sesame, permissions: { contents: write } } } ]"),
		"reader with apt_sign":               operatorWithRole("reader", "\n    allow: [ { apt_sign: { key: apt-key, suites: [a] } } ]"),
		"reader with break_glass":            operatorWithRole("reader", glass),
		"user with break_glass":              operatorWithRole("user", glass),
		"user with a wildcard write":         operatorWithRole("user", "\n    allow: [ { github: { repo: \"*\", permissions: { contents: write } } } ]"),
		"user with a wildcard role":          operatorWithRole("user", "\n    allow: [ { aws: { role: \"*\" } } ]"),
		"admin without break_glass":          operatorWithRole("admin", ``),
		"admin without step-up keys":         operatorWithRole("admin", "\n    break_glass: { step_up_keys: [] }"),
		"admin with a wildcard static daily": operatorWithRole("admin", "\n    allow: [ { static: { name: \"*\" } } ]"+glass),
		"admin with an unknown named role":   operatorWithRole("admin", "\n    allow: [ { aws: { role: nope } } ]"+glass),
	}
	for name, client := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(p2base + client)); err == nil {
				t.Fatal("Parse accepted it")
			}
		})
	}
}
