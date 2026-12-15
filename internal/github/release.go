package github

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
)

var (
	// ReleaseTag is the tag a signed release comes from: v1.2.3 or <name>-v1.2.3
	// (proxyd-v1.15.0), with an optional pre-release suffix.
	ReleaseTag = regexp.MustCompile(`^([a-z][a-z0-9-]*-)?v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)
	// CommitSHA is a full lowercase Git commit hash.
	CommitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Release is what VerifyRelease established: Tag of Owner/Repo resolves to Commit, and
// Commit is reachable from Branch, the default branch, whose head was BranchHead and
// which changes only through pull requests.
type Release struct {
	Repo       string
	Tag        string
	Commit     string
	Branch     string
	BranchHead string
}

// ReleaseRefusal is a release that does not hold: the request is refused, GitHub
// answered.
type ReleaseRefusal struct{ Reason string }

func (r *ReleaseRefusal) Error() string { return r.Reason }

// VerifyRelease checks, with a contents:read installation token of repo, that tag is a
// release tag of repo pointing (through annotated tags) at commit, that commit is on the
// default branch, and that an active ruleset makes that branch change only through pull
// requests. A *ReleaseRefusal says which fact does not hold; any other error is GitHub's
// or the network's.
func (m *Minter) VerifyRelease(ctx context.Context, key *rsa.PrivateKey, repo, tag, commit string) (*Release, error) {
	if !ReleaseTag.MatchString(tag) {
		return nil, &ReleaseRefusal{fmt.Sprintf("tag %q is not a release tag (%s)", tag, ReleaseTag)}
	}
	if !CommitSHA.MatchString(commit) {
		return nil, &ReleaseRefusal{fmt.Sprintf("commit %q is not a full lowercase SHA-1", commit)}
	}
	tok, err := m.Mint(ctx, key, repo, map[string]string{"contents": "read"})
	if err != nil {
		return nil, err
	}
	base := "/repos/" + m.Owner + "/" + repo
	get := func(path string, out any) error {
		return m.call(ctx, http.MethodGet, base+path, tok.Token, nil, http.StatusOK, out)
	}
	var meta struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := get("", &meta); err != nil {
		return nil, err
	}
	if meta.DefaultBranch == "" {
		return nil, errors.New("github: the repository has no default branch")
	}
	branch := url.PathEscape(meta.DefaultBranch)
	var head struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := get("/branches/"+branch, &head); err != nil {
		return nil, err
	}
	var rules []struct {
		Type string `json:"type"`
	}
	if err := get("/rules/branches/"+branch+"?per_page=100", &rules); err != nil {
		return nil, err
	}
	reviewed := false
	for _, r := range rules {
		reviewed = reviewed || r.Type == "pull_request"
	}
	if !reviewed {
		return nil, &ReleaseRefusal{fmt.Sprintf("%s/%s: no active ruleset requires a pull request on %s, so its commits are not reviewed", m.Owner, repo, meta.DefaultBranch)}
	}
	var obj struct {
		Object struct {
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"object"`
	}
	if err := get("/git/ref/tags/"+tag, &obj); err != nil {
		if notFound(err) {
			return nil, &ReleaseRefusal{fmt.Sprintf("%s/%s has no tag %s", m.Owner, repo, tag)}
		}
		return nil, err
	}
	// An annotated tag points at a tag object; follow at most a few of them.
	for i := 0; obj.Object.Type == "tag" && i < 4; i++ {
		if err := get("/git/tags/"+obj.Object.SHA, &obj); err != nil {
			return nil, err
		}
	}
	if obj.Object.Type != "commit" || obj.Object.SHA != commit {
		return nil, &ReleaseRefusal{fmt.Sprintf("tag %s of %s/%s points at %s %s, not commit %s", tag, m.Owner, repo, obj.Object.Type, obj.Object.SHA, commit)}
	}
	// Comparing the branch head with the commit: the commit is an ancestor of the head
	// exactly when the head is "behind" it or "identical" to it.
	var cmp struct {
		Status string `json:"status"`
	}
	if err := get("/compare/"+head.Commit.SHA+"..."+commit+"?per_page=1", &cmp); err != nil {
		if notFound(err) {
			return nil, &ReleaseRefusal{fmt.Sprintf("%s/%s: commit %s is unknown", m.Owner, repo, commit)}
		}
		return nil, err
	}
	if cmp.Status != "behind" && cmp.Status != "identical" {
		return nil, &ReleaseRefusal{fmt.Sprintf("%s/%s: commit %s of tag %s is not on %s (compare status %q)", m.Owner, repo, commit, tag, meta.DefaultBranch, cmp.Status)}
	}
	return &Release{Repo: repo, Tag: tag, Commit: commit, Branch: meta.DefaultBranch, BranchHead: head.Commit.SHA}, nil
}

func notFound(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == http.StatusNotFound
}
