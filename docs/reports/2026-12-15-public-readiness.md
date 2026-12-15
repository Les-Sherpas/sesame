# sesame: public-readiness audit (2026-12-15)

Scope: `Les-Sherpas/sesame` before its visibility goes from private to public (Loup's decision, 15 Dec),
and its CI's move from Woodpecker to GitHub Actions. Read-only on the repository's history and settings;
the fixes below land in the pull request that adds this report.

**Verdict: no secret anywhere in the history; nothing to rotate.** Loup's decisions (15 Dec): F1 accepted, no
history rewrite; licence MIT (`LICENSE`, "Copyright (c) 2026 Les Sherpas"); the main session applies S1–S5 at the
flip and turns off Woodpecker's pull-request pipelines for sesame first, so no fork pull request reaches its agents.
Everything else is fixed at HEAD or accepted with its reason.

## Method

| What | How | Result |
|---|---|---|
| Git history, every ref | mirror clone with `refs/heads/*` (13), `refs/tags/*` (13, v0.1.0–v0.1.12), `refs/pull/*` (24): 98 commits | |
| Secret scan, gitleaks 8.30.1 (default rules) | `gitleaks git --log-opts=--all` | 32 hits, all `generic-api-key` on `nodekey:<hex>` (WireGuard public keys) and `1password:<item id>` (item references): no secret |
| Same, repository config (`.gitleaks.toml`) | as CI runs it, over every ref | 0 |
| Secret scan, trufflehog 3.100.1 | `trufflehog git` over every ref, verified + unverified + unknown | 0 |
| Working tree | `trufflehog filesystem` | 0 |
| Targeted grep over every revision | AWS account IDs and ARNs, `*.sherpas.com` and other internal hostnames, IPv4, e-mail, `1password:`/`op://`, node keys, private-key headers, GitHub/AWS key prefixes, SSH keys, KMS aliases, Apple team IDs, phone, IBAN, names, family/bank/client words | findings F1–F6 below; no private key, token, phone, IBAN, bank, family or client data |
| Pull requests (24) and their comments and reviews; issues (0) | GitHub API, same grep | finding P1, P2 |
| GitHub Actions runs (6) and their logs | the 3 `arm64 rehearsal` runs (temporary workflow, removed in #23) and 3 Dependabot graph updates | only `***`-masked workflow tokens and a throwaway cosign key generated in the run |
| Repository settings | API: environments, rulesets, Actions permissions, secrets, variables, webhooks, deploy keys, wiki, pages | S1–S5 |
| Threat model and design docs | `README.md` (trust chain, registry rules, signed material), `docs/specs/2026-12-14-workload-access-design.md`, `docs/plans/2026-12-14-workload-access.md` | D1 |

## Findings

### Secrets (rotate)

None. No credential, private key, token or password is in any commit, branch, tag, pull request, comment or run
log. Repository and organisation Actions secrets: 0; Dependabot secrets: 0; deploy keys: 0.

### Data in the code and history

| # | Finding | Where (file, commits) | What to do | Status |
|---|---|---|---|---|
| F1 | A verbatim copy of the live credential registry (`machine-credentials.yaml` of 2026-12-14): every CI client and its grants, the AWS role names, SSM paths of the broker's root material, 7 1Password item IDs, Loup's two device node keys and device names, the Les Sherpas Apple team ID `2A799699M5` and Loup's Apple Development certificate (`J7X92RUMDZ`), Woodpecker agent names. Not a credential (an item ID needs the 1Password account; a node key is public; the registry is a grant list), but a map of the credential estate. | `internal/registry/testdata/live-2026-12-14.yaml`, added in `d83a039`, merged in `6fc4f96` (#13); in every commit since | HEAD: item IDs, node keys and signing identities replaced by placeholders (this PR); the tests pin only the tag-only-writes faults, which are unchanged. History keeps the original: rewriting it is **Loup's call** (`git filter-repo` on that path, then force-push every branch and tag, which re-points the signed `v*` tags). Recommendation: accept; nothing in it opens anything. | fixed at HEAD; history accepted (Loup) |
| F2 | AWS account ID `226016658082`, region `eu-west-3`, the private ECR repository `sesame-broker`, ECR Public alias `q8n4g4f2`, role and KMS alias names (`sesame-signer`, `image-push-sesame`, `alias/sesame-release-signing`, `alias/sesame-material-signing`, `alias/sherpas-sesame`), SSM prefix `/sherpas/sesame/`, ARNs in tests | `cmd/sesame-broker/main.go:297` (default `AWS_ACCOUNT_ID`), `README.md`, `scripts/*.sh`, `.woodpecker/release.yaml`, tests, `docs/plans`; since the first commits | Accept. AWS does not treat account IDs as secret; every action needs IAM credentials. The release destinations and the verify commands consumers run need these names. | accepted |
| F3 | Production hostnames: `sesame.nodes.sherpas.com` (MagicDNS, tailnet-only), `sesame.sherpas.com` (public listener), `headscale.sherpas.com`, `ci.sherpas.com`, `apt.sherpas.com`, `npm.sherpas.com`; tailnet ranges and the CI bridge address `172.17.0.1:1055` | `internal/client/client.go:26`, `cmd/sesame/proxy.go:32-34`, `cmd/sesame/admin.go:63`, `README.md`, tests | Accept. All are in public DNS or reachable only inside the tailnet; they are the client's defaults. The broker's security never depends on them being unknown (D1). | accepted |
| F4 | A builder's public IPv4 (`188.34.136.240`, "r3") and the agent hostnames `builder-machine-r1/r2` | `.woodpecker/smoke-linux.yaml:13`, added in `2fc7abc` | IP removed at HEAD (this PR). The whole file goes with `.woodpecker/` once GitHub Actions publishes. History keeps it: accept. | fixed at HEAD |
| F5 | Staff identity: every commit's author and committer is `Loup Peluso <loup.peluso@sherpas.com>` (or `loup-peluso`); the GitHub App name `les-sherpas-woodpecker-ci` and ID `6134022` (`internal/registry/registry.go:40`) | all 98 commits | Accept: a work address of the repository's owner. No other person's data. Rewriting authors is a history rewrite (Loup's call). | accepted |
| F6 | Test fixtures look like real material: `nodekey:41a2aef0…` and `nodekey:3c9df4fa…`, the step-up key in `internal/server/p2_test.go:402`, `apt@example.com` | tests, `web/src/api/fixtures/` | Checked: none is in the live registry (its node keys are `41682a4f…`, `d7ebdc52…`; its step-up keys differ). Nothing to do. | no issue |

### Threat model and design (D1)

The trust chain (`README.md` "apt signing oracle", "Registry rules", "Workload access", "Signed material")
and the workload-access spec describe the controls, not secrets: the broker admits operators only from pinned
WireGuard node keys, CI only from `tag:woodpecker` nodes with a handle, workloads only with a signed proof whose
audience is `PUBLIC_URL`; break-glass needs a Secure Enclave signature; the registry and handles load only with a
KMS signature; refusals on the public listener are a uniform `401`. Reading the design gives an attacker no step:
each control rests on a key or an identity provider, not on the design being unknown. The residual risks the docs
state are known and accepted in the open:

- the oracle signs a reviewed tag's `Release` without checking package digests (README "Trust chain", last paragraph);
- the shared STS rate budget can be drained by forged AWS proofs (availability only; #14 review, recorded as a
  prerequisite of AWS federation, which no workload uses yet).

Nothing to change.

### Pull requests and issues

| # | Finding | What to do |
|---|---|---|
| P1 | 24 pull requests (23 merged or closed, #8 open) become public with their bodies, reviews and comments: security review rows (P0/P1/P2, all fixed in #3, #5, #7, #14), the AWS account ID, `ci.sherpas.com`, `npm.sherpas.com`. No secret, no personal data beyond F5. | accept |
| P2 | #8 (open): "release only on the isolated sesame-release agent (gated on r4)" names infrastructure tickets and a Woodpecker runner that the GitHub Actions move makes moot. | close #8 when the GitHub release replaces Woodpecker's (main session) |
| P3 | 0 issues. 12 branches besides `main` (`feat/*`, `fix/*`, `ci/sesame-release-pool`), all merged or abandoned. | optional: delete the merged branches (main session) |

### Repository settings (before or at the flip)

| # | Setting | Now | Needed |
|---|---|---|---|
| S1 | `release` environment | does not exist (GitHub refuses required reviewers on a private repository on this plan) | create after the flip: reviewer `loup-peluso`, deployment refs `main` and `v*` tags, no admin bypass, as on `Les-Sherpas/overlord` |
| S2 | Ruleset "main: reviewed pull requests" required check | `ci/woodpecker/pr/check` | add the GitHub checks (`check / secrets`, `check / web`, `check / test`, `check / govulncheck`, `check / osv-scanner`, `check / actionlint`); drop the Woodpecker one when `.woodpecker/` goes |
| S3 | Fork pull request workflows | default | "Require approval for all outside collaborators"; no job in `check.yml` or `release.yml` holds a secret or a write token, so a fork's run gets nothing either way |
| S4 | Webhook to `https://ci.sherpas.com/api/hook?access_token=…` (Woodpecker, repository 1494713132) | active | not public (hooks are admin-only); delete it with the Woodpecker repository once GitHub publishes |
| S5 | Wiki, Projects | enabled, both empty | turn off (nothing to publish there) |
| — | Actions `sha_pinning_required` | on | keep |
| — | Tag ruleset `v*` (creation, update, deletion; org-admin bypass) | on | keep |

### Licence (L) — decided: MIT

Before this report the repository had no licence: public, it would have been readable but not reusable ("all
rights reserved"). Options weighed:

| Option | Effect | Fits |
|---|---|---|
| No licence | source-available only; nobody may copy, modify or redistribute | if the goal is only the public image and auditability |
| MIT | permissive, short; what `Les-Sherpas/overlord` uses | consistency with Overlord |
| Apache-2.0 | permissive with an explicit patent grant and a NOTICE requirement | security tooling others may embed |
| AGPL-3.0 | copyleft, including network use | if derivatives running as a service must publish their changes |

Loup chose **MIT**, as Overlord: `LICENSE` at the root, `"license": "MIT"` in `web/package.json`, and the
`org.opencontainers.image.licenses=MIT` label on both images.

## CI move (state at this report)

| Woodpecker pipeline | GitHub Actions | Status |
|---|---|---|
| `check.yaml` (push, pull request, nightly cron) | `.github/workflows/check.yml`: same images by digest, same commands, plus actionlint | runs alongside Woodpecker from this PR |
| `release.yaml` (v* tag: 3 binaries, broker + multi-arch client images, push, cosign sign, SBOM + SLSA provenance, GitHub release) | `.github/workflows/release.yml` + `scripts/release-build.sh`: same build, then push/sign/attest/verify against a local registry with a throwaway key | rehearsal only; Woodpecker still publishes every tag |
| `smoke-linux.yaml`, `smoke-macos.yaml` (manual: a Woodpecker node reaches the broker through `sesame proxy` with a read-only handle) | none: they test the Woodpecker-node path itself | retire with Woodpecker |

What publishing from GitHub needs, after the flip:

1. S1: the `release` environment.
2. A `sherpas-infrastructure` registry entry, workload `sesame-release`: `oidc: { issuer: github-actions, subject:
   "repo:Les-Sherpas@80389571/sesame@1494713132:environment:release", claims: { repository_owner_id: "80389571" },
   workflow: .github/workflows/release.yml }`, allow `aws: image-push-sesame` and `aws: sesame-signer` (the
   `release.yml` OIDC subject prefix is the one `GET /repos/Les-Sherpas/sesame/actions/oidc/customization/sub` prints).
   The release upload uses the workflow's own token (`contents: write` on that job), so the `sesame` CI client's
   `contents: write` grant goes. The registry's protected-repository rule (no CI write on `sesame` but its own tag-only
   release client) does not apply to a workload holding no GitHub grant.
3. A `publish` job in `release.yml`: `environment: release`, `permissions: id-token: write`, on `v*` tag pushes;
   `SESAME_URL=https://sesame.sherpas.com SESAME_AUTH=github-actions`; `sesame ecr-login` and `sesame aws` built from the
   tag; `scripts/attest-release.sh` with the KMS key; `gh release create` with the same notes and assets.
4. One real tag through it, `scripts/verify-release.sh` on its outputs, then delete `.woodpecker/`, the Woodpecker
   repository and its webhook, and the `sesame` and `sesame:smoke` CI clients and their handles.
