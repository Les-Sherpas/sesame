# sesame

The machine credential broker and its client `sesame`. Design:
[`sherpas-infrastructure/docs/superpowers/specs/2026-12-12-sesame-design.md`](https://github.com/Les-Sherpas/sherpas-infrastructure/blob/main/docs/superpowers/specs/2026-12-12-sesame-design.md).
Registry: `machine-credentials.yaml` in `sherpas-infrastructure`. Deployment: `apps/sesame` in `sherpas-gitops`.

- `cmd/sesame-broker`: a Headscale node (`tag:sesame`, ports 443 and 80 over WireGuard only) vending 1 h single-repository
  GitHub App tokens, STS credentials of the `/sesame/` roles, and custodied static secrets.
- `cmd/sesame`: `sesame mint | aws | ecr-login | get | apt-sign | whoami | ls | registry check`, operator `sesame admin`, and `sesame proxy` on CI nodes.
- `web/`: a read-only web UI (React, TypeScript, Zod), embedded in the broker and served at
  `https://sesame.nodes.sherpas.com/ui/` to registered operators. It reads `GET /v1/whoami` and `GET /v1/registry` (names,
  grants, rotation dates, what is loaded; never a credential or handle).

An operator is admitted only from a device whose WireGuard node key its registry entry lists in
`node_keys` (`nodekey:<64 hex>`); an operator with no `node_keys` is refused (`operator node not pinned`).
A CI node is admitted only if its tags are exactly `[tag:woodpecker]`, and then only with a handle.

`sesame` calls `SESAME_URL`. Unset, it calls `https://sesame.nodes.sherpas.com` (the MagicDNS name) and
connects only if the name resolves inside the tailnet (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`); set it
to reach a CI node's `sesame proxy` (`http://172.17.0.1:1055`). `sesame aws <role> --export` prints
`export` lines for `eval` and refuses any value outside the STS alphabet `[A-Za-z0-9/+=]`.

`sesame ecr-login <role>` takes the role's credentials from the broker (same grants and proofs as
`sesame aws`), calls ECR `GetAuthorizationToken` in eu-west-3 (`--public`: ECR Public, us-east-1,
for `public.ecr.aws`) and prints `AWS:<password>`, the line Argo CD Image Updater's `ext:`
credentials read. `--password-only` prints the password alone, for a registry login:

```bash
sesame ecr-login image-push-sesame --password-only | crane auth login 226016658082.dkr.ecr.eu-west-3.amazonaws.com -u AWS --password-stdin
sesame ecr-login image-push-sesame --public --password-only | crane auth login public.ecr.aws -u AWS --password-stdin
```

The password lasts 12 hours. The role needs `ecr:GetAuthorizationToken` (with `--public`,
`ecr-public:GetAuthorizationToken` and `sts:GetServiceBearerToken`).

## Operator scope and break-glass

An operator's `allow` is its daily scope: named grants, and read-only access to every repository
(`github: { repo: "*", permissions: { … read … } }`). Every wider wildcard (write on `*`, `aws: "*"`,
`static: "*"`, `apt_sign` on `*`) goes in `break_glass.allow`, which a request gets only with a
step-up: a signature, by a key listed in `break_glass.step_up_keys`, over the request (method, path,
body hash), the time (±60 s) and a single-use nonce.

```yaml
  - name: loup
    kind: operator
    headscale_login: loup
    node_keys: [nodekey:…]
    allow:
      - github: { repo: "*", permissions: { contents: read } }
    break_glass:
      step_up_keys: ["ecdsa-sha2-nistp256 AAAA… loup Secure Enclave"]
      allow:
        - github: { repo: "*", permissions: { contents: write } }
        - aws: { role: "*" }
        - static: { name: "*" }
```

The step-up key is a Secure Enclave P-256 key that requires Touch ID, held by an ssh-agent
([Secretive](https://github.com/maxgoedjen/secretive): create the key with "Require authentication",
copy its public key line into `step_up_keys`), or a FIDO `sk-ecdsa-sha2-nistp256@openssh.com` key,
whose user-presence flag the broker checks. The CLI reaches the agent over its socket, so the darwin
build stays `CGO_ENABLED=0`:

```bash
export SESAME_STEP_UP_AGENT=~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh
sesame mint sherpas-api --perm contents=write --break-glass     # Touch ID prompt
```

`SESAME_STEP_UP_AGENT` defaults to `SSH_AUTH_SOCK`; `SESAME_STEP_UP_KEY=SHA256:…` picks the key when
the agent holds several P-256 keys. The broker cannot see Touch ID on a Secure Enclave key: it is the
key's own access control, so pin only a key created to require it. Each break-glass grant's audit line
carries `step_up` (the key's fingerprint). An operator without `break_glass` keeps its wildcards in
`allow` for now; `sesame registry check` prints a `warning:` for each.

### Roles

`role: reader | user | admin` on an operator names a preset of grants. When the broker loads the
registry, it puts the preset in front of `allow` and `break_glass.allow` and then validates the
expanded lists, so a role grants nothing a hand-written entry could not:

| role | `allow` (daily) | `break_glass.allow` (step-up) | the entry may also list |
|---|---|---|---|
| `reader` | `github: { repo: "*", permissions: { contents: read, metadata: read } }` | — | GitHub read grants only; no `break_glass` |
| `user` | same as `reader` | — | named grants (no wildcard beyond GitHub read); no `break_glass` |
| `admin` | same as `reader` | `github: { repo: "*", permissions: { contents: write } }`, `aws: { role: "*" }`, `static: { name: "*" }`, `apt_sign: { key: "*", suites: ["*"] }` | named grants; `break_glass.step_up_keys` is **required** |

Any operator can call `whoami` and read the registry view. A grant listed explicitly is added to the
role's grants. A grant that repeats one of the role's gets a `warning:`. An operator without a role
keeps exactly the grants its entry lists.

```yaml
  - name: loup
    kind: operator
    role: admin
    headscale_login: loup
    node_keys: [nodekey:…]
    break_glass:
      step_up_keys: ["ecdsa-sha2-nistp256 AAAA… loup Secure Enclave"]
```

`sesame registry grants <path>` prints every grant each client holds once roles are expanded: one
sorted `<client> daily|break_glass <grant>` line per grant. To prove that a move to roles changes
no right, run it on the file before and after the move, and `diff` the two outputs.

## apt signing oracle

The broker signs apt `Release` files with a custodied OpenPGP key (a `gpg-key` static secret) that
the pipeline never receives. A client gets it with an `apt_sign` grant naming the key and the suites
it may sign; the `Release` file's `Suite` and `Codename` (those present) must all be among them.

```yaml
  - name: mimic:publish
    kind: ci-repo
    handle_events: [tag]      # required: see below
    allow:
      - apt_sign: { key: apt-signing-key, suites: [mimic] }
```

```bash
# in a tag pipeline: --tag and --commit default to $CI_COMMIT_TAG and $CI_COMMIT_SHA
sesame apt-sign apt-signing-key --release dists/mimic/Release \
  --inrelease dists/mimic/InRelease --release-gpg dists/mimic/Release.gpg
```

It writes both files or neither: `InRelease` clearsigned and `Release.gpg` detached, both armored
SHA-512 signatures that `gpgv` and `sqv` accept (`POST /v1/apt/sign {"key", "release": <base64>, "repo", "tag", "commit"}` →
`{"inrelease", "release_gpg", "fingerprint", "suite", "repo", "tag", "commit"}`). Consumers pin the public key and check the fingerprint.

A GitHub Actions release job signs on the public listener instead, as a workload (see Workload access):

```yaml
issuers:
  - { name: github-actions, url: https://token.actions.githubusercontent.com, jwks_uri: https://token.actions.githubusercontent.com/.well-known/jwks }
clients:
  - name: overlord-release
    kind: workload
    federation:
      - oidc:
          issuer: github-actions
          subject: "repo:Les-Sherpas@80389571/overlord@1494274056:environment:release"   # the environment's approval gates the job
          claims: { repository_owner_id: "80389571" }
          workflow: .github/workflows/release.yml                    # job_workflow_ref must be <repository>/<this>@<ref>
    allow:
      - apt_sign: { key: apt-signing-key, suites: [overlord] }
```

```bash
# in the job (environment: release, permissions: id-token: write), SESAME_AUTH=github-actions
# SESAME_URL=https://sesame.sherpas.com; --tag only when the run is on a branch (the run that cut the tag)
sesame apt-sign apt-signing-key --release dists/overlord/Release --tag "$TAG" \
  --inrelease dists/overlord/InRelease --release-gpg dists/overlord/Release.gpg
```

### Trust chain: who can make a host install a package

Every Sherpas server installs from apt.sherpas.com as root (unattended-upgrades on `origin=Les Sherpas`,
`state: latest`, the `overlord-upgrade` queue), so a signature on a `Release` is root on every host.
The broker therefore signs only a release that was reviewed:

1. **Reviewed commit.** The commit is on the repository's default branch, and an active ruleset
   requires a pull request on it (`pull_request` among `GET /repos/{r}/rules/branches/{b}`). A commit
   that is not an ancestor of the branch head, or a branch anyone can push to, is refused.
2. **Tagged.** The request names `tag` (`v1.2.3` or `<name>-v1.2.3`) and `commit`; GitHub must show that tag
   pointing at that commit (annotated tags are followed). The broker reads GitHub itself with a
   `contents: read` installation token; it trusts nothing the pipeline claims.
3. **Tag pipelines, or an approved release job.** An `apt_sign` grant is valid only on a CI client whose
   `handle_events` is exactly `[tag]`, so a manual, push or cron pipeline on any branch holds no handle
   that signs; a CI client signs for its own repository only (`repo` is its name or omitted). On a
   workload, it is valid only when every identity of the workload is a GitHub Actions job of an
   environment (`repo:<owner>@<owner id>/<repo>@<repo id>:environment:<name>`, the immutable subject GitHub
   gives repositories created, renamed or transferred since 2026-07-15, or the legacy
   `repo:<owner>/<repo>:environment:<name>`; `GET /repos/{r}/actions/oidc/customization/sub` prints the
   prefix a repository's tokens carry, and the entry must match it exactly; whose required reviewers approve each job and
   whose deployment branches restrict it) running the pinned `workflow` file of its repository at the
   run's ref (`job_workflow_ref`); `registry.Parse` refuses anything else. Such a job's repository and
   commit are its token's `repository` (of the broker's owner) and `sha`, and its tag is the token's
   `ref` on a tag run; on a branch run (the run that cut the tag) the request names the tag, which step 2
   then requires to point at the token's `sha`. A request naming another repository, commit or tag than the
   token is refused. A pull request's token (`event_name` `pull_request*`, a `refs/pull/` ref) signs
   nothing, and each token signs once: a replayed proof, or one issued before the broker started, is refused.
4. **Audited.** Every request, granted or refused, is an audit line with `repo`, `tag`, `commit`,
   `suite`, `release_sha256`, and, once signed, the key `fingerprint` and the branch head it was checked
   against; a workload's also has its token's `workflow` (`job_workflow_ref`) and `run_id`.
5. **No key in CI.** `sesame registry check` refuses a CI client holding the `gpg-key` static itself.

What the broker does not check is the content of the `Release`: it binds the signature to a reviewed tag of
the repository, not the package digests to that commit's build. Whoever can merge to a protected branch and
push a tag of an allowlisted repository can still publish; the PR review and the tag ruleset of that
repository are the remaining gates (GitHub settings, not this broker). Signing the package digests of an
attested build (SLSA L3) is the longer-term fix.

## Signed material

With `MATERIAL_SIGNING_PUBLIC_KEY` set (PEM public key of KMS `alias/sesame-material-signing`), the
broker loads `machine-credentials.yaml` and `handles.json` only with a valid signature in the
`.sig` file next to each, which the SSM document writes:
`{"v":1,"file":"<name>","sha256":"<hex>","signed_at":"<RFC 3339>","sig":"<base64 DER ECDSA>"}` over
`sesame-material-v1\n<file>\n<sha256>\n<signed_at>\n`. It refuses a signature for another file,
other bytes, older than the one in service (a rollback), more than 5 minutes ahead, or older than
`MATERIAL_SIGNATURE_MAX_AGE` (default 192h): an invalid registry keeps the one in service (and the
broker does not start on one), invalid handles leave no handle admitted. Unset, nothing is checked.
Reload events carry `registry_signed_at` and `handles_signed_at`.

## Limits and audit

- The broker serves at most 256 connections at once, with read, write and idle timeouts.
- Each client gets 20 credentials at once, then one every 2 s; over it, 429.
- An AWS `duration_seconds` outside 900..the role's maximum is refused (400), never narrowed; 0 is the maximum.
- GitHub's token is checked: one selected repository and exactly the requested permissions (plus
  `metadata: read`), else 502.
- An upstream error answers 502 with the request ID only; GitHub's or STS's message is in the audit
  line. Every response carries `Sesame-Request-Id`, which is the audit line's `request_id`.
- Audit lines carry `seq` (from 1 at each start) and `prev` (SHA-256 of the previous line): a gap or a
  broken chain shows a dropped or altered line. Grant lines add `expires_at`, `token_sha256` (first 16
  hex of the token's SHA-256), `assumed_role_id` and `duration_seconds`.
- STS sessions are named `broker-<client>-<request ID prefix>`; with `AWS_SET_SOURCE_IDENTITY=true` the
  source identity is the client (`:` → `.`), which needs `sts:SetSourceIdentity` in every `/sesame/`
  trust policy first.
- **A minted credential cannot be revoked by the broker.** It keeps no record of issued tokens.
  Revoking a handle stops new grants only: a GitHub token lives until its `expires_at` (1 h), an STS
  session until its duration ends, and a static secret until it is rotated.

The broker serves the same API on port 80 and, when `TLS_DIR` is set, on port 443 with the
`tls.crt` and `tls.key` found there: the Secret `sesame-tls` that cert-manager issues from Let's Encrypt
(DNS-01) for `sesame.nodes.sherpas.com`. TLS ends in the broker, which identifies each peer by its
tailnet address. It re-reads the pair every 30 s and keeps the last good one if a reload fails
(`tls_reload_failed`); it refuses to start if `TLS_DIR` is set and the pair is invalid. Without
`TLS_DIR` it serves port 80 alone.

`sesame proxy` listens in plain HTTP on `--listen` (`127.0.0.1:1055`) and forwards over the tailnet
to `--target` (`sesame.nodes.sherpas.com:443`) in TLS, verified against the system roots;
`--target sesame:80 --plain` forwards to port 80 without TLS (WireGuard still encrypts it).

## Registry rules

`sesame registry check` (and the broker on every reload) refuses a registry where:

- a CI client holds a write permission on `sherpas-gitops`, `sherpas-infrastructure`,
  `sherpas-eks-gitops` or `sesame`. The one exception is the repository's own release client: the
  unsuffixed client named after it, with `handle_events: [tag]`, on that repository;
- a pull-request client (`<repo>:pr`) holds a write permission, an AWS role, a static secret that is
  not read-only (below; the broker refuses it too, whatever `REGISTRY_ENFORCE_TAG_ONLY_WRITES` says) or an `apt_sign` grant;
- an `owner` (of a client or a static secret) is not a GitHub login (`^[A-Za-z0-9](-?[A-Za-z0-9])*$`,
  at most 39 characters): the SSM document uses it in a root shell;
- an operator's `role` is not `reader`, `user` or `admin`, or contradicts its entry (see Roles), or a
  client other than an operator has a `role`;
- an operator with `break_glass` or a `role` holds a wildcard beyond read-only GitHub access in `allow`, or a
  `break_glass` has no key, a key that is not P-256 (`ecdsa-sha2-nistp256`, `sk-ecdsa-sha2-nistp256@openssh.com`),
  or a key another operator also lists;
- an `apt_sign` grant names a static secret that is not of kind `gpg-key`, or a wildcard outside an operator;
- a workload holds an `apt_sign` grant and an identity that is not a GitHub Actions job of an
  environment with a pinned `workflow` (see apt signing oracle, Trust chain);
- an `oidc` entry pins a `workflow` that is not `.github/workflows/<file>.yml` or `.yaml`, or pins one
  on another issuer than GitHub Actions (`https://token.actions.githubusercontent.com`);
- a workload holds a static secret that is neither read-only (below) nor a `workload-secret`;
- a CI client (`ci-repo` or `ci-repo-pr`) is granted a `workload-secret`: that kind is for workloads
  and operators only;
- a `read-token` or a `workload-secret` declares `scopes`.

**Write statics on tag or manual events only.** A client whose `handle_events` hold `push`, `cron`
or `pull_request` may hold only read-only static secrets: a `read-token` (a random bearer token its
service accepts for reads only, such as the npm.sherpas.com read token; it declares no `scopes`), or a
`github-pat-classic` whose every scope is `read:packages`, `read:org` or `read:user`. Anything else can write: another scope, a PAT without
scopes, a `gpg-key`, a static `*`, and any other kind, known or not. A repository that publishes gets
a second client, `<repo>:publish`, with `handle_events: [tag]` (Woodpecker secret
`sesame_client_publish`); its push client keeps its reads and deploy roles. `sesame registry check`
refuses such a registry, naming the client, the static and that fix. The broker refuses it only
with `REGISTRY_ENFORCE_TAG_ONLY_WRITES=true`; unset, it serves it and logs one `registry_warning`
event per fault at start and on each reload, so that a broker release never takes down a live
registry that predates the rule. Rollout: release the broker, move the registry's write statics
to `:publish` clients while bumping the infrastructure's `registry check` pin to that release,
then set `REGISTRY_ENFORCE_TAG_ONLY_WRITES=true` on the broker.

A repository can hold more than one handle: `<repo>:<role>` is a `ci-repo` client whose Woodpecker
secret is `sesame_client_<role>` (`sesame:smoke` → `sesame_client_smoke`). Each reload logs
`registry_sha256`, the SHA-256 of the `machine-credentials.yaml` in service: it matches
`sha256sum machine-credentials.yaml` on the reviewed `sherpas-infrastructure` commit.

```bash
go test -race ./...
sesame whoami                                     # on a laptop in group:humans: prints the node key to pin in node_keys
sesame mint homebrew-tap --perm contents=write    # prints a 1 h token
```

Images: `226016658082.dkr.ecr.eu-west-3.amazonaws.com/sesame-broker` (private) and
`public.ecr.aws/q8n4g4f2/sesame` (public, one index over linux/amd64 and linux/arm64), both pinned
by digest by their consumers. A `v*` tag publishes them and the release assets
`sesame-darwin-arm64`, `sesame-linux-amd64` and `sesame-linux-arm64`.

## Workload access

Callers outside the tailnet use the public listener (`PUBLIC_ADDR`, behind the cluster's ingress at
`PUBLIC_URL`, `https://sesame.sherpas.com`; both unset disables it). It serves
`GET /v1/secret/{name}`, `POST /v1/github/token`, `POST /v1/aws/creds`, `POST /v1/apt/sign` and
`GET /v1/whoami`, to `kind: workload` clients only. A workload proves who it is on every request, and
every proof names `PUBLIC_URL` as its audience. Design: `docs/specs/2026-12-14-workload-access-design.md`.

| `SESAME_AUTH` | Proof | Registry entry |
|---|---|---|
| `k8s[:<file>]` | projected ServiceAccount token (default `/var/run/secrets/sesame/token`) | `oidc: { issuer: k3s, subject: system:serviceaccount:<ns>:<sa> }` |
| `github-actions` | the job's OIDC token (`permissions: id-token: write`) | `oidc: { issuer: github-actions, subject: repo:Les-Sherpas@80389571/<repo>@<repo id>:…, claims: { repository_owner_id: "80389571" }, workflow: .github/workflows/<file>.yml }` (`workflow` optional; the subject prefix is what `GET /repos/{r}/actions/oidc/customization/sub` prints) |
| `aws` | `GetCallerIdentity` signed with the default credential chain | `aws: { role_arn: arn:aws:iam::<account>:role/<role> }` |
| `key:<client>:<file>` | a one-minute, single-use assertion signed with the key `sesame keygen <file>` wrote | `key: { public_key: ed25519:… }` |

Issuers are declared once under `issuers:`, with an inline `jwks` (k3s:
`kubectl get --raw /openid/v1/jwks`, updated when the cluster's signing key rotates) or a `jwks_uri`.
An `oidc` entry of the GitHub Actions issuer may pin `workflow`, the workflow file the job runs: the
token's `job_workflow_ref` must then be `<repository>/<workflow>@<ref>` (a `claims` entry cannot
pin it, since the ref changes with every tag). A workload never holds a `*` grant and writes no
protected repository; it signs apt Releases only as an environment's GitHub Actions job with a
pinned workflow (see apt signing oracle); it holds a static only when
it is read-only (a `read-token`, or a PAT whose every scope is `read:`) or a `workload-secret`, and
never a `gpg-key`. A `workload-secret` is a random secret a team's own services share to authenticate
one another, such as a cron or webhook header (no `scopes`). It can authorize writes on those
services, so it is not read-only, but it is vended to the services that present or check it, which
are workloads; a CI client is refused it. Each identity belongs to one workload, and an
OIDC identity is its issuer and subject whatever its claims. An `aws` entry never names a role in
`aws_roles` (the broker vends it: its sessions would prove the workload) nor the broker's IAM user
`sesame`.

Every proof the broker refuses, including a valid one no workload claims, gets
`401 {"error":"unauthorized"}`; the reason is in the audit line only, under the response's
`Sesame-Request-Id`. Outbound STS calls and JWKS fetches, which a caller triggers before it is
authenticated, have global rate limits; over them the proof is refused the same way. Every audit
line of the public listener carries `"listener":"public"`.

## Supply chain

`.github/workflows/check.yml` (GitHub Actions) and `.woodpecker/check.yaml` run the same checks on
every push to main, every pull request and nightly: gitleaks on the history and the tree
(`.gitleaks.toml`), the web UI's checks and build, vet, race tests and cross-builds, govulncheck,
and osv-scanner on `go.mod` and `web/pnpm-lock.yaml`; the GitHub one also runs actionlint. Renovate
(`renovate.json`) pins and bumps the Go modules, the npm packages, every image digest and every
action SHA; the release tools in `scripts/install-release-tools.sh` are bumped by hand.

**Releases run on GitHub Actions.** A `v*` tag runs `.github/workflows/release.yml`: `build` (no
credential) makes the binaries and image tarballs with `scripts/release-build.sh`, then `publish`, the
one job holding credentials, runs in the `release` environment (Loup's approval). Its GitHub OIDC
token proves the broker workload `sesame-release` (`SESAME_AUTH=github-actions`), which buys the AWS
roles `image-push-sesame` and `sesame-signer`; the release upload uses the workflow's own token. No
secret is stored in GitHub. Pull requests touching the build run the same path as a rehearsal against
a local registry with a throwaway key. `.woodpecker/` is the previous pipeline, kept until a tag has
gone through GitHub; Woodpecker no longer runs this repository.

The release signs both images and the three binaries with the KMS key
`alias/sesame-release-signing` (AWS role `sesame-signer`, vended to the workload `sesame-release` only),
pushes the images itself from kaniko's tarballs (no credential is written to the workspace) as the
AWS role `image-push-sesame`, logged in by `sesame ecr-login` built from the tag's own source by `build`, stamps
the commit into the binaries (`sesame version --commit`) and the images' `org.opencontainers.image.revision`,
and attaches a signed SPDX SBOM and SLSA v1 provenance to each (`scripts/attest-release.sh`). The
client image is built once per platform on one amd64 runner (the Dockerfile cross-compiles, kaniko
`--custom-platform`), pushed as `<tag>-linux-amd64` and `<tag>-linux-arm64`, and joined in one
index tagged `<tag>`; each platform image and the index are signed and attested, and the index
digest is the one to pin. The public key is `cosign.pub`. Nothing is written to the public
transparency log.

**Before taking a new pin**, of an image digest or of a binary asset, run (cosign v3, jq, gh):

```bash
scripts/verify-release.sh image public.ecr.aws/q8n4g4f2/sesame@sha256:<digest> v<tag>
scripts/verify-release.sh image 226016658082.dkr.ecr.eu-west-3.amazonaws.com/sesame-broker@sha256:<digest> v<tag>   # after a registry login
scripts/verify-release.sh darwin v<tag>                # or linux-amd64, linux-arm64
```

It fails unless the signature verifies against `cosign.pub` and the signed provenance names
`Les-Sherpas/sesame` at `refs/tags/<tag>`. The digests of a release are in its `IMAGES` asset.

**Tags.** A release tag is annotated and signed by a release manager:

```bash
git tag -s v0.2.0 -m "sesame v0.2.0"     # gpg or ssh signing (git config gpg.format ssh)
git push origin v0.2.0
git tag -v v0.2.0                        # before pinning: the tag verifies and names the commit
```

The `v*` tag ruleset lets only organisation admins create tags; Git cannot make it require a
signature from them (the bypass skips `required_signatures`), so `git tag -v` is checked by whoever
pins a release, next to `scripts/verify-release.sh`.

## Web UI

```bash
cd web && pnpm install
pnpm dev            # http://localhost:5173/ui/, proxies /v1 to SESAME_URL (default https://sesame.nodes.sherpas.com)
pnpm run check      # tsc, eslint, prettier, vitest, knip
pnpm build          # writes internal/ui/dist, which `go build` embeds
```

A broker built without `pnpm build` answers 503 on `/ui/`; the Docker image always builds it.
`web/src/api/schemas.ts` mirrors the broker's JSON. The Go tests write `web/src/api/fixtures/` from
the real handlers and the web tests parse them: after changing a response, run
`go test ./internal/server -run Golden -update` and adapt the schemas.
