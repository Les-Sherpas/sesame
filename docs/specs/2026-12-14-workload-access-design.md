# Workload access: Sesame for callers outside the tailnet

Status: approved design, 2026-12-14. Scope: `sesame` (broker and CLI), `machine-credentials.yaml`
in `sherpas-infrastructure`, `apps/sesame` and `platform/image-updater` in `sherpas-gitops`.

## Goal

Let five kinds of callers get credentials from the broker without joining the tailnet, each
proving who it is cryptographically with no long-lived secret stored for Sesame's sake:

| Caller | Proof | Verified against |
|---|---|---|
| k3s pod | projected ServiceAccount token (JWT, RS256) | inline JWKS of the k3s issuer in the registry |
| GKE pod | Kubernetes ServiceAccount token (JWT, RS256) | the cluster's public `jwks_uri` |
| GitHub Actions job | Actions OIDC token (JWT, RS256) | `https://token.actions.githubusercontent.com/.well-known/jwks` |
| AWS workload (Lambda, EC2, ECS) | a SigV4-signed `sts:GetCallerIdentity` request | AWS STS, which the broker calls with it |
| Any other machine | a JWT assertion it signs with its Ed25519 key | the public key declared in the registry |

First consumer: Argo CD Image Updater on k3s, which needs the static `github-packages-read`.

## Non-goals

- No change to the tailnet listener: CI handles and pinned operators work exactly as today.
- No operator or CI access over the public route, ever. No web UI or `/v1/registry` there.
- No token exchange (the broker does not mint its own tokens) and no mTLS.

## Architecture

```mermaid
flowchart LR
  pod[k3s / GKE pod] -->|Bearer SA token| ing
  gha[GitHub Actions] -->|Bearer OIDC token| ing
  aws[AWS workload] -->|Sesame-AWS-STS signed request| ing
  mac[machine] -->|Bearer Ed25519 assertion| ing
  ing[Traefik Ingress\nhttps://sesame.sherpas.com] --> pub[public listener :8080]
  ts[tailnet peers] --> tail[tailnet listener :80]
  pub --> core[authz + vending]
  tail --> core
```

- The broker gets a second `http.Server` on `PUBLIC_ADDR` (`:8080` in the Deployment; empty
  disables it), serving `Server.PublicHandler()`. `PUBLIC_URL` (`https://sesame.sherpas.com`) is
  the audience every proof must name; the broker refuses to start with `PUBLIC_ADDR` set and
  `PUBLIC_URL` empty or not `https://`.
- Public routes: `GET /v1/secret/{name}`, `POST /v1/github/token`, `POST /v1/aws/creds`,
  `GET /v1/whoami`. Same request and response bodies as on the tailnet. Every other path is a 404,
  audited like on the tailnet. `MaxHeaderBytes` 64 KiB, the existing 4 KiB body limit.
- The vending handlers are shared; only authentication differs. `authenticate` takes the
  listener's resolver: the tailnet resolver is today's `identity.Lookup` + `identity.Resolve`, the
  public one is `workload.Verifier.Resolve`.
- The two populations never cross: `identity.Resolve` never returns a `workload` client (it has no
  handle, no login), and the workload verifier only returns `workload` clients.
- TLS ends at Traefik, with a certificate from the namespace's DNS-01 Issuer (an HTTP-01 solver
  pod would be refused by namespace `sesame`'s admission policy). Traefik's `ratelimit`
  middleware caps the total: k3s servicelb masquerades, so Traefik sees one address per node and
  every caller shares about 30/s. The pod sees Traefik as `RemoteAddr`; the audit line adds
  `X-Forwarded-For` as `forwarded_for`, which is an svclb address, informational only.

## Authentication

New package `internal/workload`. `Verifier.Resolve(r *http.Request, snap *material.Snapshot)`
returns the client, the audit identity (`auth`, `issuer`, `subject`) or an `identity.Denied`
(401, for a missing or invalid proof and for a valid proof no client claims alike).

Every refusal of the verifier answers the same `401 {"error":"unauthorized"}`, `whoami`
included: the reason would tell an internet caller which issuers, workloads and roles the
registry holds, so it goes to the audit line only. After authentication, refusals are as on the
tailnet (403, 400, 429), since they answer the workload about its own grants.

### Bearer JWTs (OIDC tokens and machine assertions)

`Authorization: Bearer <jwt>`. The unverified `iss` claim selects the key set, then the signature
is verified before any other claim is trusted:

- `iss` equal to a registry issuer's `url` -> that issuer's keys; `alg` in {RS256, ES256}.
- `iss` equal to a `workload` client's name with `key` federation -> that client's Ed25519 keys;
  `alg` EdDSA only. The header `kid` is ignored; each of the client's keys is tried.
- Anything else, `alg: none`, any `HS*`: 401.

Claims, with 30 s leeway on every time comparison:

| Claim | Issuer token | Machine assertion |
|---|---|---|
| `aud` | contains `PUBLIC_URL` exactly | contains `PUBLIC_URL` exactly |
| `exp`, `iat` | required; `exp - iat` <= 3600 s | required; `exp - iat` <= 300 s |
| `nbf` | honoured when present | honoured when present |
| `sub` | matched against federation | must equal `iss` |
| `jti` | not required | required, <= 128 chars, single use |

Replay: issuer tokens are bearer tokens reused within their life (a projected token is reread,
not re-minted, per call), so they rely on audience binding, a short life and TLS. Assertions are
single use: the verifier remembers each `(client, jti)` until its `exp`, and refuses an assertion
whose `iat` is before the broker's start (the memory does not survive a restart).

Keys: an issuer has either `jwks` (inline JSON, parsed at snapshot load: a bad JWKS fails the
load like any registry error) or `jwks_uri` (`https://` only). A `jwks_uri` set is fetched on
first use, cached one hour, refetched at most once a minute when a token names an unknown `kid`;
a failed fetch keeps the previous set and is an `error` audit line. One fetch per URI runs at a
time, outside the lock: tokens whose `kid` the cached set holds are served meanwhile, the others
wait for that fetch. A global bucket (5, then one every 10 s) bounds fetches across issuers; over
it, a token the cached set cannot verify is refused without a fetch. RSA keys under 2048 bits and
EC keys off P-256 are ignored.

### AWS: signed GetCallerIdentity

`Authorization: Sesame-AWS-STS <base64url of JSON {"url", "headers", "body"}>`, the request the
caller signed with SigV4 and did not send. The broker accepts it only if:

- `url` is `https://sts.amazonaws.com/` or `https://sts.<region>.amazonaws.com/`;
- `body` is exactly `Action=GetCallerIdentity&Version=2011-06-15`;
- the `Authorization` header's `SignedHeaders` include `host` and `x-sesame-audience`, and
  `X-Sesame-Audience` equals `PUBLIC_URL` (a request signed for another service is refused);
- `X-Amz-Date` is within 5 minutes of now (STS itself allows 15).

It then POSTs that request to STS (10 s timeout), within a global bucket (20, then two a second;
over it the proof is refused before any call), and reads `Arn` from the response. An
assumed-role ARN `arn:aws:sts::<account>:assumed-role/<role>/<session>` matches the federation
`role_arn` `arn:aws:iam::<account>:role/<role>`; an IAM user ARN matches as is. Role paths are not
supported (STS drops them from the assumed-role ARN). The audit `subject` is the full STS ARN.

## Registry

```yaml
issuers:
  - name: k3s
    url: https://kubernetes.default.svc.cluster.local
    jwks: '{"keys":[{"kty":"RSA","kid":"…","n":"…","e":"AQAB","alg":"RS256","use":"sig"}]}'
  - name: github-actions
    url: https://token.actions.githubusercontent.com
    jwks_uri: https://token.actions.githubusercontent.com/.well-known/jwks

clients:
  - name: argocd-image-updater
    kind: workload
    owner: loup-peluso
    federation:
      - oidc:
          issuer: k3s
          subject: system:serviceaccount:argocd-image-updater:argocd-image-updater
    allow:
      - static: { name: github-packages-read }
  - name: deploy-check
    kind: workload
    owner: loup-peluso
    federation:
      - oidc:
          issuer: github-actions
          subject: repo:Les-Sherpas/sesame:ref:refs/heads/main
          claims: { repository_owner_id: "80389571" }
    allow:
      - github: { repo: sesame, permissions: { contents: read } }
  - name: report-lambda
    kind: workload
    owner: loup-peluso
    federation:
      - aws: { role_arn: arn:aws:iam::226016658082:role/report-lambda }
    allow:
      - aws: { role: report-writer }
  - name: mac-build
    kind: workload
    owner: loup-peluso
    federation:
      - key: { public_key: "ed25519:<base64url of the 32-byte key>" }
    allow:
      - static: { name: github-packages-read }
```

Validation (all at parse, so `sesame registry check` and every reload enforce it):

- `issuers`: `name` matches the plain-name pattern and is unique; `url` is `https://` and unique;
  exactly one of `jwks`, `jwks_uri`; `jwks` parses and holds at least one usable key.
- `kind: workload`: name has no `:`; at least one `federation` entry; no `handle_events`,
  `headscale_login` or `node_keys`. `federation` on any other kind is an error.
- Each federation entry is exactly one of `oidc`, `aws`, `key`.
  - `oidc`: `issuer` names a declared issuer; `subject` non-empty, matched exactly (no patterns);
    `claims` optional, a map of claim name to string, each matched exactly against a string claim.
  - `aws`: `role_arn` matches `^arn:aws:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_-]+$`, names
    no role in `aws_roles` (the broker vends `/sesame/<name>`, whose sessions STS names
    `assumed-role/<name>`; compared case-insensitively, in any account) and not the broker's IAM
    user `sesame`.
  - `key`: `public_key` is `ed25519:` and 32 bytes of base64url.
- One identity, one client: the same `(issuer, subject)` (whatever the claims), `role_arn` or
  `public_key` in two entries is an error.
- Grants keep every existing non-operator rule: no `*`, nothing above the App's permissions, and
  on a protected repository read only (a workload is never a repository's release client).
- A workload holds an `apt_sign` grant only when every identity it has is a GitHub Actions job of
  an environment (`subject: repo:<owner>@<owner id>/<repo>@<repo id>:environment:<name>`, or the legacy
  `repo:<owner>/<repo>:environment:<name>`) running a pinned workflow file
  (`workflow:`); see README, "Workload access". It holds only read-only static secrets (a `read-token`, or a
  `github-pat-classic` whose every scope is `read:packages`, `read:org` or `read:user`) or
  `workload-secret` statics. A `workload-secret` is a random secret a team's own services share to
  authenticate one another (a cron or webhook header, no `scopes`): it can authorize writes on those
  services, but it is vended to the services that present or check it, which are workloads, and
  never to CI (a `ci-repo` or `ci-repo-pr` client granted one is refused). A `gpg-key`, a write
  scope and any other kind are refused.
- `issuers` and `federation` are new keys: a broker older than this change rejects such a
  registry (`KnownFields`), so the broker release goes out before the registry change.

## Clients

`sesame` keeps its commands; `SESAME_AUTH` selects the proof, `SESAME_URL` (required with
`SESAME_AUTH`, `https://` only) the endpoint and audience. Unset `SESAME_AUTH` = today's
behaviour.

| `SESAME_AUTH` | Proof sent |
|---|---|
| `k8s` or `k8s:<file>` | the token file, reread per call (default `/var/run/secrets/sesame/token`) |
| `github-actions` | a token fetched from `ACTIONS_ID_TOKEN_REQUEST_URL` with `audience=<SESAME_URL>` |
| `aws` | GetCallerIdentity signed with the SDK default credential chain, regional endpoint when `AWS_REGION` is set |
| `key:<client>:<file>` | an EdDSA assertion signed with the PKCS#8 PEM key in `<file>`, 60 s life, random `jti` |

`sesame keygen <file>` writes a new Ed25519 private key (mode 0600, refuses to overwrite) and
prints the `public_key` line for the registry. `sesame whoami` on the public route prints `client`,
`auth`, `issuer`, `subject`, or fails with `unauthorized`.

## First consumer: Argo CD Image Updater

- `platform/image-updater`: a projected ServiceAccount token (audience `https://sesame.sherpas.com`,
  600 s) at `/var/run/secrets/sesame/token`; an init container copies `sesame` from the
  digest-pinned public image into an `emptyDir`; the ECR registry's credentials become
  `ext:<script>` (with `credsexpire`) whose script runs `sesame ecr-login ecr-pull-flock`, which
  prints `AWS:<password>` for the AWS role `ecr-pull-flock` (read on `flock`). No registry
  credential is stored in the cluster.
- `apps/sesame`: Service port `public` 8080, the Ingress above, the ingress NetworkPolicy opened to
  Traefik on 8080 only, `PUBLIC_ADDR`/`PUBLIC_URL` env.
- `sherpas-infrastructure`: `sesame.sherpas.com` in `environments/aws/k3s/dns.tf`, the `k3s`
  issuer (JWKS read from the API server's `/openid/v1/jwks`) and the `argocd-image-updater` client.
  The k3s signing key rarely rotates; when it does, the inline JWKS is updated in the same change.

## Audit

Every public request leaves one line, as on the tailnet, with new fields `listener` (`public`,
absent on the tailnet), `auth` (`oidc` | `assertion` | `aws`), `issuer`, `subject`,
`forwarded_for`. Tokens, assertions and signed requests are never logged.

## Tests

- `internal/workload`: a test issuer (RSA and EC) and Ed25519 keys sign tokens; each claim rule
  above has a refusing case (wrong `aud`, expired, too long-lived, future `nbf`, `alg: none`, HS256
  with the public key as secret, unknown `kid`, wrong `sub`, claim mismatch, reused `jti`,
  assertion older than start); the JWKS cache refetches on unknown `kid` and rate-limits it; the
  AWS path runs against a fake STS (`httptest`) and refuses a foreign host, a missing
  audience header, an unsigned audience header, a stale date, another action.
- `internal/registry`: every validation rule above, accepted and refused.
- `internal/server`: the public handler admits a workload, refuses an operator's or CI client's
  proof, serves 404 on `/v1/registry` and `/ui/`; the tailnet handler never admits a workload.
- `cmd/sesame`: each `SESAME_AUTH` mode produces the header the verifier accepts (round trip
  against `PublicHandler`), `keygen` output parses as a registry `public_key`.

## Rollout

The code for all four proofs ships in one sesame pull request and one release: a proof no registry
entry uses admits nobody. Adoption goes in steps, each a registry change plus its gitops change:

1. `apps/sesame` public listener, Ingress and DNS; the `k3s` issuer; the image updater moves to
   Sesame. Done 2026-12-14 (sesame v0.1.7, sherpas-gitops#218 and #219, sherpas-infrastructure#760
   and #765).
2. GKE and GitHub Actions issuers, declared with their first workloads.
3. AWS roles and machine keys, declared with their first workloads.
