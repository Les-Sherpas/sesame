# sesame

The machine credential broker and its client `sesame`. Design:
[`sherpas-infrastructure/docs/superpowers/specs/2026-12-12-sesame-design.md`](https://github.com/Les-Sherpas/sherpas-infrastructure/blob/main/docs/superpowers/specs/2026-12-12-sesame-design.md).
Registry: `machine-credentials.yaml` in `sherpas-infrastructure`. Deployment: `apps/sesame` in `sherpas-gitops`.

- `cmd/sesame-broker`: a Headscale node (`tag:sesame`, ports 443 and 80 over WireGuard only) vending 1 h single-repository
  GitHub App tokens, STS credentials of the `/sesame/` roles, and custodied static secrets.
- `cmd/sesame`: `sesame mint | aws | get | whoami | ls | registry check`, operator `sesame admin`, and `sesame proxy` on CI nodes.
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
- a pull-request client (`<repo>:pr`) holds a write permission, an AWS role or a non-read static.

A repository can hold more than one handle: `<repo>:<role>` is a `ci-repo` client whose Woodpecker
secret is `sesame_client_<role>` (`sesame:smoke` → `sesame_client_smoke`). Each reload logs
`registry_sha256`, the SHA-256 of the `machine-credentials.yaml` in service: it matches
`sha256sum machine-credentials.yaml` on the reviewed `sherpas-infrastructure` commit.

```bash
go test -race ./...
sesame whoami                                     # on a laptop in group:humans: prints the node key to pin in node_keys
sesame mint homebrew-tap --perm contents=write    # prints a 1 h token
```

Images: `ghcr.io/les-sherpas/sesame-broker` (private) and `ghcr.io/les-sherpas/sesame` (public), both
pinned by digest by their consumers. A `v*` tag publishes them and the `sesame-darwin-arm64` release asset.

## Supply chain

`.woodpecker/check.yaml` runs on every push, pull request and the `nightly` cron: gitleaks on the
history and the tree (`.gitleaks.toml`), govulncheck, and osv-scanner on `go.mod` and
`web/pnpm-lock.yaml`. Renovate (`renovate.json`) pins and bumps the Go modules, the npm packages and
every image digest; the release tools in `scripts/install-release-tools.sh` are bumped by hand.

`.woodpecker/release.yaml` signs both images and `sesame-darwin-arm64` with the KMS key
`alias/sesame-release-signing` (AWS role `sesame-signer`, vended to the `sesame` client on tags only),
and attaches a signed SPDX SBOM and SLSA v1 provenance to each (`scripts/attest-release.sh`). The
public key is `cosign.pub`. Nothing is written to the public transparency log.

**Before taking a new pin**, of an image digest or of the darwin asset, run (cosign v3, jq, gh):

```bash
scripts/verify-release.sh image ghcr.io/les-sherpas/sesame@sha256:<digest> v<tag>
scripts/verify-release.sh image ghcr.io/les-sherpas/sesame-broker@sha256:<digest> v<tag>
scripts/verify-release.sh darwin v<tag>
```

It fails unless the signature verifies against `cosign.pub` and the signed provenance names
`Les-Sherpas/sesame` at `refs/tags/<tag>`. The digests of a release are in its `IMAGES` asset.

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
