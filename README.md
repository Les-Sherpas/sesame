# sesame

The machine credential broker and its client `sesame`. Design:
[`sherpas-infrastructure/docs/superpowers/specs/2026-12-12-sesame-design.md`](https://github.com/Les-Sherpas/sherpas-infrastructure/blob/main/docs/superpowers/specs/2026-12-12-sesame-design.md).
Registry: `machine-credentials.yaml` in `sherpas-infrastructure`. Deployment: `apps/sesame` in `sherpas-gitops`.

- `cmd/sesame-broker`: a Headscale node (`tag:sesame`, port 80 over WireGuard only) vending 1 h single-repository
  GitHub App tokens, STS credentials of the `/sesame/` roles, and custodied static secrets.
- `cmd/sesame`: `sesame mint | aws | get | whoami | ls | registry check`, operator `sesame admin`, and `sesame proxy` on CI nodes.

An operator is admitted only from a device whose WireGuard node key its registry entry lists in
`node_keys` (`nodekey:<64 hex>`); an operator with no `node_keys` is refused (`operator node not pinned`).

```bash
go test -race ./...
sesame whoami                                     # on a laptop in group:humans: prints the node key to pin in node_keys
sesame mint homebrew-tap --perm contents=write    # prints a 1 h token
```

Images: `ghcr.io/les-sherpas/sesame-broker` (private) and `ghcr.io/les-sherpas/sesame` (public), both
pinned by digest by their consumers. A `v*` tag publishes them and the `sesame-darwin-arm64` release asset.
