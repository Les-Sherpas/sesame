# syntax=docker/dockerfile:1
# Two images from one build: `--target broker` (private, the k3s Deployment) and the
# default `sesame` (public: CI steps and r1/r2/r3 pull it without a credential, D12).
# The web UI (web/) builds into internal/ui/dist, which the broker binary embeds.
# web and build run on the builder's platform and Go cross-compiles for the target's: a
# linux/arm64 image (kaniko --custom-platform, buildx --platform) runs no arm64 instruction
# at build time, its final stage only copies.
FROM --platform=$BUILDPLATFORM node:26-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f AS web
RUN npm install -g pnpm@12.23.0
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

# .git is not in the build context, so Go cannot stamp vcs.revision itself: the release
# passes the commit (REVISION) and both binaries carry it (-X main.commit), as does each
# image's org.opencontainers.image.revision label.
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
ARG VERSION=dev
ARG REVISION=unknown
ARG TARGETOS
ARG TARGETARCH
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/ui/dist ./internal/ui/dist
# An unset TARGETARCH would build for the builder's architecture under the target's label.
RUN : "${TARGETOS:?the builder sets TARGETOS}" "${TARGETARCH:?the builder sets TARGETARCH}" \
 && export CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
 && go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${REVISION}" -o /out/sesame-broker ./cmd/sesame-broker \
 && go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${REVISION}" -o /out/sesame ./cmd/sesame

# static-debian13: static-debian12 is deprecated and no longer updated (CA bundle, tzdata).
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS broker
ARG REVISION=unknown
LABEL org.opencontainers.image.source=https://github.com/Les-Sherpas/sesame org.opencontainers.image.revision=${REVISION} org.opencontainers.image.licenses=MIT
COPY --from=build /out/sesame-broker /sesame-broker
USER 65532:65532
ENTRYPOINT ["/sesame-broker"]

# busybox, not distroless: a Woodpecker step runs `commands` through a shell. No USER: a
# Woodpecker step cannot choose its user and writes to the root-owned workspace (CI steps
# copy the binary there), so the image keeps root and the one long-lived
# container, `sesame proxy` on the CI hosts, runs as 65532 with every capability dropped
# and a read-only root (sherpas-infrastructure docs/woodpecker-linux-agents/sesame-proxy-compose.yml).
FROM busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec AS sesame
# busybox ships no CA roots: `sesame proxy` verifies the broker's Let's Encrypt
# certificate, and `sesame` the default https URL, against this bundle.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ARG REVISION=unknown
LABEL org.opencontainers.image.source=https://github.com/Les-Sherpas/sesame org.opencontainers.image.revision=${REVISION} org.opencontainers.image.licenses=MIT
COPY --from=build /out/sesame /usr/local/bin/sesame
