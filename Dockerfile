# syntax=docker/dockerfile:1
# Two images from one build: `--target broker` (private, the k3s Deployment) and the
# default `sesame` (public: CI steps and r1/r2/r3 pull it without a credential, D12).
# The web UI (web/) builds into internal/ui/dist, which the broker binary embeds.
FROM node:26-bookworm-slim AS web
RUN npm install -g pnpm@12.23.0
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM golang:1-bookworm AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/ui/dist ./internal/ui/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sesame-broker ./cmd/sesame-broker \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/sesame ./cmd/sesame

FROM gcr.io/distroless/static-debian12:nonroot AS broker
COPY --from=build /out/sesame-broker /sesame-broker
USER 65532:65532
ENTRYPOINT ["/sesame-broker"]

# busybox, not distroless: a Woodpecker step runs `commands` through a shell.
FROM busybox:1.37 AS sesame
COPY --from=build /out/sesame /usr/local/bin/sesame
