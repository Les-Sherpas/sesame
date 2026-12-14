# syntax=docker/dockerfile:1
# Two images from one build: `--target broker` (private, the k3s Deployment) and the
# default `sesame` (public: CI steps and r1/r2/r3 pull it without a credential, D12).
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sesame-broker ./cmd/sesame-broker \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/sesame ./cmd/sesame

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS broker
COPY --from=build /out/sesame-broker /sesame-broker
USER 65532:65532
ENTRYPOINT ["/sesame-broker"]

# busybox, not distroless: a Woodpecker step runs `commands` through a shell.
FROM busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec AS sesame
COPY --from=build /out/sesame /usr/local/bin/sesame
