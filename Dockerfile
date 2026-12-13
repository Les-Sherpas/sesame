# syntax=docker/dockerfile:1
# Two images from one build: `--target broker` (private, the k3s Deployment) and the
# default `sesame` (public: CI steps and r1/r2/r3 pull it without a credential, D12).
FROM golang:1-bookworm AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sesame-broker ./cmd/sesame-broker \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/sesame ./cmd/sesame

FROM gcr.io/distroless/static-debian12:nonroot AS broker
COPY --from=build /out/sesame-broker /sesame-broker
USER 65532:65532
ENTRYPOINT ["/sesame-broker"]

# busybox, not distroless: a Woodpecker step runs `commands` through a shell.
FROM busybox:1.37 AS sesame
COPY --from=build /out/sesame /usr/local/bin/sesame
