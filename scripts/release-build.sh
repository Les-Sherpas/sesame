#!/usr/bin/env bash
# The sesame release's build on a GitHub-hosted runner (.github/workflows/release.yml), from the
# repository root:
#   binaries  dist/sesame-darwin-arm64, dist/sesame-linux-amd64, dist/sesame-linux-arm64 and
#             dist/SHA256SUMS, stamped with CI_COMMIT_TAG and CI_COMMIT_SHA
#   images    kaniko tarballs, built without pushing: dist/sesame-broker.tar (linux/amd64),
#             dist/sesame-linux-amd64.tar and dist/sesame-linux-arm64.tar
#   rehearse  scripts/attest-release.sh against a registry on localhost:5000 and a throwaway cosign
#             key, then scripts/verify-release.sh on the broker, the client index, each platform
#             image and each binary: the release's push, sign and attest path with no credential
# No phase holds or fetches a credential. Containers run as root (kaniko must), so each phase hands
# dist/ back to the runner's user.
set -euo pipefail

phase=${1:?usage: release-build.sh binaries|images|rehearse}
: "${CI_COMMIT_TAG:?}" "${CI_COMMIT_SHA:?}"
[[ $CI_COMMIT_TAG =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "FATAL: tag $CI_COMMIT_TAG is not v<semver>" >&2; exit 1; }
[[ $CI_COMMIT_SHA =~ ^[0-9a-f]{40}$ ]] || { echo "FATAL: commit $CI_COMMIT_SHA is not a SHA-1" >&2; exit 1; }

go_image=golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
# kaniko v1.29.3 honours FROM --platform behind the two FF_KANIKO_FROM_* flags
# (default from v1.30.0); plugin-kaniko's v1.29.1 ignores it and pulls every base for the target platform.
kaniko_image=docker.io/martizih/kaniko:v1.29.3-debug@sha256:b9229ece04c20943b9e18b01d7d9872ad65dcc633681a5109022f65b545c02a9
registry_image=registry:2.8.3@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373

own_dist() { sudo chown -R "$(id -u):$(id -g)" dist; }

binaries() {
	mkdir -p dist
	docker run --rm -v "$PWD:/src" -w /src -e GOTOOLCHAIN=local -e CGO_ENABLED=0 -e CI_COMMIT_TAG -e CI_COMMIT_SHA \
		"$go_image" bash -ec '
			git config --global --add safe.directory /src
			ldflags="-s -w -X main.version=$CI_COMMIT_TAG -X main.commit=$CI_COMMIT_SHA"
			GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="$ldflags" -o dist/sesame-darwin-arm64 ./cmd/sesame
			GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$ldflags" -o dist/sesame-linux-amd64 ./cmd/sesame
			GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$ldflags" -o dist/sesame-linux-arm64 ./cmd/sesame
			cd dist && sha256sum sesame-darwin-arm64 sesame-linux-amd64 sesame-linux-arm64 > SHA256SUMS && cat SHA256SUMS'
	own_dist
}

# kaniko <target> <platform> <destination> <tarball name>
kaniko() {
	docker run --rm -v "$PWD:/workspace" -e FF_KANIKO_FROM_PLATFORM=true -e FF_KANIKO_FROM_PREDEFINED_ARGS=true \
		"$kaniko_image" --context=/workspace --dockerfile=/workspace/Dockerfile --target="$1" \
		--custom-platform="$2" --build-arg "VERSION=$CI_COMMIT_TAG" --build-arg "REVISION=$CI_COMMIT_SHA" \
		--no-push --destination="$3" --tar-path="/workspace/dist/$4.tar"
}

images() {
	mkdir -p dist
	kaniko broker linux/amd64 "226016658082.dkr.ecr.eu-west-3.amazonaws.com/sesame-broker:$CI_COMMIT_TAG" sesame-broker
	kaniko sesame linux/amd64 "public.ecr.aws/q8n4g4f2/sesame:$CI_COMMIT_TAG-linux-amd64" sesame-linux-amd64
	kaniko sesame linux/arm64 "public.ecr.aws/q8n4g4f2/sesame:$CI_COMMIT_TAG-linux-arm64" sesame-linux-arm64
	own_dist
	ls -l dist
}

rehearse() {
	: "${CI_PIPELINE_URL:?}" "${PROVENANCE_WORKFLOW:?}" "${PROVENANCE_BUILDER:?}"
	docker run -d --rm --name sesame-rehearsal-registry -p 127.0.0.1:5000:5000 "$registry_image" >/dev/null
	trap 'docker stop sesame-rehearsal-registry >/dev/null' EXIT
	docker run --rm --network host -v "$PWD:/src" -w /src \
		-e CI_COMMIT_TAG -e CI_COMMIT_SHA -e CI_PIPELINE_URL -e PROVENANCE_WORKFLOW -e PROVENANCE_BUILDER \
		-e TOOLS_DIR=/usr/local/release-tools -e COSIGN_PASSWORD= -e COSIGN_KEY=/tmp/k/cosign.key \
		-e BROKER_IMAGE=localhost:5000/sesame-broker -e SESAME_IMAGE=localhost:5000/sesame \
		-e SYFT_REGISTRY_INSECURE_USE_HTTP=true \
		"$go_image" bash -ec '
			apt-get update -qq && apt-get install -y -qq --no-install-recommends jq >/dev/null
			scripts/install-release-tools.sh "$TOOLS_DIR"
			export PATH=$TOOLS_DIR:$PATH
			mkdir -p /tmp/k && (cd /tmp/k && cosign generate-key-pair >/dev/null)
			scripts/attest-release.sh
			export COSIGN_PUB=/tmp/k/cosign.pub
			index=$(grep "^localhost:5000/sesame@" dist/IMAGES)
			broker=$(grep "^localhost:5000/sesame-broker@" dist/IMAGES)
			scripts/verify-release.sh image "$broker" "$CI_COMMIT_TAG"
			scripts/verify-release.sh image "$index" "$CI_COMMIT_TAG"
			platforms=$(crane manifest "$index" | jq -r "[.manifests[].platform | .os + \"/\" + .architecture] | sort | join(\",\")")
			[ "$platforms" = linux/amd64,linux/arm64 ] || { echo "FATAL: the client index holds $platforms" >&2; exit 1; }
			for d in $(crane manifest "$index" | jq -r ".manifests[].digest"); do
				scripts/verify-release.sh image "localhost:5000/sesame@$d" "$CI_COMMIT_TAG"
			done
			for a in darwin linux-amd64 linux-arm64; do scripts/verify-release.sh "$a" "$CI_COMMIT_TAG" dist; done'
	own_dist
	# The client the index carries for this runner reports the release's version and commit.
	index=$(grep '^localhost:5000/sesame@' dist/IMAGES)
	got="$(docker run --rm --platform linux/amd64 "$index" sesame version) $(docker run --rm --platform linux/amd64 "$index" sesame version --commit)"
	echo "image client: $got"
	[ "$got" = "$CI_COMMIT_TAG $CI_COMMIT_SHA" ] || { echo "FATAL: the image's client is not $CI_COMMIT_TAG at $CI_COMMIT_SHA" >&2; exit 1; }
}

case $phase in
binaries | images | rehearse) "$phase" ;;
*) echo "usage: release-build.sh binaries|images|rehearse" >&2; exit 2 ;;
esac
