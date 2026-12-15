#!/usr/bin/env bash
# Signs a sesame release and attaches its SBOMs and provenance. Run by the `attest` step of
# .woodpecker/release.yaml after kaniko wrote the image tarballs and the binaries step the
# three sesame-<os>-<arch> binaries into $DIST, and by `scripts/release-build.sh rehearse`
# (.github/workflows/release.yml) against a local registry and a throwaway key.
#
#   images: pushed from the kaniko tarballs in $DIST, then a cosign signature, an SPDX SBOM
#           attestation (type spdxjson) and a SLSA v1 provenance attestation (type
#           slsaprovenance1) on each pushed digest. The client's two platform images
#           (tags <tag>-linux-amd64, <tag>-linux-arm64) are joined in one index (tag <tag>),
#           which is signed too and carries the provenance and both platforms' SBOMs: the
#           index digest is what IMAGES lists and consumers pin.
#   binaries: dist/<binary>.sigstore.json (signature bundle) and the SBOM and provenance as
#           attestation bundles (*.sbom.sigstore.json, *.provenance.sigstore.json)
#
# The signing key is the KMS key COSIGN_KEY names: only the AWS role sesame-signer may sign
# with it, and only the `sesame` client (tag events) may assume that role. Nothing goes to
# the public transparency log: the trust is the key, whose every kms:Sign is in CloudTrail.
# Consumers check all of it with scripts/verify-release.sh and cosign.pub.
#
# Environment: CI_COMMIT_TAG, CI_COMMIT_SHA, CI_PIPELINE_URL, CI_PIPELINE_CREATED (optional),
# PROVENANCE_WORKFLOW and PROVENANCE_BUILDER (the pipeline file and the builder the provenance
# names; Woodpecker's by default), COSIGN_KEY, BROKER_IMAGE and SESAME_IMAGE (the repositories
# below), registry credentials in DOCKER_CONFIG,
# AWS credentials and AWS_REGION for the KMS key. TOOLS_DIR holds cosign, syft and crane
# (install-release-tools.sh).
set -euo pipefail
shopt -s inherit_errexit

: "${CI_COMMIT_TAG:?}" "${CI_COMMIT_SHA:?}" "${CI_PIPELINE_URL:?}" "${COSIGN_KEY:?}" "${TOOLS_DIR:?}"
# The broker is private (ECR, eu-west-3); the client is public (ECR Public): CI steps and the
# CI hosts pull it without a credential.
BROKER_IMAGE=${BROKER_IMAGE:-226016658082.dkr.ecr.eu-west-3.amazonaws.com/sesame-broker}
SESAME_IMAGE=${SESAME_IMAGE:-public.ecr.aws/q8n4g4f2/sesame}
DIST=${DIST:-dist}
SOURCE_REPO=https://github.com/Les-Sherpas/sesame
PROVENANCE_WORKFLOW=${PROVENANCE_WORKFLOW:-.woodpecker/release.yaml}
PROVENANCE_BUILDER=${PROVENANCE_BUILDER:-https://woodpecker.sherpas.com}
export PATH="$TOOLS_DIR:$PATH"

# Git allows `"` and `$` in tag names: this release names only v<version>.
[[ $CI_COMMIT_TAG =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "tag $CI_COMMIT_TAG is not v<semver>" >&2; exit 1; }
[[ $CI_COMMIT_SHA =~ ^[0-9a-f]{40}$ ]] || { echo "commit $CI_COMMIT_SHA is not a SHA-1" >&2; exit 1; }

started=$(date -u -d "@${CI_PIPELINE_CREATED:-$(date +%s)}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)

# provenance <artifact name> writes the SLSA v1 provenance predicate of this build.
provenance() {
	jq -n \
		--arg repo "$SOURCE_REPO" --arg tag "$CI_COMMIT_TAG" --arg sha "$CI_COMMIT_SHA" \
		--arg artifact "$1" --arg run "$CI_PIPELINE_URL" --arg started "$started" \
		--arg workflow "$PROVENANCE_WORKFLOW" --arg builder "$PROVENANCE_BUILDER" '{
		buildDefinition: {
			buildType: ("https://github.com/Les-Sherpas/sesame/blob/main/" + $workflow),
			externalParameters: { repository: $repo, ref: ("refs/tags/" + $tag), workflow: $workflow, artifact: $artifact },
			resolvedDependencies: [ { uri: ("git+" + $repo + "@refs/tags/" + $tag), digest: { gitCommit: $sha } } ]
		},
		runDetails: {
			builder: { id: $builder },
			metadata: { invocationId: $run, startedOn: $started }
		}
	}'
}

# No Fulcio, Rekor or TSA: `cosign signing-config create` with no service.
sign=(--key "$COSIGN_KEY" --signing-config "$(dirname "$0")/cosign-signing-config.json" --yes)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# checked_ref <command> <printed reference> prints the reference when it ends in a digest.
checked_ref() {
	[[ $2 =~ @sha256:[0-9a-f]{64}$ ]] || { echo "$1 printed $2, not a digest reference" >&2; exit 1; }
	echo "$2"
}

# push_image <tarball> <repository:tag> pushes a kaniko tarball and prints repository@digest.
# crane push prints the pushed digest: that digest is what gets signed, never one read back
# from the tag.
push_image() {
	local pushed
	pushed=$(crane push "$1" "$2")
	rm -f "$1"
	checked_ref "crane push $1" "${2%:*}@${pushed##*@}"
}

# sign_image <repository@digest> <provenance file> <SBOM file>... signs the digest and attests
# its provenance and each SBOM.
sign_image() {
	local ref=$1 prov=$2 sbom
	shift 2
	cosign sign "${sign[@]}" "$ref"
	for sbom in "$@"; do
		cosign attest "${sign[@]}" --type spdxjson --predicate "$sbom" "$ref"
	done
	cosign attest "${sign[@]}" --type slsaprovenance1 --predicate "$prov" "$ref"
}

# Each image was built to $DIST/<name>.tar (kaniko --no-push).
broker=$(push_image "$DIST/sesame-broker.tar" "$BROKER_IMAGE:$CI_COMMIT_TAG")
syft scan "registry:$broker" -q -o "spdx-json=$work/sesame-broker.spdx.json"
provenance "$broker" >"$work/sesame-broker.provenance.json"
sign_image "$broker" "$work/sesame-broker.provenance.json" "$work/sesame-broker.spdx.json"
echo "$broker" >>"$DIST/IMAGES"

platform_refs=() platform_sboms=()
for arch in amd64 arm64; do
	ref=$(push_image "$DIST/sesame-linux-$arch.tar" "$SESAME_IMAGE:$CI_COMMIT_TAG-linux-$arch")
	syft scan "registry:$ref" -q -o "spdx-json=$work/sesame-linux-$arch.spdx.json"
	provenance "$ref" >"$work/sesame-linux-$arch.provenance.json"
	sign_image "$ref" "$work/sesame-linux-$arch.provenance.json" "$work/sesame-linux-$arch.spdx.json"
	platform_refs+=(-m "$ref")
	platform_sboms+=("$work/sesame-linux-$arch.spdx.json")
done
# Docker media types, as kaniko's platform images: crane reads each one's platform from its config.
index=$(checked_ref "crane index append" "$(crane index append --docker-empty-base "${platform_refs[@]}" -t "$SESAME_IMAGE:$CI_COMMIT_TAG")")
provenance "$index" >"$work/sesame.provenance.json"
sign_image "$index" "$work/sesame.provenance.json" "${platform_sboms[@]}"
echo "$index" >>"$DIST/IMAGES"

for binary in sesame-darwin-arm64 sesame-linux-amd64 sesame-linux-arm64; do
	blob="$DIST/$binary"
	syft scan "file:$blob" -q -o "spdx-json=$work/$binary.spdx.json"
	provenance "$binary" >"$work/$binary.provenance.json"
	cosign sign-blob "${sign[@]}" --bundle "$blob.sigstore.json" "$blob"
	cosign attest-blob "${sign[@]}" --type spdxjson --predicate "$work/$binary.spdx.json" --bundle "$blob.sbom.sigstore.json" "$blob"
	cosign attest-blob "${sign[@]}" --type slsaprovenance1 --predicate "$work/$binary.provenance.json" --bundle "$blob.provenance.sigstore.json" "$blob"
	cp "$work/$binary.spdx.json" "$blob.spdx.json"
done
cat "$DIST/IMAGES"
