#!/usr/bin/env bash
# Signs a sesame release and attaches its SBOMs and provenance. Run by the `attest` step of
# .woodpecker/release.yaml after both images are pushed and dist/sesame-darwin-arm64 is built.
#
#   images: pushed from the kaniko tarballs in $DIST, then a cosign signature, an SPDX SBOM attestation (type spdxjson) and a SLSA v1
#           provenance attestation (type slsaprovenance1), each on the pushed digest
#   darwin: dist/sesame-darwin-arm64.sigstore.json (signature bundle) and the SBOM and
#           provenance as attestation bundles (*.sbom.sigstore.json, *.provenance.sigstore.json)
#
# The signing key is the KMS key COSIGN_KEY names: only the AWS role sesame-signer may sign
# with it, and only the `sesame` client (tag events) may assume that role. Nothing goes to
# the public transparency log: the trust is the key, whose every kms:Sign is in CloudTrail.
# Consumers check all of it with scripts/verify-release.sh and cosign.pub.
#
# Environment: CI_COMMIT_TAG, CI_COMMIT_SHA, CI_PIPELINE_URL, CI_PIPELINE_CREATED (Woodpecker),
# COSIGN_KEY, BROKER_IMAGE and SESAME_IMAGE (the repositories below), registry credentials in DOCKER_CONFIG,
# AWS credentials and AWS_REGION for the KMS key. TOOLS_DIR holds cosign, syft and crane
# (install-release-tools.sh).
set -euo pipefail

: "${CI_COMMIT_TAG:?}" "${CI_COMMIT_SHA:?}" "${CI_PIPELINE_URL:?}" "${COSIGN_KEY:?}" "${TOOLS_DIR:?}"
# The broker is private (ECR, eu-west-3); the client is public (ECR Public): CI steps and the
# CI hosts pull it without a credential.
BROKER_IMAGE=${BROKER_IMAGE:-226016658082.dkr.ecr.eu-west-3.amazonaws.com/sesame-broker}
SESAME_IMAGE=${SESAME_IMAGE:-public.ecr.aws/les-sherpas/sesame}
DIST=${DIST:-dist}
SOURCE_REPO=https://github.com/Les-Sherpas/sesame
export PATH="$TOOLS_DIR:$PATH"

# Git allows `"` and `$` in tag names: this release names only v<version>.
[[ $CI_COMMIT_TAG =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "tag $CI_COMMIT_TAG is not v<semver>" >&2; exit 1; }
[[ $CI_COMMIT_SHA =~ ^[0-9a-f]{40}$ ]] || { echo "commit $CI_COMMIT_SHA is not a SHA-1" >&2; exit 1; }

started=$(date -u -d "@${CI_PIPELINE_CREATED:-$(date +%s)}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)

# provenance <artifact name> writes the SLSA v1 provenance predicate of this build.
provenance() {
	jq -n \
		--arg repo "$SOURCE_REPO" --arg tag "$CI_COMMIT_TAG" --arg sha "$CI_COMMIT_SHA" \
		--arg artifact "$1" --arg run "$CI_PIPELINE_URL" --arg started "$started" '{
		buildDefinition: {
			buildType: "https://github.com/Les-Sherpas/sesame/blob/main/.woodpecker/release.yaml",
			externalParameters: { repository: $repo, ref: ("refs/tags/" + $tag), workflow: ".woodpecker/release.yaml", artifact: $artifact },
			resolvedDependencies: [ { uri: ("git+" + $repo + "@refs/tags/" + $tag), digest: { gitCommit: $sha } } ]
		},
		runDetails: {
			builder: { id: "https://woodpecker.sherpas.com" },
			metadata: { invocationId: $run, startedOn: $started }
		}
	}'
}

# No Fulcio, Rekor or TSA: `cosign signing-config create` with no service.
sign=(--key "$COSIGN_KEY" --signing-config "$(dirname "$0")/cosign-signing-config.json" --yes)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Each image was built to $DIST/<name>.tar (kaniko --no-push). crane push prints the
# pushed digest: that digest is what gets signed, never one read back from the tag.
for name in sesame-broker sesame; do
	repo=$BROKER_IMAGE
	[[ $name == sesame ]] && repo=$SESAME_IMAGE
	pushed=$(crane push "$DIST/$name.tar" "$repo:$CI_COMMIT_TAG")
	digest=${pushed##*@}
	[[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "crane push of $name printed $pushed, not a digest" >&2; exit 1; }
	rm -f "$DIST/$name.tar"
	ref="$repo@$digest"
	syft scan "registry:$ref" -q -o "spdx-json=$work/$name.spdx.json"
	provenance "$ref" >"$work/$name.provenance.json"
	cosign sign "${sign[@]}" "$ref"
	cosign attest "${sign[@]}" --type spdxjson --predicate "$work/$name.spdx.json" "$ref"
	cosign attest "${sign[@]}" --type slsaprovenance1 --predicate "$work/$name.provenance.json" "$ref"
	echo "$ref" >>"$DIST/IMAGES"
done

blob="$DIST/sesame-darwin-arm64"
syft scan "file:$blob" -q -o "spdx-json=$work/darwin.spdx.json"
provenance "sesame-darwin-arm64" >"$work/darwin.provenance.json"
cosign sign-blob "${sign[@]}" --bundle "$blob.sigstore.json" "$blob"
cosign attest-blob "${sign[@]}" --type spdxjson --predicate "$work/darwin.spdx.json" --bundle "$blob.sbom.sigstore.json" "$blob"
cosign attest-blob "${sign[@]}" --type slsaprovenance1 --predicate "$work/darwin.provenance.json" --bundle "$blob.provenance.sigstore.json" "$blob"
cp "$work/darwin.spdx.json" "$blob.spdx.json"
cat "$DIST/IMAGES"
