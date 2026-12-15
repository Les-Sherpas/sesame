#!/usr/bin/env bash
# Verifies a sesame release artifact before you pin it. Run it before taking any new pin:
# an image digest (gitops, infrastructure, a .woodpecker step) or the darwin asset (the
# macOS golden image).
#
#   scripts/verify-release.sh image public.ecr.aws/les-sherpas/sesame@sha256:<digest> [v<tag>]
#   scripts/verify-release.sh darwin v<tag> [dir]
#
# image:  the digest is signed by the release key, and carries a signed SLSA provenance
#         naming Les-Sherpas/sesame at refs/tags/<tag> (when a tag is given) and an SBOM.
# darwin: downloads the release assets into dir (default: a temporary directory) unless
#         they are already there, checks SHA256SUMS, the signature bundle and the signed
#         provenance and SBOM of sesame-darwin-arm64.
#
# The broker image, 226016658082.dkr.ecr.eu-west-3.amazonaws.com/sesame-broker, is private:
# log in first (`aws ecr get-login-password --region eu-west-3`, or `sesame ecr-login <role>
# --password-only`, piped to `docker login -u AWS --password-stdin` on that registry).
# Needs cosign v3 (brew install cosign), jq, and gh for the darwin download. The key is
# cosign.pub at the root of this repository (override with COSIGN_PUB). The release signs
# without the public transparency log, hence --insecure-ignore-tlog: the trust is the
# KMS-held key alone.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
key=${COSIGN_PUB:-$here/cosign.pub}
source_repo=https://github.com/Les-Sherpas/sesame
[[ -s $key ]] || { echo "no public key at $key" >&2; exit 1; }
verify=(--key "$key" --insecure-ignore-tlog=true)

usage() { sed -n 6,7p "$0" >&2; exit 2; }

# check_provenance <in-toto statement JSON> <expected tag or empty>
check_provenance() {
	local repo ref
	repo=$(jq -r '.predicate.buildDefinition.externalParameters.repository' <<<"$1")
	ref=$(jq -r '.predicate.buildDefinition.externalParameters.ref' <<<"$1")
	[[ $repo == "$source_repo" ]] || { echo "provenance names repository $repo, not $source_repo" >&2; exit 1; }
	[[ $ref == refs/tags/v* ]] || { echo "provenance names ref $ref, not a release tag" >&2; exit 1; }
	if [[ -n $2 && $ref != "refs/tags/$2" ]]; then
		echo "provenance names $ref, not refs/tags/$2" >&2
		exit 1
	fi
	echo "provenance: $ref, commit $(jq -r '.predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit' <<<"$1")"
}

case ${1:-} in
image)
	ref=${2:-}
	[[ $ref == "${SESAME_IMAGE:-public.ecr.aws/les-sherpas/sesame}"@sha256:* || $ref == "${BROKER_IMAGE:-226016658082.dkr.ecr.eu-west-3.amazonaws.com/sesame-broker}"@sha256:* ]] || usage
	[[ $ref =~ @sha256:[0-9a-f]{64}$ ]] || usage
	cosign verify "${verify[@]}" "$ref" >/dev/null
	echo "signature: ok"
	statement=$(cosign verify-attestation "${verify[@]}" --type slsaprovenance1 "$ref" | jq -s -r '.[0].payload' | base64 --decode)
	check_provenance "$statement" "${3:-}"
	cosign verify-attestation "${verify[@]}" --type spdxjson "$ref" >/dev/null
	echo "sbom: ok"
	;;
darwin)
	tag=${2:-}
	[[ $tag =~ ^v[0-9] ]] || usage
	dir=${3:-$(mktemp -d)}
	blob=$dir/sesame-darwin-arm64
	if [[ ! -e $blob ]]; then
		gh release download "$tag" --repo Les-Sherpas/sesame --dir "$dir" \
			-p sesame-darwin-arm64 -p SHA256SUMS -p 'sesame-darwin-arm64.*'
	fi
	(cd "$dir" && if command -v sha256sum >/dev/null; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi)
	cosign verify-blob "${verify[@]}" --bundle "$blob.sigstore.json" "$blob"
	statement=$(jq -r '.dsseEnvelope.payload' "$blob.provenance.sigstore.json" | base64 --decode)
	cosign verify-blob-attestation "${verify[@]}" --type slsaprovenance1 --bundle "$blob.provenance.sigstore.json" "$blob"
	check_provenance "$statement" "$tag"
	cosign verify-blob-attestation "${verify[@]}" --type spdxjson --bundle "$blob.sbom.sigstore.json" "$blob"
	echo "sbom: ok"
	echo "verified assets: $dir"
	;;
*) usage ;;
esac
