#!/usr/bin/env bash
# Installs cosign, syft and crane (linux/amd64) into $1, each checked against the SHA-256
# pinned here, taken from the project's own release checksums. Renovate does not bump
# these: update version and checksum together, from the release's checksums file.
set -euo pipefail

dir=${1:?usage: install-release-tools.sh <dir>}
mkdir -p "$dir"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fetch() { # url sha256 file
	curl -fsSL --retry 3 -o "$tmp/$3" "$1"
	echo "$2  $tmp/$3" | sha256sum -c --quiet -
}

fetch https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64 \
	318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 cosign
install -m 0755 "$tmp/cosign" "$dir/cosign"

fetch https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz \
	ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b syft.tar.gz
tar -xzf "$tmp/syft.tar.gz" -C "$dir" syft

fetch https://github.com/google/go-containerregistry/releases/download/v0.22.1/go-containerregistry_Linux_x86_64.tar.gz \
	0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0 crane.tar.gz
tar -xzf "$tmp/crane.tar.gz" -C "$dir" crane
