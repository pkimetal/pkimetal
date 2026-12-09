#!/bin/bash

# Pin the Dockerfile's golang builder image to the Go toolchain that produced
# the go directive, so a module's required Go version and the builder image can
# never drift apart (which would break the build with GOTOOLCHAIN=local on
# Alpine). Select the newest stable Alpine major.minor available for both the
# required Go version and the runtime, and refresh both digests on every run.
# Requires curl, jq, and Docker Buildx; called by both dependency update scripts.

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)
dockerfile="$SCRIPT_DIR/Dockerfile"

# Don't expect CI tooling to support Go 1.28 straight away.
max_goversion_majmin="1.27"

goversion=$(go env GOVERSION | sed 's/^go//')

goseries=$(echo "$goversion" | cut -d. -f1,2)
if [ "$(printf '%s\n%s\n' "$max_goversion_majmin" "$goseries" | sort -V | tail -n1)" != "$max_goversion_majmin" ]; then
	echo "update_go_base_image.sh: skipping Go $goversion; capped at $max_goversion_majmin" >&2
	exit 0
fi

if [ "$(grep -Ec '^FROM docker\.io/library/golang:[^ ]+ AS build$' "$dockerfile")" != 1 ] ||
	[ "$(grep -Ec '^FROM alpine:[^ ]+ AS runtime$' "$dockerfile")" != 1 ]; then
	echo "update_go_base_image.sh: expected one golang builder and one Alpine runtime in $dockerfile" >&2
	exit 1
fi

# Docker Hub paginates tags even when filtering by name.
list_tags() {
	local url="$1" response
	while [ -n "$url" ]; do
		response=$(curl --fail --silent --show-error --retry 3 "$url") || return
		if ! jq -e '(.results | type == "array") and
			all(.results[]; .name | type == "string") and
			(has("next") and (.next == null or (.next | type == "string")))' \
			> /dev/null <<< "$response"; then
			echo "update_go_base_image.sh: invalid tag response from $url" >&2
			return 1
		fi
		jq -r '.results[].name' <<< "$response" || return
		url=$(jq -er '.next | if . == null then "" else strings end' <<< "$response") || return
	done
}

go_tags=$(list_tags "https://hub.docker.com/v2/repositories/library/golang/tags?name=${goversion}-alpine&page_size=100")
alpine_tags=$(list_tags "https://hub.docker.com/v2/repositories/library/alpine/tags?page_size=100")
go_alpines=$(printf '%s\n' "$go_tags" | jq -Rr --arg prefix "${goversion}-alpine" \
	'select(startswith($prefix)) | ltrimstr($prefix) | select(test("^[0-9]+\\.[0-9]+$"))')
runtime_alpines=$(printf '%s\n' "$alpine_tags" | jq -Rr 'select(test("^[0-9]+\\.[0-9]+$"))')
alpine=$(LC_ALL=C comm -12 <(printf '%s\n' "$go_alpines" | LC_ALL=C sort -u) \
	<(printf '%s\n' "$runtime_alpines" | LC_ALL=C sort -u) | sort -V | tail -n1)
if [ -z "$alpine" ]; then
	echo "update_go_base_image.sh: no common stable Alpine version for Go $goversion and the runtime" >&2
	exit 1
fi

resolve_digest() {
	local digest
	digest=$(docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}') || return
	if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
		echo "update_go_base_image.sh: invalid digest for $1: $digest" >&2
		return 1
	fi
	printf '%s\n' "$digest"
}

builder="docker.io/library/golang:${goversion}-alpine${alpine}"
runtime="alpine:${alpine}"
builder_digest=$(resolve_digest "$builder")
runtime_digest=$(resolve_digest "$runtime")

# Resolve both images before changing either pin.
sed -i -E \
	-e "s|^FROM docker\.io/library/golang:[^ ]+ AS build$|FROM ${builder}@${builder_digest} AS build|" \
	-e "s|^FROM alpine:[^ ]+ AS runtime$|FROM ${runtime}@${runtime_digest} AS runtime|" \
	"$dockerfile"
echo "update_go_base_image.sh: pinned builder to ${builder}@${builder_digest}"
echo "update_go_base_image.sh: pinned runtime to ${runtime}@${runtime_digest}"
