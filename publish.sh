#!/usr/bin/env bash
# Builds and pushes the image for the semver tag on HEAD.

set -euo pipefail

IMAGE=ghcr.io/ahyattdev/minimal-fxa-server/minimal-fxa-server

cd "$(dirname "$0")"

die() {
  echo "error: $*" >&2
  exit 1
}

status=$(git status --porcelain --untracked-files=normal)
[[ -z "$status" ]] || die "git is dirty:
$status"

# Go module versions: vMAJOR.MINOR.PATCH[-PRERELEASE]. Build metadata (+...) is
# not allowed because Docker tags cannot contain "+".
num='(0|[1-9][0-9]*)'
pre="($num|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)"
semver="^v$num\.$num\.$num(-$pre(\.$pre)*)?$"

tags=$(git tag --points-at HEAD)
mapfile -t versions < <(grep -E "$semver" <<<"$tags" || true)

[[ ${#versions[@]} -gt 0 ]] || die "HEAD has no semver tag (e.g. v1.2.3)"
[[ ${#versions[@]} -eq 1 ]] || die "HEAD has more than one semver tag: ${versions[*]}"

# Image tags omit the leading "v"
ref="$IMAGE:${versions[0]#v}"

docker build . -t "$ref"
docker push "$ref"

echo "Published $ref"
