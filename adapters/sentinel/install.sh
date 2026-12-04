#!/usr/bin/env bash
# Fetches Sentinel at the commit in subject.env into ./subject and builds it.
# Nothing from Sentinel is committed here; ./subject is ignored by git.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=subject.env
source "$here/subject.env"
dir="$here/subject"

rm -rf "$dir"
mkdir -p "$dir"
git -C "$dir" init --quiet
git -C "$dir" fetch --quiet --depth 1 "$SENTINEL_REPO" "$SENTINEL_COMMIT"
git -C "$dir" -c advice.detachedHead=false checkout --quiet FETCH_HEAD
actual="$(git -C "$dir" rev-parse HEAD)"
if [ "$actual" != "$SENTINEL_COMMIT" ]; then
  echo "fetched $actual, expected $SENTINEL_COMMIT" >&2
  exit 1
fi

cd "$dir"
npm ci --ignore-scripts --no-audit --no-fund
npm run build
