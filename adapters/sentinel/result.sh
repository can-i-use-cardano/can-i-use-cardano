#!/usr/bin/env bash
# Installs Sentinel at the commit in subject.env and writes
# results/sentinel/<commit>.json. When the install fails, the result is
# written as untested, carrying the install output verbatim.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
# shellcheck source=subject.env
source "$here/subject.env"
log="$here/subject-install.log"

cd "$root"
if bash "$here/install.sh" >"$log" 2>&1; then
  npx tsx runner/cip88/cli.ts --adapter adapters/sentinel --version "$SENTINEL_COMMIT"
else
  echo "install failed; see $log" >&2
  npx tsx runner/cip88/cli.ts --adapter adapters/sentinel --version "$SENTINEL_COMMIT" --install-error "$log"
fi
