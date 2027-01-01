#!/usr/bin/env bash
# Put the state of remediation run STATE_RUN_ID into state/, only if that run
# succeeded and its push job signed the state.
set -euo pipefail
: "${STATE_RUN_ID:?}" "${TEST_REPO:?}" "${GITHUB_REPOSITORY:?}"
bin=${VS_BIN:-target/release/vuln-sentinel}
fail() { echo "::error::$1"; exit 1; }

[[ "$STATE_RUN_ID" =~ ^[0-9]+$ ]] || fail "state-run-id must be the id of a successful remediate run"
conclusion=$(gh run view "$STATE_RUN_ID" -R "$GITHUB_REPOSITORY" --json conclusion -q .conclusion)
[[ "$conclusion" == success ]] || fail "run $STATE_RUN_ID did not succeed (${conclusion:-not finished})"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
gh run download "$STATE_RUN_ID" -R "$GITHUB_REPOSITORY" -n remediation-e2e-state -D "$tmp"
"$bin" state-verify --repos "$TEST_REPO" --run-id "$STATE_RUN_ID" --state-file "$tmp/findings.json" ||
  fail "the state of run $STATE_RUN_ID is not signed by it"
mkdir -p state
cp "$tmp/findings.json" state/findings.json
