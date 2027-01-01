#!/usr/bin/env bash
# Put the state of the last run that published TARGET into state/, if the push
# job of that run signed it. Anything else is not used: the run then starts from
# the target's own issues and a fresh scan, and says so.
set -euo pipefail
: "${TARGET:?}" "${GITHUB_REPOSITORY:?}"
workflow=${1:-fix-bot.yml}
bin=${VS_BIN:-target/release/vuln-sentinel}
artifact="fix-bot-state-${TARGET%%/*}-${TARGET##*/}"

report() {
  echo "::warning::$TARGET: $1; rebuilding from its issues and a fresh scan"
  echo "- \`$TARGET\`: $1; state rebuilt from its issues and a fresh scan" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
}

# Which run last published the target is GitHub's own record of its jobs. The
# artifacts are not: any job of a run can write them.
published='.jobs[] | select((.name | endswith("/ publish")) and (.name | contains("(" + env.TARGET + ")")))
  | .steps[] | select(.name == "Upload the signed state" and .conclusion == "success") | .name'

runs=$(gh run list -R "$GITHUB_REPOSITORY" -w "$workflow" -s completed -L 30 --json databaseId -q '.[].databaseId')
for id in $runs; do
  found=$(gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$id/jobs?filter=latest&per_page=100" --jq "$published")
  [[ -n "$found" ]] || continue
  tmp=$(mktemp -d)
  if ! gh run download "$id" -R "$GITHUB_REPOSITORY" -n "$artifact" -D "$tmp"; then
    report "the state of run $id cannot be downloaded"
  elif ! "$bin" state-verify --repos "$TARGET" --run-id "$id" --state-file "$tmp/findings.json"; then
    report "the state of run $id is refused (missing or wrong signature)"
  else
    mkdir -p state
    cp "$tmp/findings.json" state/findings.json
    echo "restored state signed by run $id"
  fi
  rm -rf "$tmp"
  exit 0
done
report "no run has published a signed state (unsigned state of earlier runs is not used)"
