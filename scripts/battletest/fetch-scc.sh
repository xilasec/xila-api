#!/usr/bin/env bash
# Fetches a small, capped sample of a Google Cloud organization's Security
# Command Center findings for the battle test (read-only: findings list only),
# a few of each finding class, into $BT_WORK/scc/<org>/ (mode 700: it is real
# data about real infrastructure, and never belongs in the repository).
#
#   scripts/battletest/fetch-scc.sh <organization-id> [per-class-limit]
#   scripts/battletest/fetch-scc.sh --upload <organization-id> [project-name]
#
# The first form needs `gcloud` signed in with securitycenter.findings.list on
# the organization; the default limit is 100 per class (misconfigurations get
# 1.5×, threats and observations a quarter). The second uploads the stored
# sample (every class's ACTIVE findings, as one gcp-scc report) into the
# instance XILA_URL / XILA_TOKEN name, project <project-name> (default gcp-<org>)
# in team battletest.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BT_WORK="${BT_WORK:-$HOME/.cache/xila-battletest}"

if [[ "${1:-}" == --upload ]]; then
	org=${2:?organization id}
	dir="$BT_WORK/scc/$org"
	[[ -d "$dir" ]] || { echo "no sample in $dir; fetch it first" >&2; exit 1; }
	: "${XILA_URL:?}" "${XILA_TOKEN:?}"
	report="$dir/combined.json"
	jq -s 'add' "$dir"/{misconfiguration,vulnerability,threat,observation}.json >"$report"
	chmod 600 "$report"
	"$BT_WORK/bin/xila" upload --project-name "${3:-gcp-$org}" --team battletest --create \
		--scanner gcp-scc --source-root "" --wait "$report"
	exit 0
fi

org=${1:?usage: $0 <organization-id> [per-class-limit]}
limit=${2:-100}
dir="$BT_WORK/scc/$org"
mkdir -p "$dir"
chmod 700 "$BT_WORK/scc" "$dir"
fetch() { # fetch <name> <filter> <limit>
	timeout 300 gcloud scc findings list "organizations/$org" --filter="$2" --limit="$3" --format=json >"$dir/$1.json"
	chmod 600 "$dir/$1.json"
	echo "$1: $(jq length "$dir/$1.json")"
}
fetch misconfiguration 'state="ACTIVE" AND findingClass="MISCONFIGURATION"' $((limit * 3 / 2))
fetch vulnerability 'state="ACTIVE" AND findingClass="VULNERABILITY"' "$limit"
fetch threat 'state="ACTIVE" AND findingClass="THREAT"' $((limit / 4))
fetch observation 'state="ACTIVE" AND findingClass="OBSERVATION"' $((limit / 4))
fetch inactive 'state="INACTIVE"' $((limit / 4))
echo "sample in $dir; load it with: (set -a; source $BT_WORK/serve.env; $HERE/fetch-scc.sh --upload $org)"
