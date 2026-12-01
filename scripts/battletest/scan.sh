#!/usr/bin/env bash
# Phase 1 of the battle test: check out sampled commits of each corpus target
# (targets.tsv) and run the real scanners on each, storing the reports on disk.
# This is the expensive phase; the reports are reused by any number of replays.
#
#   scripts/battletest/scan.sh [--update-dbs] [target ...]
#
# Resumable: a report that already exists is not regenerated, so a re-run only
# fills the gaps (a failed scanner, a new target, a larger sample).
#
# Scanner databases are frozen for the whole corpus (trivy --skip-db-update,
# GRYPE_DB_AUTO_UPDATE=false, opengrep rules from a pinned clone). Otherwise a
# database refresh between two commits shows up as findings appearing and
# disappearing, which is indistinguishable from a lifecycle bug in Xila.
# --update-dbs refreshes them once, before anything is scanned.
#
# Environment: BT_WORK (default ~/.cache/xila-battletest), BT_JOBS (targets
# scanned in parallel, default 3), BT_TIMEOUT (per scanner run, default 30m).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BT_WORK="${BT_WORK:-$HOME/.cache/xila-battletest}"
BT_JOBS="${BT_JOBS:-3}"
BT_TIMEOUT="${BT_TIMEOUT:-30m}"
RULES_REPO="https://github.com/opengrep/opengrep-rules"
export GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

update_dbs=false
targets=()
for a in "$@"; do
	case "$a" in
	--update-dbs) update_dbs=true ;;
	-h | --help) sed -n '2,19p' "$0"; exit 0 ;;
	*) targets+=("$a") ;;
	esac
done

# targets prints the selected rows of targets.tsv (all when none were named).
target_rows() {
	grep -vE $'^(#|name\t|$)' "$HERE/targets.tsv" | while IFS=$'\t' read -r name rest; do
		if ((${#targets[@]} == 0)) || printf '%s\n' "${targets[@]}" | grep -qx "$name"; then
			printf '%s\t%s\n' "$name" "$rest"
		fi
	done
}

prepare_tools() {
	mkdir -p "$BT_WORK"
	if $update_dbs; then
		log "updating scanner databases"
		trivy image --download-db-only --quiet
		trivy image --download-java-db-only --quiet
		GRYPE_DB_AUTO_UPDATE=true grype db update
		rm -rf "$BT_WORK/opengrep-rules" "$BT_WORK/rules"
	fi
	if [[ ! -d "$BT_WORK/opengrep-rules" ]]; then
		git clone -q --depth 1 "$RULES_REPO" "$BT_WORK/opengrep-rules"
	fi
	if [[ ! -d "$BT_WORK/rules" ]]; then
		# Only real rule files: the rules repo keeps test fixtures, stats and
		# scripts next to them, and opengrep refuses a non-rule YAML file.
		(cd "$BT_WORK/opengrep-rules" &&
			find . -name '*.yaml' -not -path './stats/*' -not -path './scripts/*' \
				-not -path './.github/*' -not -path './yaml/*' -not -name '*.test.yaml' \
				-not -name 'template.yaml' -print0 |
			while IFS= read -r -d '' f; do
				if grep -q '^rules:' "$f"; then
					mkdir -p "$BT_WORK/rules/$(dirname "$f")"
					cp "$f" "$BT_WORK/rules/$f"
				fi
			done)
	fi
	{
		echo "# $(date -u +%FT%TZ)"
		trivy --version 2>&1 | sed 's/^/trivy: /'
		grype version 2>&1 | grep -E '^Version' | sed 's/^/grype: /'
		grype db status 2>&1 | grep -E '^(Built|Schema)' | sed 's/^/grype db: /'
		syft version 2>&1 | grep -E '^Version' | sed 's/^/syft: /'
		osv-scanner --version 2>&1 | head -1
		echo "opengrep: $(opengrep --version 2>&1 | tail -1) rules $(git -C "$BT_WORK/opengrep-rules" rev-parse --short HEAD)"
		echo "gitleaks: $(gitleaks version)"
		echo "checkov: $(checkov --version 2>/dev/null || echo -)"
	} >"$BT_WORK/tools.txt"
}

# sample_commits freezes the sampled commits of a target in commits.tsv
# (sha, date, subject; oldest first) so later runs scan exactly the same ones.
sample_commits() {
	local name=$1 url=$2 since=$3 until=$4 count=$5
	local repo="$BT_WORK/repos/$name" manifest="$BT_WORK/reports/$name/commits.tsv"
	if [[ ! -d "$repo" ]]; then
		git clone -q --filter=blob:none --no-checkout "$url" "$repo"
	fi
	[[ -s "$manifest" ]] && return 0
	mkdir -p "$(dirname "$manifest")"
	local until_arg=()
	[[ "$until" != now ]] && until_arg=(--until="$until")
	local all
	mapfile -t all < <(git -C "$repo" rev-list --first-parent --reverse --since="$since" "${until_arg[@]}" HEAD)
	local n=${#all[@]}
	((n > 0)) || { log "$name: no commits in range"; return 1; }
	((count > n)) && count=$n
	local i idx last=-1
	for ((i = 0; i < count; i++)); do
		# Evenly spaced, always including the first and the last commit.
		if ((count == 1)); then idx=$((n - 1)); else idx=$(((i * (n - 1) + (count - 1) / 2) / (count - 1))); fi
		((idx == last)) && continue
		last=$idx
		git -C "$repo" log -1 --format='%H%x09%cs%x09%s' "${all[idx]}"
	done >"$manifest"
}

# run_scanner runs one scanner in the checkout and keeps its report only if it
# is valid JSON; anything else is kept as <scanner>.failed for inspection.
run_scanner() {
	local scanner=$1 out=$2 sast=$3 rc=0
	local dest="$out/$scanner.json" tmp="$out/$scanner.json.tmp" logf="$out/$scanner.log"
	[[ "$scanner" == sbom ]] && dest="$out/sbom.cdx.json"
	[[ -s "$dest" ]] && return 0
	rm -f "$tmp" "$out/$scanner.failed"
	case "$scanner" in
	trivy)
		timeout "$BT_TIMEOUT" trivy fs --scanners vuln,secret,misconfig --skip-db-update --skip-java-db-update \
			--skip-check-update --format json --output "$tmp" --quiet . >"$logf" 2>&1 || rc=$?
		;;
	grype)
		timeout "$BT_TIMEOUT" grype dir:. -o json --file "$tmp" -q >"$logf" 2>&1 || rc=$?
		;;
	osv-scanner)
		# Exit 1 = vulnerabilities found; 128 = no lockfile to scan.
		timeout "$BT_TIMEOUT" osv-scanner scan source -r --format json --output "$tmp" . >"$logf" 2>&1 || rc=$?
		((rc == 1)) && rc=0
		if ((rc == 128)); then echo "no packages" >"$out/$scanner.none"; rm -f "$tmp"; return 0; fi
		;;
	sbom)
		timeout "$BT_TIMEOUT" syft dir:. -o "cyclonedx-json=$tmp" -q >"$logf" 2>&1 || rc=$?
		;;
	semgrep)
		local cfg=() d
		for d in ${sast//,/ }; do
			[[ -d "$BT_WORK/rules/$d" ]] && cfg+=(--config "$BT_WORK/rules/$d")
		done
		((${#cfg[@]})) || { echo "no rules for $sast" >"$out/$scanner.none"; return 0; }
		timeout "$BT_TIMEOUT" opengrep scan "${cfg[@]}" --json --quiet --timeout 30 -j 4 \
			--max-target-bytes 1000000 -o "$tmp" . >"$logf" 2>&1 || rc=$?
		;;
	gitleaks)
		timeout "$BT_TIMEOUT" gitleaks dir . --report-format json --report-path "$tmp" \
			--no-banner --redact --exit-code 0 >"$logf" 2>&1 || rc=$?
		;;
	checkov)
		# Exit 1 = failed checks found.
		timeout "$BT_TIMEOUT" checkov -d . -o json --quiet --compact --skip-download \
			--framework terraform,cloudformation,kubernetes,dockerfile,helm >"$tmp" 2>"$logf" || rc=$?
		((rc == 1)) && rc=0
		;;
	*) log "unknown scanner $scanner"; return 1 ;;
	esac
	if ((rc == 0)) && [[ -s "$tmp" ]] && jq -e . "$tmp" >/dev/null 2>&1; then
		mv "$tmp" "$dest"
	else
		echo "exit $rc" >"$out/$scanner.failed"
		rm -f "$tmp"
		log "  $scanner failed (exit $rc), see $logf"
	fi
}

scan_target() {
	local name=$1 url=$2 since=$3 until=$4 count=$5 scanners=$6 sast=$7
	sample_commits "$name" "$url" "$since" "$until" "$count"
	local repo="$BT_WORK/repos/$name" wt="$BT_WORK/checkout/$name"
	if [[ ! -d "$wt" ]]; then
		mkdir -p "$BT_WORK/checkout"
		git -C "$repo" worktree add -q --detach "$wt" 2>/dev/null ||
			{ git -C "$repo" worktree prune; git -C "$repo" worktree add -q --detach "$wt"; }
	fi
	local i=0 sha date subject
	while IFS=$'\t' read -r sha date subject; do
		i=$((i + 1))
		local out
		out="$BT_WORK/reports/$name/$(printf '%02d' "$i")-${sha:0:12}"
		mkdir -p "$out"
		if [[ -f "$out/.done" ]]; then continue; fi
		log "$name [$i] $date ${sha:0:12} $subject"
		git -C "$wt" checkout -q -f "$sha"
		git -C "$wt" clean -q -ffdx
		jq -n --arg sha "$sha" --arg date "$date" --arg subject "$subject" \
			'{sha: $sha, date: $date, subject: $subject}' >"$out/meta.json"
		local s ok=true
		for s in ${scanners//,/ }; do
			(cd "$wt" && run_scanner "$s" "$out" "$sast") || ok=false
			[[ -f "$out/$s.failed" ]] && ok=false
		done
		$ok && touch "$out/.done"
	done <"$BT_WORK/reports/$name/commits.tsv"
	log "$name: done"
}

prepare_tools
cat "$BT_WORK/tools.txt" >&2

running=0
while IFS=$'\t' read -r name url since until count scanners sast; do
	scan_target "$name" "$url" "$since" "$until" "$count" "$scanners" "$sast" \
		>"$BT_WORK/scan-$name.log" 2>&1 &
	log "started $name (log: $BT_WORK/scan-$name.log)"
	running=$((running + 1))
	if ((running >= BT_JOBS)); then
		wait -n || true
		running=$((running - 1))
	fi
done < <(target_rows)
wait
log "all targets scanned; reports in $BT_WORK/reports"
grep -l . "$BT_WORK"/reports/*/*/*.failed 2>/dev/null | sed 's/^/failed: /' >&2 || true
