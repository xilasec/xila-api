#!/usr/bin/env bash
# Summarizes a replay (replay.sh) as Markdown: per target and commit, what the
# scanners reported, what Xila kept open after dedup, and what changed since
# the previous commit (new, auto-closed, reopened). Also lists the findings that
# flapped (open, closed, open again), which are the first place to look for a
# lifecycle bug, and the uploads that failed or were skipped as unchanged.
#
#   scripts/battletest/report.sh [run-dir]   (default: $BT_WORK/results/latest)
set -euo pipefail

BT_WORK="${BT_WORK:-$HOME/.cache/xila-battletest}"
RUN="${1:-$BT_WORK/results/latest}"
[[ -d "$RUN" ]] || { echo "no run at $RUN" >&2; exit 1; }

echo "# Battle-test replay $(basename "$(readlink -f "$RUN")")"
echo
for t in "$RUN"/*/; do
	t=${t%/}
	[[ -f "$t/uploads.tsv" ]] || continue
	name=$(basename "$t")
	echo "## $name"
	echo

	# One compact line per step: [step, [[id, status, is_duplicate, scanner], ...]].
	steps=$(for f in "$t"/[0-9][0-9].findings.json.gz; do
		[[ -e "$f" ]] || continue
		n=$(basename "$f" .findings.json.gz)
		gunzip -c "$f" | jq -c --arg n "$n" '[($n|tonumber), [.[] | [.id, .status, (.duplicate_of != null), .scanner]]]'
	done | jq -sc .)

	raw=$(awk -F'\t' 'NR>1 && $4!="sbom" {
		x=$9; while (match(x, /:[0-9]+/)) { raw[$1]+=substr(x, RSTART+1, RLENGTH-1); x=substr(x, RSTART+RLENGTH) }
	} END { printf "{"; s=""; for (k in raw) { printf "%s\"%s\":%d", s, k, raw[k]; s="," } printf "}" }' "$t/uploads.tsv")

	echo '| step | date | uploads | reported | rows | open (deduped) | open incl. dups | new | auto-closed | reopened | open by scanner |'
	echo '|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|'
	jq -r --argjson raw "$raw" --rawfile up "$t/uploads.tsv" '
		def live: .[1] == "open" or .[1] == "confirmed";
		($up | split("\n") | .[1:] | map(select(length > 0) | split("\t"))) as $rows
		| . as $steps
		| range(0; length) as $i
		| $steps[$i] as [$n, $fs]
		| (if $i > 0 then ($steps[$i-1][1] | map({key: .[0], value: .}) | from_entries) else {} end) as $prev
		| ($rows | map(select(.[0] == ($n|tostring)))) as $ups
		| [
			$n,
			($ups[0][2] // ""),
			($ups | length),
			($raw[$n|tostring] // 0),
			($fs | length),
			($fs | map(select(live and (.[2] | not))) | length),
			($fs | map(select(live)) | length),
			($fs | map(select($prev[.[0]] == null)) | length),
			($fs | map(select(.[1] == "remediated" and ($prev[.[0]] // [null, ""] | live))) | length),
			($fs | map(select(live and ($prev[.[0]] // [null, ""])[1] == "remediated")) | length),
			($fs | map(select(live and (.[2] | not))) | group_by(.[3]) | map("\(.[0][3]) \(length)") | join(", "))
		  ]
		| "| " + (map(tostring) | join(" | ")) + " |"
	' <<<"$steps"
	echo

	# Findings whose status history goes live -> remediated -> live.
	flaps=$(jq -r '
		def live: . == "open" or . == "confirmed";
		[ .[] | .[0] as $n | .[1][] | {id: .[0], n: $n, s: .[1]} ]
		| group_by(.id)
		| map(select(
			(map(.s) | [foreach .[] as $s ({seen: 0}; .seen = (
				if .seen == 0 and ($s | live) then 1
				elif .seen == 1 and $s == "remediated" then 2
				elif .seen == 2 and ($s | live) then 3
				else .seen end)) | .seen] | max) == 3
		  ) | "\(.[0].id) " + (map("\(.n):\(.s)") | join(" ")))
		| .[]
	' <<<"$steps")
	if [[ -n "$flaps" ]]; then
		echo "Flapping findings (open, closed, open again): $(wc -l <<<"$flaps")"
		echo
		echo '```'
		head -20 <<<"$flaps"
		echo '```'
		echo
	fi

	# Signal coverage on the final backlog: what priority and dedup had to work with.
	last=$(ls "$t"/[0-9][0-9].findings.json.gz 2>/dev/null | tail -1)
	if [[ -n "$last" ]]; then
		gunzip -c "$last" | jq -r '
			[.[] | select((.status == "open" or .status == "confirmed") and .duplicate_of == null)] as $l
			| ($l | map(select(.package_name != ""))) as $dep
			| ($l | map(select((.cve | length) > 0))) as $cve
			| "Final backlog: \($l | length) open primaries. "
			  + "EPSS on \($cve | map(select(.epss != null)) | length)/\($cve | length) CVE findings, KEV \($l | map(select(.kev)) | length). "
			  + "Reachability known on \($dep | map(select(.dep_direct != null)) | length)/\($dep | length) dependency findings. "
			  + "No dedup key: \($l | map(select(.correlation_key == null)) | length).",
			"",
			"Top 10 by priority:",
			"",
			"| priority | severity | KEV | EPSS | direct | scanner | rule | package / file |",
			"|---:|---|---|---:|---|---|---|---|",
			($l | sort_by(-.priority) | .[:10][]
			 | "| \(.priority * 100 | round / 100) | \(.severity) | \(if .kev then "yes" else "" end) | \(.epss // "" | tostring | .[:6]) | \(.dep_direct // "" | tostring) | \(.scanner) | \(.rule_id | .[:40]) | \(if .package_name != "" then "\(.package_name)@\(.package_version)" else (.file_path | split("/") | .[-2:] | join("/")) end) |")'
		echo
	fi

	problems=$(awk -F'\t' 'NR>1 && ($6=="upload_failed" || $6=="failed") { print "- step " $1 " " $4 ": " $6 " " $9 }' "$t/uploads.tsv")
	[[ -n "$problems" ]] && { echo "Failed uploads:"; echo; echo "$problems"; echo; }
	skipped=$(awk -F'\t' 'NR>1 && $7!="" { n++ } END { print n+0 }' "$t/uploads.tsv")
	slow=$(awk -F'\t' 'NR>1 { if ($8+0 > m) { m=$8+0; w="step " $1 " " $4 } } END { printf "%.1fs (%s)", m, w }' "$t/uploads.tsv")
	echo "Uploads skipped as unchanged: $skipped. Slowest upload: $slow."
	echo
done
