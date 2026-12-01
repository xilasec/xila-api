#!/usr/bin/env bash
# Phase 1 for container images: scan each image version in images.tsv with
# trivy, grype and syft (SBOM), straight from the registry (no pull, no
# daemon), storing the reports where replay.sh reads them:
#   $BT_WORK/reports/<project>/NN-<image>-<tag>/{trivy,grype}.json, sbom.cdx.json, meta.json
# meta.json carries the image (asset) and tag, so replay.sh uploads each scan
# with --asset <image> and each SBOM with --artifact <image> --artifact-version <tag>.
#
#   scripts/battletest/scan-images.sh
#
# Resumable, and scanner databases stay frozen like scan.sh (--update-dbs there).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BT_WORK="${BT_WORK:-$HOME/.cache/xila-battletest}"
BT_TIMEOUT="${BT_TIMEOUT:-15m}"
export GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

# Not from the repo: grype would read Xila's own .grype.yaml (fail-on, ignores).
mkdir -p "$BT_WORK" && cd "$BT_WORK"

declare -A step
while IFS=$'\t' read -r project image tag; do
	step[$project]=$((${step[$project]:-0} + 1))
	ref="$image:$tag"
	out="$BT_WORK/reports/$project/$(printf '%02d' "${step[$project]}")-$(basename "$image")-$tag"
	mkdir -p "$out"
	[[ -f "$out/.done" ]] && continue
	log "$project [${step[$project]}] $ref"
	digest=$(syft registry:"$ref" -o json -q </dev/null 2>/dev/null | jq -r '.source.metadata.manifestDigest // .source.metadata.repoDigests[0] // ""') || digest=""
	jq -n --arg sha "${digest:-$tag}" --arg date "$(date -u +%F)" --arg subject "$ref" --arg asset "$image" --arg tag "$tag" \
		'{sha: $sha, date: $date, subject: $subject, asset: $asset, tag: $tag}' >"$out/meta.json"
	ok=true
	run() { # run <dest> <cmd...>: keep the report only if it is valid JSON
		local dest=$1; shift
		[[ -s "$out/$dest" ]] && return 0
		# </dev/null: grype reads an SBOM from a piped stdin, which here is images.tsv.
		if timeout "$BT_TIMEOUT" "$@" </dev/null >"$out/$dest.tmp" 2>"$out/$dest.log" && jq -e . "$out/$dest.tmp" >/dev/null 2>&1; then
			mv "$out/$dest.tmp" "$out/$dest"
		else
			rm -f "$out/$dest.tmp"; ok=false; log "  $dest failed, see $out/$dest.log"
		fi
	}
	run trivy.json trivy image --image-src remote --skip-db-update --skip-java-db-update --scanners vuln \
		--format json --quiet "$ref"
	run grype.json grype registry:"$ref" -o json -q
	run sbom.cdx.json syft registry:"$ref" -o cyclonedx-json -q
	$ok && touch "$out/.done"
done < <(grep -vE $'^(#|project\t|$)' "$HERE/images.tsv")
log "images scanned; reports in $BT_WORK/reports"
