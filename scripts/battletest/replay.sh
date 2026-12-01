#!/usr/bin/env bash
# Phase 2 of the battle test: replay the stored reports (scan.sh) into Xila,
# commit by commit in history order, through the `xila` CLI exactly as CI
# would, and snapshot every finding after each commit.
#
#   scripts/battletest/replay.sh [--keep] [target ...]
#
# By default this starts its own instance: the API (built with the embedded UI)
# on BT_API_PORT (18473) against a new database of its own, bt_<run>, in the
# persistent `xila-bt-pg` Postgres container (BT_PG_PORT 55473, data in the
# `xila-bt-pgdata` volume). Earlier runs' databases are never dropped, so every
# run stays browsable: serve.sh <run> brings one back up with the UI. It
# bootstraps an admin, an org, a team and an API token, and stops the API when
# done; --keep leaves it running. Set XILA_URL + XILA_TOKEN to replay into an
# instance you already run instead (snapshots then come from the API).
#
# Output, per run, in $BT_WORK/results/<run>/ (and $BT_WORK/results/latest):
#   <target>/uploads.tsv         one row per upload: step, scanner, scan id, status, summary
#   <target>/NN.findings.json.gz every finding (all statuses, duplicates included) after step NN,
#                                read from the database (the API's offset paging is not used
#                                for this: it can repeat or skip rows that tie on the sort key)
#   <target>/NN.summary.json     GET /projects/{id}/summary after step NN
#   api.log                      the server log of a self-started instance
#   instance.env                 URL, token, admin login, database and keys (serve.sh reads it)
# Then report.sh turns those snapshots into the lifecycle table.
#
# The replay compresses years of history into minutes: lifecycle (new,
# auto-close, reopen, dedup) is exercised faithfully, wall-clock SLA aging is not.
# On a self-started instance the scheduled EPSS/KEV enrichment is triggered after
# every commit (BT_ENRICH=step, the default; BT_ENRICH=off leaves it to the cron).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BT_WORK="${BT_WORK:-$HOME/.cache/xila-battletest}"
BT_PG_PORT="${BT_PG_PORT:-55473}"
BT_API_PORT="${BT_API_PORT:-18473}"
PG_IMAGE="${BT_PG_IMAGE:-docker.io/library/postgres:19-alpine}"
PG_CONTAINER=xila-bt-pg
PG_VOLUME=xila-bt-pgdata
ORDER=(sbom trivy grype osv-scanner semgrep gitleaks checkov)

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "error: $*"; exit 1; }

keep=false
targets=()
for a in "$@"; do
	case "$a" in
	--keep) keep=true ;;
	-h | --help) sed -n '2,26p' "$0"; exit 0 ;;
	*) targets+=("$a") ;;
	esac
done
if ((${#targets[@]} == 0)); then
	mapfile -t targets < <({
		grep -vE $'^(#|name\t|$)' "$HERE/targets.tsv" | cut -f1
		grep -vE $'^(#|project\t|$)' "$HERE/images.tsv" | cut -f1 | sort -u
	})
fi

RUN_ID=$(date +%Y%m%d-%H%M%S)
RUN="$BT_WORK/results/$RUN_ID"
DB_NAME="bt_${RUN_ID//-/_}"
mkdir -p "$RUN" "$BT_WORK/bin"
ln -sfn "$RUN" "$BT_WORK/results/latest"

# The API embeds the UI so a run can be browsed (serve.sh). The SPA is built
# once; BT_BUILD_UI=1 rebuilds it after UI changes.
if [[ ! -f "$ROOT/web/build/index.html" || "${BT_BUILD_UI:-0}" == 1 ]]; then
	log "building the UI"
	(cd "$ROOT/web" && pnpm install --frozen-lockfile >/dev/null && pnpm build >/dev/null)
fi
log "building xila-api and xila"
(cd "$ROOT" && go build -tags embedfrontend -o "$BT_WORK/bin/xila-api" ./cmd/api && go build -o "$BT_WORK/bin/xila" ./cmd/xila)
XILA="$BT_WORK/bin/xila"

api_pid=""
cleanup() {
	if [[ -n "$api_pid" ]] && ! $keep; then
		kill "$api_pid" 2>/dev/null || true
		wait "$api_pid" 2>/dev/null || true
	fi
}
trap cleanup EXIT

start_instance() {
	if ! docker container inspect "$PG_CONTAINER" >/dev/null 2>&1 ||
		[[ "$(docker container inspect -f '{{range .Mounts}}{{.Name}} {{end}}' "$PG_CONTAINER")" != *"$PG_VOLUME"* ]]; then
		# First run, or a container from before databases persisted: (re)create
		# it on the named volume. Removing a volume-less container loses nothing
		# that a later run could reopen.
		log "creating Postgres ($PG_CONTAINER on :$BT_PG_PORT, volume $PG_VOLUME)"
		docker rm -f "$PG_CONTAINER" >/dev/null 2>&1 || true
		docker run -d --name "$PG_CONTAINER" -e POSTGRES_USER=xila -e POSTGRES_PASSWORD=xila \
			-e POSTGRES_DB=xila -p "127.0.0.1:$BT_PG_PORT:5432" -v "$PG_VOLUME:/var/lib/postgresql" "$PG_IMAGE" \
			-c max_connections=200 -c shared_buffers=512MB >/dev/null
		sleep 3 # the entrypoint restarts the server once after init
	fi
	docker start "$PG_CONTAINER" >/dev/null
	local i
	for i in $(seq 60); do
		docker exec "$PG_CONTAINER" pg_isready -U xila -d xila >/dev/null 2>&1 && break
		sleep 1
	done
	log "creating database $DB_NAME"
	docker exec "$PG_CONTAINER" psql -U xila -d xila -qc "CREATE DATABASE $DB_NAME" >/dev/null
	JWT_SECRET="battletest-$(openssl rand -hex 16)"
	INTEGRATION_SECRET_KEY="$(openssl rand -base64 32)"

	log "starting xila-api on :$BT_API_PORT (log: $RUN/api.log)"
	APP_ENV=development HTTP_HOST=127.0.0.1 HTTP_PORT="$BT_API_PORT" \
		PUBLIC_URL="http://127.0.0.1:$BT_API_PORT" \
		DB_HOST=127.0.0.1 DB_PORT="$BT_PG_PORT" DB_USER=xila DB_PASSWORD=xila DB_NAME="$DB_NAME" DB_SSLMODE=disable \
		JWT_SECRET="$JWT_SECRET" INTEGRATION_SECRET_KEY="$INTEGRATION_SECRET_KEY" \
		OTEL_ENABLED=false METRICS_ENABLED=false LOG_LEVEL="${BT_LOG_LEVEL:-info}" \
		"$BT_WORK/bin/xila-api" >"$RUN/api.log" 2>&1 &
	api_pid=$!
	echo "$api_pid" >"$RUN/api.pid"
	for i in $(seq 120); do
		curl -fsS "http://127.0.0.1:$BT_API_PORT/health" >/dev/null 2>&1 && return 0
		kill -0 "$api_pid" 2>/dev/null || die "xila-api exited; see $RUN/api.log"
		sleep 1
	done
	die "xila-api did not become healthy"
}

# api METHOD PATH [JSON] calls the API with the bootstrap session.
api() {
	local m=$1 p=$2 body=${3:-}
	curl -fsS -X "$m" "$XILA_URL/api/v1$p" -H "Authorization: Bearer $SESSION" \
		${body:+-H 'Content-Type: application/json' --data "$body"}
}

bootstrap() {
	local email=battletest@xila.local password
	password="bt-$(openssl rand -hex 12)"
	local cred
	cred=$(jq -nc --arg e "$email" --arg p "$password" '{email: $e, password: $p}')
	curl -fsS -X POST "$XILA_URL/api/v1/auth/register" -H 'Content-Type: application/json' --data "$cred" >/dev/null
	SESSION=$(curl -fsS -X POST "$XILA_URL/api/v1/auth/login" -H 'Content-Type: application/json' --data "$cred" | jq -r .token)
	local org
	org=$(api POST /orgs '{"slug":"battletest","name":"Battle test"}' | jq -r .id)
	api POST "/orgs/$org/teams" '{"slug":"battletest","name":"Battle test"}' >/dev/null
	XILA_TOKEN=$(api POST /tokens '{"name":"battletest"}' | jq -r .secret)
	{
		printf 'XILA_URL=%s\nXILA_TOKEN=%s\nEMAIL=%s\nPASSWORD=%s\n' "$XILA_URL" "$XILA_TOKEN" "$email" "$password"
		printf 'DB_NAME=%s\nDB_PORT=%s\n' "$DB_NAME" "$BT_PG_PORT"
		printf "JWT_SECRET='%s'\nINTEGRATION_SECRET_KEY='%s'\n" "$JWT_SECRET" "$INTEGRATION_SECRET_KEY"
	} >"$RUN/instance.env"
	chmod 600 "$RUN/instance.env"
	log "admin $email (credentials in $RUN/instance.env)"
}

# tapi calls the API with the CI token (works for an external instance too).
tapi() { curl -fsS "$XILA_URL/api/v1$1" -H "Authorization: Bearer $XILA_TOKEN"; }

# snapshot writes every finding of the project (all statuses, all versions,
# duplicates included) after a step, plus the project summary.
snapshot() {
	local project=$1 out=$2 offset=0 page
	if [[ -n "${SESSION:-}" ]]; then
		docker exec "$PG_CONTAINER" psql -U xila -d "$DB_NAME" -Atc \
			"SELECT coalesce(json_agg(to_jsonb(f) - 'search' - 'description' ORDER BY f.id), '[]') FROM findings f WHERE project_id = '$project'" |
			gzip >"$out.findings.json.gz"
		tapi "/projects/$project/summary" >"$out.summary.json" || true
		return 0
	fi
	: >"$out.findings.ndjson"
	while :; do
		page=$(tapi "/findings?project_id=$project&include_duplicates=true&all_versions=true&limit=200&offset=$offset")
		jq -c '.findings[]' <<<"$page" >>"$out.findings.ndjson"
		[[ "$(jq -r .pagination.has_more <<<"$page")" == true ]] || break
		offset=$((offset + 200))
	done
	jq -s 'unique_by(.id)' "$out.findings.ndjson" | gzip >"$out.findings.json.gz"
	rm -f "$out.findings.ndjson"
	tapi "/projects/$project/summary" >"$out.summary.json" || true
}

replay_target() {
	local name=$1 dir="$BT_WORK/reports/$1" out="$RUN/$1"
	[[ -d "$dir" ]] || { log "$name: no reports (run scan.sh first)"; return 0; }
	mkdir -p "$out"
	printf 'step\tsha\tdate\tscanner\tscan_id\tstatus\tunchanged_of\tseconds\tsummary\n' >"$out/uploads.tsv"
	local project="" step=0 c
	for c in "$dir"/[0-9][0-9]-*/; do
		c=${c%/}
		[[ -f "$c/meta.json" ]] || continue
		step=$((step + 1))
		local sha date asset tag
		sha=$(jq -r .sha "$c/meta.json")
		date=$(jq -r .date "$c/meta.json")
		# Image steps (scan-images.sh) name the image and its tag.
		asset=$(jq -r '.asset // ""' "$c/meta.json")
		tag=$(jq -r '.tag // ""' "$c/meta.json")
		log "$name [$step] $date ${asset:+$asset:$tag }${sha:0:12}"
		local s
		for s in "${ORDER[@]}"; do
			local f="$c/$s.json" args=() started res id status unchanged summary rc=0
			if [[ "$s" == sbom && -n "$asset" ]]; then
				f="$c/sbom.cdx.json"
				args=(--sbom --artifact "$asset" --artifact-version "$tag")
			elif [[ -n "$asset" ]]; then
				# Each image is its own asset: one image's scan never closes
				# another's findings, and every tag of it is one asset.
				args=(--scanner "$s" --asset "$asset" --source-root "")
			elif [[ "$s" == sbom ]]; then
				f="$c/sbom.cdx.json"
				args=(--sbom --artifact "$name" --artifact-version "${sha:0:12}")
			else
				# The scanners ran in the worktree (scan.sh); naming it lets
				# Xila store paths relative to it, as `xila upload` does in CI.
				args=(--scanner "$s" --commit "$sha" --source-root "$BT_WORK/checkout/$name")
			fi
			[[ -s "$f" ]] || continue
			started=$(date +%s.%N)
			res=$("$XILA" upload --project-name "$name" --team battletest --create --branch main \
				--wait --timeout 30m "${args[@]}" "$f" 2>&1) || rc=$?
			local secs
			secs=$(echo "$(date +%s.%N) - $started" | bc)
			if ((rc != 0)); then
				log "  $s upload failed: $(tail -1 <<<"$res")"
				printf '%s\t%s\t%s\t%s\t\tupload_failed\t\t%.1f\t%s\n' "$step" "$sha" "$date" "$s" "$secs" \
					"$(tail -1 <<<"$res" | tr '\t\n' '  ')" >>"$out/uploads.tsv"
				continue
			fi
			[[ -z "$project" ]] && project=$(grep -oE 'project [0-9a-f-]{36}' <<<"$res" | head -1 | cut -d' ' -f2)
			id=$(grep -oE '(scan|sbom) [0-9a-f-]{36}' <<<"$res" | head -1 | cut -d' ' -f2)
			status="" unchanged="" summary="{}"
			if [[ "$s" != sbom && -n "$id" ]]; then
				local scan
				scan=$(tapi "/scans/$id")
				status=$(jq -r .status <<<"$scan")
				unchanged=$(jq -r '.unchanged_of // ""' <<<"$scan")
				summary=$(jq -c '.summary // {}' <<<"$scan")
				[[ "$status" == failed ]] && log "  $s scan failed: $(jq -r .error <<<"$scan")"
			else
				status=sbom
			fi
			printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%.1f\t%s\n' "$step" "$sha" "$date" "$s" "$id" "$status" \
				"$unchanged" "$secs" "$summary" >>"$out/uploads.tsv"
		done
		# A real deployment spanning this much history would have run the
		# scheduled EPSS/KEV enrichment (ENRICH_INTERVAL) between commits; the
		# replay compresses time, so it runs it after every commit instead.
		if [[ -n "${SESSION:-}" && "${BT_ENRICH:-step}" == step ]]; then
			api POST /enrich >/dev/null || log "  enrichment failed"
		fi
		[[ -n "$project" ]] && snapshot "$project" "$out/$(printf '%02d' "$step")"
	done
	echo "$project" >"$out/project_id"
}

if [[ -n "${XILA_URL:-}" && -n "${XILA_TOKEN:-}" ]]; then
	log "replaying into $XILA_URL"
else
	XILA_URL="http://127.0.0.1:$BT_API_PORT"
	start_instance
	bootstrap
fi
export XILA_URL XILA_TOKEN

for t in "${targets[@]}"; do
	replay_target "$t"
done

"$HERE/report.sh" "$RUN" | tee "$RUN/report.md"
log "results: $RUN"
[[ -n "${SESSION:-}" ]] && log "browse it any time: $HERE/serve.sh $RUN_ID"
if $keep && [[ -n "$api_pid" ]]; then
	log "API still running at $XILA_URL (pid $api_pid); credentials in $RUN/instance.env"
fi
