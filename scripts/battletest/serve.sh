#!/usr/bin/env bash
# Serves a finished battle-test replay (UI + API) so you can browse what Xila
# looks like after years of real history. Every replay keeps its own database
# in the persistent `xila-bt-pg` container, so any past run can be reopened.
#
#   scripts/battletest/serve.sh [run]      start (default: the latest run)
#   scripts/battletest/serve.sh --stop     stop the API this script started
#   scripts/battletest/serve.sh --list     list runs and their databases
#
# The run is a directory name under $BT_WORK/results (e.g. 20261130-223504).
# Sign in with the EMAIL / PASSWORD printed here (from the run's instance.env).
set -euo pipefail

BT_WORK="${BT_WORK:-$HOME/.cache/xila-battletest}"
BT_API_PORT="${BT_API_PORT:-18473}"
PG_CONTAINER=xila-bt-pg
PIDFILE="$BT_WORK/serve.pid"

stop() {
	if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
		local pid
		pid=$(cat "$PIDFILE")
		kill "$pid"
		for _ in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done
		echo "stopped API (pid $pid)"
	fi
	rm -f "$PIDFILE"
}

case "${1:-}" in
--stop) stop; exit 0 ;;
--list)
	for d in "$BT_WORK"/results/*/; do
		[[ -f "$d/instance.env" ]] || continue
		printf '%s\t%s\t%s\n' "$(basename "$d")" "$(grep -E '^DB_NAME=' "$d/instance.env" | cut -d= -f2)" \
			"$(ls -d "$d"*/ 2>/dev/null | xargs -n1 basename 2>/dev/null | tr '\n' ' ')"
	done
	exit 0
	;;
-h | --help) sed -n '2,11p' "$0"; exit 0 ;;
esac

RUN="$BT_WORK/results/${1:-latest}"
[[ -f "$RUN/instance.env" ]] || { echo "no instance.env in $RUN" >&2; exit 1; }
# shellcheck disable=SC1091
source "$RUN/instance.env"
[[ -n "${DB_NAME:-}" ]] || { echo "$RUN predates persistent databases; replay it again" >&2; exit 1; }
[[ -x "$BT_WORK/bin/xila-api" ]] || { echo "no $BT_WORK/bin/xila-api; run replay.sh first" >&2; exit 1; }

docker start "$PG_CONTAINER" >/dev/null
for _ in $(seq 60); do
	docker exec "$PG_CONTAINER" pg_isready -U xila -d "$DB_NAME" >/dev/null 2>&1 && break
	sleep 1
done
stop
# Its own copy: a replay rebuilds bin/xila-api, which it can't while running.
cp "$BT_WORK/bin/xila-api" "$BT_WORK/bin/xila-api.serve"

APP_ENV=development HTTP_HOST=127.0.0.1 HTTP_PORT="$BT_API_PORT" \
	PUBLIC_URL="http://127.0.0.1:$BT_API_PORT" \
	DB_HOST=127.0.0.1 DB_PORT="$DB_PORT" DB_USER=xila DB_PASSWORD=xila DB_NAME="$DB_NAME" DB_SSLMODE=disable \
	JWT_SECRET="$JWT_SECRET" INTEGRATION_SECRET_KEY="$INTEGRATION_SECRET_KEY" \
	OTEL_ENABLED=false METRICS_ENABLED=false \
	nohup "$BT_WORK/bin/xila-api.serve" >"$BT_WORK/serve.log" 2>&1 &
echo $! >"$PIDFILE"
for _ in $(seq 60); do
	curl -fsS "http://127.0.0.1:$BT_API_PORT/health" >/dev/null 2>&1 && break
	sleep 1
done
curl -fsS "http://127.0.0.1:$BT_API_PORT/health" >/dev/null || { echo "API did not start; see $BT_WORK/serve.log" >&2; exit 1; }
# The run's instance.env names the port the replay used; this one names the
# instance that is serving now (source it before `xila upload` against it).
umask 077
printf 'XILA_URL=%s\nXILA_TOKEN=%s\n' "http://127.0.0.1:$BT_API_PORT" "$XILA_TOKEN" >"$BT_WORK/serve.env"

cat <<EOF
Xila is serving run $(basename "$(readlink -f "$RUN")") at http://127.0.0.1:$BT_API_PORT
  sign in:  $EMAIL / $PASSWORD
  report:   $RUN/report.md
  client:   set -a; source $BT_WORK/serve.env; set +a   (XILA_URL / XILA_TOKEN for xila upload)
  log:      $BT_WORK/serve.log      stop: $0 --stop
EOF
