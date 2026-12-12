# shellcheck shell=bash
# Shared by shutdown_ctem.sh, startup_ctem.sh and upgrade_ctem.sh: is the worker idle, pause the scheduler, and the
# state of every container. Needs common.sh first (say, ok, warn, _compose). Author: Tim Rice <tim.j.rice@hackrange.com>

CELERY_APP=api.core.tasks.celery_app
BEAT_PAUSED=0
IDLE_BUSY=""

running() { _compose ps --status running --services 2>/dev/null | grep -qx "$1"; }

# Integration syncs hold a sync_lock:* key in Redis while they run. Asked through the worker's own settings, so the
# Redis password never shows up on a command line. Prints "?" when no worker can answer.
running_syncs() {
  local svc
  for svc in worker worker-interactive; do
    running "$svc" || continue
    _compose exec -T "$svc" python -c 'import redis
from api.core.config import get_settings
r = redis.from_url(get_settings().redis_url)
print(sum(1 for _ in r.scan_iter("sync_lock:*")))' </dev/null 2>/dev/null | tail -n1 && return 0
  done
  echo "?"
}

# The short name of every job a worker is running, one per line; "?" when the workers don't answer
active_tasks() {
  local out
  out=$(_compose exec -T worker celery -A "$CELERY_APP" inspect active --json --timeout 10 </dev/null 2>/dev/null) || { echo "?"; return 0; }
  printf '%s' "$out" | python3 -I -c 'import json, sys
lines = sys.stdin.read().strip().splitlines()
try:
    d = json.loads(lines[-1])
except Exception:
    print("?"); raise SystemExit
for tasks in d.values():
    for t in tasks:
        print(str(t.get("name", "?")).rsplit(".", 1)[-1])'
}

# Pause the scheduler so nothing new starts, then wait up to $1 minutes for running syncs and jobs to finish.
# 0 when idle; 1 on timeout, with what is still running in IDLE_BUSY. The scheduler stays paused: see resume_beat.
wait_idle() {
  local mins=$1 deadline syncs tasks left
  if running beat; then
    say "Pausing the scheduler so no new jobs start..."
    _compose stop beat >/dev/null 2>&1 && BEAT_PAUSED=1
  fi
  if ! running worker; then ok "The worker isn't running."; return 0; fi
  deadline=$(( $(date +%s) + mins * 60 ))
  while :; do
    syncs=$(running_syncs)
    tasks=$(active_tasks | sort | uniq -c | awk '{printf "%s%s%s", (NR>1 ? ", " : ""), $2, ($1>1 ? " x" $1 : "")}')
    if [[ "$syncs" == 0 && -z "$tasks" ]]; then ok "The worker is idle: no syncs or jobs running."; return 0; fi
    [[ "$syncs" == "?" ]] && syncs="unknown"
    [[ "$tasks" == "?" ]] && tasks="the worker didn't answer"
    IDLE_BUSY="syncs: ${syncs}; jobs: ${tasks:-none}"
    left=$(( deadline - $(date +%s) ))
    (( left > 0 )) || return 1
    say "Waiting for the worker (${IDLE_BUSY}), $(( (left + 59) / 60 )) min left..."
    sleep 20
  done
}

resume_beat() {
  [[ $BEAT_PAUSED -eq 1 ]] || return 0
  running beat || { _compose start beat >/dev/null 2>&1 && ok "Scheduler resumed."; }
  BEAT_PAUSED=0
}

# One line per service: state, health and the version its code reports
stack_status() {
  local svc id state ver
  for svc in $(_compose config --services 2>/dev/null); do
    id=$(_compose ps -aq "$svc" 2>/dev/null | head -n1)
    if [[ -z "$id" ]]; then printf '     %-20s %s\n' "$svc" "not created"; continue; fi
    state=$(docker inspect -f '{{.State.Status}}{{if .State.Health}} ({{.State.Health.Status}}){{end}}' "$id" 2>/dev/null || true)
    ver=""
    [[ "$state" == running* ]] && ver=$(docker exec "$id" sh -c 'grep -o "app_version: str = \"[^\"]*\"" /app/api/core/config.py 2>/dev/null' 2>/dev/null | cut -d'"' -f2 || true)
    printf '     %-20s %-22s %s\n' "$svc" "$state" "$ver"
  done
}

# Services not yet running, or running but not yet healthy
stack_unready() {
  local svc id state
  for svc in $(_compose config --services 2>/dev/null); do
    id=$(_compose ps -q "$svc" 2>/dev/null | head -n1)
    [[ -n "$id" ]] || { echo "$svc"; continue; }
    state=$(docker inspect -f '{{.State.Status}}{{if .State.Health}}/{{.State.Health.Status}}{{end}}' "$id" 2>/dev/null || true)
    [[ "$state" == running || "$state" == running/healthy ]] || echo "$svc"
  done
}

wait_stack() {
  local secs=${1:-300} i bad=""
  say "Waiting for every service to be up and healthy (up to $(( secs / 60 )) minutes)..."
  for (( i = 0; i < secs; i += 5 )); do
    bad=$(stack_unready | tr '\n' ' ')
    [[ -z "${bad// /}" ]] && { ok "All services are up."; return 0; }
    sleep 5
  done
  warn "Not ready after $(( secs / 60 )) minutes: ${bad}"
  return 1
}

# Host-side helpers this install set up (systemd units named ctem-*) that have failed
failed_units() {
  command -v systemctl >/dev/null || return 0
  systemctl list-units --all --plain --no-legend --state=failed 'ctem-*' 2>/dev/null | awk '{print $1}'
}

# Running services whose container is older than what compose would start now: a rebuilt image or changed settings
stale_services() {
  local hashes svc want id have hhash img iid now_id
  hashes=$(_compose config --hash '*' 2>/dev/null) || return 0
  while read -r svc want; do
    [[ -n "$svc" ]] || continue
    id=$(_compose ps -q --status running "$svc" 2>/dev/null | head -n1)
    [[ -n "$id" ]] || continue
    have=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.config-hash"}} {{.Config.Image}} {{.Image}}' "$id" 2>/dev/null) || continue
    read -r hhash img iid <<< "$have"
    now_id=$(docker image inspect -f '{{.Id}}' "$img" 2>/dev/null || true)
    if [[ "$hhash" != "$want" || ( -n "$now_id" && "$now_id" != "$iid" ) ]]; then echo "$svc"; fi
  done <<< "$hashes"
}
