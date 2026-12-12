#!/usr/bin/env bash
# Start open-ctem and check that it came up. Author: Tim Rice <tim.j.rice@hackrange.com>
#
#   sudo ./startup_ctem.sh             start every service, wait until all are healthy, then show their state
#   sudo ./startup_ctem.sh --status    only show the state of every service (changes nothing)
#   sudo ./startup_ctem.sh --wait N    already running: wait at most N minutes (default 15) for an idle worker
#   sudo ./startup_ctem.sh --now       already running: switch services to a newer image without waiting
#
# Starts from the images already on this server (nothing is pulled or built; that's upgrade_ctem.sh). When open-ctem
# is already running, only what is down is started; a running service on an older image or settings is switched
# only once the worker is idle, with the scheduler paused, and left alone if the worker is still busy.
set -euo pipefail

INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/installer/common.sh
source "${INSTALL_DIR}/scripts/installer/common.sh"
# shellcheck source=scripts/installer/ops.sh
source "${INSTALL_DIR}/scripts/installer/ops.sh"

STATUS=0 WAIT_MIN=15
while [[ $# -gt 0 ]]; do
  case "$1" in
    --status) STATUS=1; shift ;;
    --now) WAIT_MIN=0; shift ;;
    --wait) [[ "${2:-}" =~ ^[0-9]{1,4}$ ]] || die "--wait needs a number of minutes"; WAIT_MIN="$2"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "Unknown option: $1 (try --help)" ;;
  esac
done
[[ $EUID -eq 0 ]] || die "Run as root: sudo ./startup_ctem.sh"
cd "$INSTALL_DIR"
[[ -f "$ENV_FILE" ]] || die "No open-ctem install at ${INSTALL_DIR}. Run install.sh for a fresh install."
if ! docker info >/dev/null 2>&1; then die "Docker isn't running. Start it: systemctl start docker"; fi

report() {
  stack_status
  local units vers
  units=$(failed_units)
  [[ -z "$units" ]] || warn "Failed host services: $(echo "$units" | tr '\n' ' ')(see: systemctl status NAME)"
  vers=$(stack_status | awk 'NF >= 3 && $NF ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ {print $NF}' | sort -u | wc -l)
  [[ "$vers" -le 1 ]] || warn "Services run different versions. Recreate them: sudo ${INSTALL_DIR}/startup_ctem.sh"
}

if [[ $STATUS -eq 1 ]]; then say "open-ctem status"; report; exit 0; fi

rc=0
if [[ -z "$(_compose ps -q --status running 2>/dev/null)" ]]; then
  say "Starting open-ctem"
  _compose up -d --no-build
else
  say "open-ctem is already running: starting only what is down"
  _compose up -d --no-build --no-recreate
  stale=$(stale_services | tr '\n' ' ')
  if [[ -n "${stale// /}" ]]; then
    say "On an older image or settings: ${stale}"
    trap resume_beat EXIT
    if [[ $WAIT_MIN -eq 0 ]] || wait_idle "$WAIT_MIN"; then
      say "Switching them to the current image and settings..."
      # shellcheck disable=SC2086  # one word per service name
      _compose up -d --no-build --no-deps --force-recreate $stale
    else
      warn "The worker is still busy after ${WAIT_MIN} minutes (${IDLE_BUSY}); left as they are. Re-run later, or use --now."
    fi
  fi
fi
wait_stack 300 || rc=1
if [[ $rc -eq 0 ]] && ! wait_healthy 120; then rc=1; warn "The app doesn't answer https://localhost:$(env_port)/health yet."; fi
report
if [[ $rc -eq 0 ]]; then
  ok "open-ctem is running."
  hint "A sync that a shutdown cut off is marked interrupted within 15 minutes and runs again on schedule."
else
  hint "Logs:  docker compose -f ${COMPOSE_FILE} --env-file ${ENV_FILE} logs --tail 50 SERVICE"
  exit 1
fi
