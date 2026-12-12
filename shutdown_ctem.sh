#!/usr/bin/env bash
# Stop open-ctem cleanly, for example before rebooting the server. Author: Tim Rice <tim.j.rice@hackrange.com>
#
#   sudo ./shutdown_ctem.sh            pause the scheduler, wait up to 15 minutes for running syncs and jobs, then stop
#   sudo ./shutdown_ctem.sh --wait N   wait at most N minutes, then stop anyway (cut-off jobs run again on schedule)
#   sudo ./shutdown_ctem.sh --now      don't wait
#
# The web front door goes first, the database last with time to write everything to disk. open-ctem then stays
# off, even across a reboot, until you run startup_ctem.sh.
set -euo pipefail

INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/installer/common.sh
source "${INSTALL_DIR}/scripts/installer/common.sh"
# shellcheck source=scripts/installer/ops.sh
source "${INSTALL_DIR}/scripts/installer/ops.sh"

WAIT_MIN=15
while [[ $# -gt 0 ]]; do
  case "$1" in
    --now) WAIT_MIN=0; shift ;;
    --wait) [[ "${2:-}" =~ ^[0-9]{1,4}$ ]] || die "--wait needs a number of minutes"; WAIT_MIN="$2"; shift 2 ;;
    -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "Unknown option: $1 (try --help)" ;;
  esac
done
[[ $EUID -eq 0 ]] || die "Run as root: sudo ./shutdown_ctem.sh"
cd "$INSTALL_DIR"
[[ -f "$ENV_FILE" ]] || die "No open-ctem install at ${INSTALL_DIR}."

say "Stopping open-ctem"
if [[ -z "$(_compose ps -q --status running 2>/dev/null)" ]]; then ok "Already stopped."; exit 0; fi

if [[ $WAIT_MIN -gt 0 ]]; then
  if ! wait_idle "$WAIT_MIN"; then
    warn "Still busy after ${WAIT_MIN} minutes (${IDLE_BUSY}). Stopping anyway: those jobs run again on schedule."
  fi
else
  if running beat; then _compose stop beat >/dev/null 2>&1 || true; fi
  warn "Not waiting: anything running is cut off and runs again on schedule."
fi

say "Stopping the web front door and the app..."
_compose stop -t 30 nginx app
say "Stopping the workers and the scheduler..."
_compose stop -t 60 worker-interactive worker beat
say "Stopping the database and Redis (the database gets up to 3 minutes to finish writing)..."
_compose stop -t 180 db redis
_compose stop -t 60 >/dev/null 2>&1 || true   # anything else in the stack, such as a local override's services

ok "open-ctem is stopped."
stack_status
hint "Start it again (also after a reboot):  sudo ${INSTALL_DIR}/startup_ctem.sh"
