#!/usr/bin/env bash
# Start open-ctem and check that it came up. Author: Tim Rice <tim.j.rice@hackrange.com>
#
#   sudo ./startup_ctem.sh             start every service, wait until all are healthy, then show their state
#   sudo ./startup_ctem.sh --status    only show the state of every service (changes nothing)
#
# Starts from the images already on this server (nothing is pulled or built; that's upgrade_ctem.sh). A service whose
# image or settings changed since it last ran is recreated, so every service runs the same version.
set -euo pipefail

INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/installer/common.sh
source "${INSTALL_DIR}/scripts/installer/common.sh"
# shellcheck source=scripts/installer/ops.sh
source "${INSTALL_DIR}/scripts/installer/ops.sh"

STATUS=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --status) STATUS=1; shift ;;
    -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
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

say "Starting open-ctem"
_compose up -d --no-build
rc=0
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
