#!/usr/bin/env bash
# open-ctem upgrade: fetch the latest code and redeploy a running install. Author: Tim Rice <tim.j.rice@hackrange.com>
#
#   sudo ./upgrade_ctem.sh            show what's new, wait for the worker to finish, then back up, pull, rebuild, restart
#   sudo ./upgrade_ctem.sh --check    only say whether an update is available (changes nothing)
#   sudo ./upgrade_ctem.sh --now      don't wait (running syncs and jobs are cut off and run again on schedule)
#   sudo ./upgrade_ctem.sh --wait N   wait at most N minutes for the worker (default 60), then stop without upgrading
#
# While it waits, the scheduler is paused so no new sync starts, and it stays paused through the backup and rebuild.
# The upgrade itself is install.sh --upgrade: an encrypted backup first, a fast-forward pull, a rebuild of the app,
# worker and beat images, a health check, and a rollback to the previous code if the new version doesn't come up.
set -euo pipefail

INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/installer/common.sh
source "${INSTALL_DIR}/scripts/installer/common.sh"
# shellcheck source=scripts/installer/ops.sh
source "${INSTALL_DIR}/scripts/installer/ops.sh"

CHECK=0 NOW=0 WAIT_MIN=60
while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK=1; shift ;;
    --now) NOW=1; shift ;;
    --wait) [[ "${2:-}" =~ ^[0-9]{1,4}$ ]] || die "--wait needs a number of minutes"; WAIT_MIN="$2"; shift 2 ;;
    -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "Unknown option: $1 (try --help)" ;;
  esac
done
[[ $EUID -eq 0 ]] || die "Run as root: sudo ./upgrade_ctem.sh"
cd "$INSTALL_DIR"
[[ -d .git && -f "$ENV_FILE" ]] || die "No open-ctem install at ${INSTALL_DIR}. Run install.sh for a fresh install."

say "Checking for updates..."
BRANCH=$(git rev-parse --abbrev-ref HEAD)
git fetch --quiet origin "$BRANCH" || die "Could not reach origin to check for updates."
HERE=$(git rev-parse HEAD)
THERE=$(git rev-parse "origin/${BRANCH}")
if [[ "$HERE" == "$THERE" ]]; then
  ok "Already up to date (${HERE:0:8})."
  exit 0
fi
git merge-base --is-ancestor "$HERE" "$THERE" || die "This checkout has commits origin doesn't. Merge by hand, then re-run."
NEW=$(git rev-list --count "${HERE}..${THERE}")
ok "${NEW} update(s) available: ${HERE:0:8} -> ${THERE:0:8}"
git log --oneline "${HERE}..${THERE}" | head -30 | cut -c1-150 | sed 's/^/     /'
if git diff --quiet "${HERE}" "${THERE}" -- CHANGELOG.md; then :; else
  hint "What's new: git -C ${INSTALL_DIR} diff ${HERE:0:8} ${THERE:0:8} -- CHANGELOG.md"
fi
[[ $CHECK -eq 1 ]] && exit 0
if ! git diff --quiet || ! git diff --cached --quiet; then
  die "Uncommitted local changes in ${INSTALL_DIR}; the upgrade won't overwrite them. Stash them first: git -C ${INSTALL_DIR} stash"
fi

# Restarting the worker mid-sync or mid-job cuts it off, so wait for it to finish with the scheduler paused
trap resume_beat EXIT
if [[ $NOW -eq 0 ]] && running redis; then
  if ! wait_idle "$WAIT_MIN"; then
    die "Still busy after ${WAIT_MIN} minutes (${IDLE_BUSY}). Nothing was upgraded. Re-run later, or use --now."
  fi
fi

rc=0
bash "${INSTALL_DIR}/install.sh" --upgrade || rc=$?
exit "$rc"   # the EXIT trap restarts the scheduler if the upgrade stopped before restarting it
