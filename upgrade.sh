#!/usr/bin/env bash
# Kept so existing instructions keep working: the upgrade is upgrade_ctem.sh (same options, see --help).
# Author: Tim Rice <tim.j.rice@hackrange.com>
exec bash "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/upgrade_ctem.sh" "$@"
