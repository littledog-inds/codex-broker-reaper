#!/usr/bin/env bash
set -euo pipefail

LABEL="com.local.codex-broker-reaper"
PLIST="${HOME}/Library/LaunchAgents/${LABEL}.plist"
UID_NUM="$(id -u)"

if launchctl print "gui/${UID_NUM}/${LABEL}" >/dev/null 2>&1; then
  launchctl bootout "gui/${UID_NUM}/${LABEL}"
elif [ -f "${PLIST}" ] && ! launchctl print "gui/${UID_NUM}" >/dev/null 2>&1; then
  echo "ERROR: launchd domain gui/${UID_NUM} is unavailable; cannot confirm ${LABEL} is unloaded before removing files." >&2
  exit 1
fi

rm -f "${PLIST}" "${HOME}/.local/bin/reap-codex-brokers.py"
echo "Uninstalled ${LABEL}."
