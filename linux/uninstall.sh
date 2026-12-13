#!/usr/bin/env bash
set -euo pipefail

UNIT_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/systemd/user"
TIMER_UNIT="codex-broker-reaper.timer"
SERVICE_UNIT="codex-broker-reaper.service"

# Confirm systemd user manager is reachable before removing installed unit files.
if [ -e "${UNIT_DIR}/${TIMER_UNIT}" ] || [ -e "${UNIT_DIR}/${SERVICE_UNIT}" ]; then
  systemctl --user is-system-running >/dev/null 2>&1 || systemctl --user list-unit-files >/dev/null
  if systemctl --user list-unit-files "${TIMER_UNIT}" --no-legend 2>/dev/null | grep -q "${TIMER_UNIT}"; then
    systemctl --user disable --now "${TIMER_UNIT}"
  fi
  SVC_STATE="$(systemctl --user is-active "${SERVICE_UNIT}" 2>/dev/null || true)"
  case "${SVC_STATE}" in
    active|activating|reloading|deactivating)
      systemctl --user stop "${SERVICE_UNIT}"
      ;;
  esac
fi

rm -f \
  "${UNIT_DIR}/${TIMER_UNIT}" \
  "${UNIT_DIR}/${SERVICE_UNIT}" \
  "${HOME}/.local/bin/reap-codex-brokers.py"
systemctl --user daemon-reload 2>/dev/null || true
echo "Uninstalled codex-broker-reaper."
