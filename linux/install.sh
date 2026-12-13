#!/usr/bin/env bash
set -euo pipefail

# Linux installer (report-only systemd --user timer).
if [ "$#" -ne 0 ]; then
  echo "Usage: $0" >&2
  exit 2
fi

PYTHON_BIN=""
for candidate in "$(command -v python3 2>/dev/null || true)" /usr/bin/python3; do
  if [ -n "${candidate}" ] && [ -x "${candidate}" ]; then
    if "${candidate}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
      PYTHON_BIN="$("${candidate}" -c 'import sys; print(sys.executable)')"
      break
    fi
  fi
done
if [ -z "${PYTHON_BIN}" ]; then
  echo "ERROR: Python 3.9 or newer is required." >&2
  exit 1
fi

SS_BIN="$(command -v ss 2>/dev/null || true)"
if [ -z "${SS_BIN}" ]; then
  echo "ERROR: ss (iproute2) is required to inspect Unix sockets." >&2
  exit 1
fi
SS_DIR="$(dirname "${SS_BIN}")"
command -v systemctl >/dev/null || { echo "ERROR: systemctl is required." >&2; exit 1; }

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
UNIT_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/systemd/user"

mkdir -p "${BIN_DIR}" "${UNIT_DIR}"
install -m 755 "${REPO_ROOT}/scripts/reap-codex-brokers.py" "${BIN_DIR}/reap-codex-brokers.py"

echo "Running report-only validation before enabling systemd timer (${PYTHON_BIN}):"
"${PYTHON_BIN}" "${BIN_DIR}/reap-codex-brokers.py" --dry-run

# Escape PYTHON_BIN as a single systemd ExecStart argument (reject newlines/quotes; double % and \).
case "${PYTHON_BIN}" in
  *$'\n'*|*$'\r'*|*'"'*)
    echo "ERROR: Python path contains unsupported characters for systemd ExecStart: ${PYTHON_BIN}" >&2
    exit 1
    ;;
esac
SYSTEMD_PYTHON="${PYTHON_BIN//\\/\\\\}"
SYSTEMD_PYTHON="${SYSTEMD_PYTHON//%/%%}"

case "${SS_DIR}" in
  *$'\n'*|*$'\r'*|*'"'*)
    echo "ERROR: ss directory contains unsupported characters for systemd Environment: ${SS_DIR}" >&2
    exit 1
    ;;
esac
SYSTEMD_SS_DIR="${SS_DIR//\\/\\\\}"
SYSTEMD_SS_DIR="${SYSTEMD_SS_DIR//%/%%}"

TMP_SERVICE="$(mktemp "${UNIT_DIR}/codex-broker-reaper.service.XXXXXX")"
trap 'rm -f "${TMP_SERVICE:-}"' EXIT
cat > "${TMP_SERVICE}" <<EOF
[Unit]
Description=Report stale detached openai-codex app-server-broker.mjs processes

[Service]
Type=oneshot
Environment="PATH=${SYSTEMD_SS_DIR}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ExecStart="${SYSTEMD_PYTHON}" %h/.local/bin/reap-codex-brokers.py
EOF
chmod 644 "${TMP_SERVICE}"
mv -f "${TMP_SERVICE}" "${UNIT_DIR}/codex-broker-reaper.service"
TMP_SERVICE=""

install -m 644 "${REPO_ROOT}/linux/codex-broker-reaper.timer" "${UNIT_DIR}/codex-broker-reaper.timer"

systemctl --user daemon-reload
systemctl --user enable --now codex-broker-reaper.timer
echo "Installed and enabled codex-broker-reaper.timer (report-only; python=${PYTHON_BIN})."
