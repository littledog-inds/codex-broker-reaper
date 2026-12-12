#!/usr/bin/env bash
set -euo pipefail

# Installs a report-only macOS LaunchAgent that logs idle detached openai-codex brokers
# every 30 minutes. Scheduled runs stay report-only because openai/codex-plugin-cc v1.0.6
# lacks an atomic broker-side shutdown-if-idle RPC; use manual
#   python3 ~/.local/bin/reap-codex-brokers.py --apply --best-effort-shutdown
# when no Claude Code sessions are open.
if [ "$#" -ne 0 ]; then
  echo "Usage: $0" >&2
  exit 2
fi

UID_NUM="$(id -u)"
if ! launchctl print "gui/${UID_NUM}" >/dev/null 2>&1; then
  echo "ERROR: launchd domain gui/${UID_NUM} is unavailable (requires a macOS GUI login session)." >&2
  exit 1
fi

PYTHON_BIN=""
for candidate in /usr/bin/python3 "$(command -v python3 2>/dev/null || true)"; do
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

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
AGENT_DIR="${HOME}/Library/LaunchAgents"
LOG_DIR="${HOME}/Library/Logs"
PLIST="${AGENT_DIR}/com.local.codex-broker-reaper.plist"
LABEL="com.local.codex-broker-reaper"

mkdir -p "${BIN_DIR}" "${AGENT_DIR}" "${LOG_DIR}"
install -m 755 "${REPO_ROOT}/scripts/reap-codex-brokers.py" "${BIN_DIR}/reap-codex-brokers.py"

echo "Running report-only validation before enabling LaunchAgent (${PYTHON_BIN}):"
"${PYTHON_BIN}" "${BIN_DIR}/reap-codex-brokers.py" --dry-run

"${PYTHON_BIN}" - "${PLIST}" "${PYTHON_BIN}" "${BIN_DIR}/reap-codex-brokers.py" "${LOG_DIR}/codex-broker-reaper.log" "${LABEL}" <<'PY'
import plistlib
import sys

plist_path, python_bin, script_path, log_path, label = sys.argv[1:6]
data = {
    "Label": label,
    "ProgramArguments": [python_bin, script_path],
    "StartInterval": 1800,
    "RunAtLoad": True,
    "StandardOutPath": log_path,
    "StandardErrorPath": log_path,
}
with open(plist_path, "wb") as f:
    plistlib.dump(data, f)
PY

plutil -lint "${PLIST}"

UID_NUM="$(id -u)"
launchctl bootout "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true
launchctl bootstrap "gui/${UID_NUM}" "${PLIST}"
echo "Installed and loaded ${LABEL} (report-only; logs: ${LOG_DIR}/codex-broker-reaper.log)."
