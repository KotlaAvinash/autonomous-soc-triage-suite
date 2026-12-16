#!/usr/bin/env bash
set -euo pipefail
SOC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -x "$SOC_DIR/.venv/bin/python" ]]; then
  python3 -m venv "$SOC_DIR/.venv"
fi
if [[ ! -f "$SOC_DIR/.venv/.soc_ready" ]]; then
  "$SOC_DIR/.venv/bin/pip" install -e "$SOC_DIR" -q
  touch "$SOC_DIR/.venv/.soc_ready"
fi
exec "$SOC_DIR/.venv/bin/soc-agent" serve --port "${SOC_PORT:-8800}" --data-dir "$SOC_DIR/data"
