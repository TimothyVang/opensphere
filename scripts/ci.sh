#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then
  PYTHON_BIN=python3
elif command -v python >/dev/null 2>&1 && python -c "import sys" >/dev/null 2>&1; then
  PYTHON_BIN=python
else
  echo "missing prerequisite: python3 or python" >&2
  exit 127
fi

if [ ! -d node_modules ] || [ package-lock.json -nt node_modules ]; then
  npm install --prefer-offline --no-audit --no-fund
fi

npm run build
npm test
"$PYTHON_BIN" -m py_compile packages/sdk-py/opensphere_sdk.py
