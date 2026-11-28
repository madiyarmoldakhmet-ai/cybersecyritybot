#!/usr/bin/env bash
set -euo pipefail

# 1-command local Mac launcher for Commit Guardian (100% Air-Gapped Ollama mode: 0 bytes to cloud)
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export ENVIRONMENT="${ENVIRONMENT:-development}"
export ALLOW_CLOUD_LLM="${ALLOW_CLOUD_LLM:-false}"
export LLM_PROVIDER="${LLM_PROVIDER:-ollama}"
export PORT="${PORT:-8000}"
export CORS_ALLOW_ORIGINS="${CORS_ALLOW_ORIGINS:-https://commit-guardian.onrender.com,http://localhost:8000,http://127.0.0.1:8000,http://localhost:3000}"

if command -v ollama >/dev/null 2>&1; then
  if ! curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    echo "[Commit Guardian Mac] Starting local Ollama daemon..."
    nohup ollama serve >/tmp/commit-guardian-ollama.log 2>&1 &
    sleep 2
  fi
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
if [ -x "$ROOT_DIR/.venv/bin/python" ]; then
  PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
fi

echo "============================================================"
echo "  Commit Guardian — Local Mac Air-Gapped Engine"
echo "  UI & API:  http://127.0.0.1:${PORT}"
echo "  Dashboard: http://127.0.0.1:${PORT}/dashboard"
echo "  Cloud LLM: ${ALLOW_CLOUD_LLM} (0 bytes out when false)"
echo "============================================================"
exec "$PYTHON_BIN" -m uvicorn aegis_server.main:app --host 127.0.0.1 --port "${PORT}"
