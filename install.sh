#!/usr/bin/env bash
# Cross-platform installer for cassiusstudio/sentinel-sec (Linux, macOS Apple/Intel, Android Termux)
set -euo pipefail

echo "[Cassius Studio] Installing cassiusstudio/sentinel-sec..."
OS_NAME="$(uname -s)"
if [ -n "${TERMUX_VERSION:-}" ]; then
  echo "Detected Android Termux environment."
  pkg update -y && pkg install -y python git || true
elif [ "$OS_NAME" = "Darwin" ]; then
  echo "Detected macOS ($(uname -m))."
else
  echo "Detected $OS_NAME ($(uname -m))."
fi

python3 -m pip install --upgrade pip >/dev/null 2>&1 || true
python3 -m pip install -e .

if command -v ollama >/dev/null 2>&1; then
  echo "Registering Ollama models..."
  [ -f Modelfile ] && ollama create cassiusstudio/sentinel-sec -f Modelfile || true
  [ -f Modelfile.fast ] && ollama create cassiusstudio/sentinel-sec:fast -f Modelfile.fast || true
else
  echo "Ollama not found in PATH. Install from https://ollama.com to enable LLM synthesis; --no-llm audits already work."
fi

python3 -m sentinel_sec env
echo "Done! Run: sentinel-sec shell  OR  sentinel-sec audit-app . --no-llm"
