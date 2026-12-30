#!/usr/bin/env bash
# One-time setup for macOS/Linux. Creates an isolated venv so the system
# Python stays untouched (fixes the "pip externally-managed" error on macOS).
set -e
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

echo "[setup] creating venv (.venv) ..."
python3 -m venv .venv

echo "[setup] installing dependencies (incl. mitmproxy) ..."
./.venv/bin/pip install -q --upgrade pip
./.venv/bin/pip install -q -r requirements.txt
./.venv/bin/pip install -q -r requirements-dev.txt

echo "[setup] running tests ..."
./.venv/bin/python -m pytest tests/ -q || true

echo ""
echo "[setup] done. Use ./janus for everything, e.g.:"
echo "    ./janus scope 127.0.0.1"
echo "    ./janus run --target https://<lab>.web-security-academy.net --chrome"
