#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p .runtime
python3 -m venv backend/.venv
backend/.venv/bin/python -m pip install -r backend/requirements.txt
npm --prefix dashboard ci --no-fund --no-audit
npm --prefix dashboard run build
python3 gateway/prepare.py
