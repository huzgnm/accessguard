#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
COPYFILE_DISABLE=1 tar --exclude='__pycache__' --exclude='*.pyc' -czf - backend/accessguard dashboard/dist deploy/kemshield-{api,edge}.service deploy/install-edge.sh .runtime/staging/{operators.json,agent.env,console.pub} .runtime/edge/{config.json,fingerprints} | .runtime/deploy/connect 'set -eu; umask 077; tmp=$(mktemp -d); cd "$tmp"; tar xzf -; bash deploy/install-edge.sh; python3 -c "import shutil,os;shutil.rmtree(os.getcwd())"'
