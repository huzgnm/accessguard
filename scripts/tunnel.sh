#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
exec ssh -F /dev/null -N -T -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o BatchMode=yes -i "$PWD/.runtime/staging/console" -o UserKnownHostsFile="$PWD/.runtime/deploy/known_hosts" -L 127.0.0.1:18765:127.0.0.1:8765 -L 127.0.0.1:19443:127.0.0.1:18443 kemconsole@"$(awk '!/^#/ {print $1;exit}' .runtime/deploy/known_hosts)"
