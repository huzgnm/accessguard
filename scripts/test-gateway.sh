#!/bin/bash
# Run the gateway tests inside the prepared balooProxy sources.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
src=$(echo "$root"/.runtime/gateway-build/balooProxy-*/core/server)
cp "$root"/gateway/*.go "$src/"
cp "$root"/backend/accessguard/detection/{signatures,attacks}.json "$src/"
trap 'rm -f "$src"/*_test.go' EXIT
go="$root/.runtime/go/bin/go"
[ -x "$go" ] || go=go
cd "$src"
GOCACHE="$root/.runtime/gocache" GOPATH="$root/.runtime/gopath" "$go" test "$@" .
