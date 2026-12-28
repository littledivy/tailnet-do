#!/bin/sh
# Build the Go engine to src/tailnet.wasm and refresh wasm_exec.js from the
# Go toolchain that built it (they must match).
set -eu
cd "$(dirname "$0")/../go"
GOOS=js GOARCH=wasm go build -tags "$(cat tags.txt)" -trimpath -ldflags "-s -w" -o ../src/tailnet.wasm .
goroot=$(go env GOROOT)
cp "$goroot/lib/wasm/wasm_exec.js" ../src/wasm_exec.js
echo "src/tailnet.wasm: $(($(wc -c < ../src/tailnet.wasm))) bytes, $(go env GOVERSION)"
