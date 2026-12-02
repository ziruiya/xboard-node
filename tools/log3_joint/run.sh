#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
echo "Xboard LOG3 3B joint harness"
mkdir -p build
go build -tags "with_quic with_utls with_wireguard with_acme with_clash_api" -o build/xboard-node-log3-3b ./cmd/xboard-node
go test ./tools/log3_joint -count=1 -v
