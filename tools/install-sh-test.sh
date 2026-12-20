#!/usr/bin/env bash
# Script-level regression tests for install.sh download verification,
# health-port loading and reconfigure confirmation (FIX-N1).
# Repeatable: builds a local file:// "release" fixture and drives the real
# functions from install.sh. No network, no root, no systemd required.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
PASS=0
FAIL=0

ok()   { PASS=$((PASS + 1)); echo "ok - $1"; }
bad()  { FAIL=$((FAIL + 1)); echo "FAIL - $1"; }
check_rc() { # name expected_rc actual_rc
    if [ "$2" -eq "$3" ]; then ok "$1"; else bad "$1 (want rc=$2 got rc=$3)"; fi
}

# Source install.sh's definitions without running main().
sed '/^main "\$@"$/,$d' "$REPO_ROOT/install.sh" > "$WORK/lib.sh"
# shellcheck disable=SC1091
source "$WORK/lib.sh"
trap - ERR EXIT
set +e

CLI_PATH="/nonexistent/sctl"
ARCH="amd64"
RELEASE_VERSION="latest"
FIX="$WORK/releases/latest/download"
mkdir -p "$FIX" "$WORK/cwd"
printf '#!/bin/sh\nexit 0\n' > "$FIX/snode-linux-amd64"
printf '#!/bin/sh\nexit 0\n' > "$FIX/sctl-linux-amd64"
DEFAULT_DOWNLOAD_BASE="file://$WORK/releases"
cd "$WORK/cwd" || exit 1

write_manifest() { # binary_sum sctl_sum
    {
        [ -n "$1" ] && echo "$1  snode-linux-amd64"
        [ -n "$2" ] && echo "$2  sctl-linux-amd64"
    } > "$FIX/SHA256SUMS"
}
BIN_SUM=$(sha256sum "$FIX/snode-linux-amd64" | awk '{print $1}')
CTL_SUM=$(sha256sum "$FIX/sctl-linux-amd64" | awk '{print $1}')
ZERO_SUM="0000000000000000000000000000000000000000000000000000000000000000"

run_stage() { # function tmpdir
    TMP_DIR="$2"
    mkdir -p "$TMP_DIR"
    ( trap - ERR EXIT; "$1" ) >/dev/null 2>&1
    return $?
}

# 1. Good checksums: both artifacts stage successfully.
write_manifest "$BIN_SUM" "$CTL_SUM"
run_stage stage_binary "$WORK/t1"; check_rc "stage_binary accepts matching SHA256" 0 $?
[ -f "$WORK/t1/snode" ] && ok "staged binary present" || bad "staged binary present"
run_stage stage_sctl "$WORK/t2"; check_rc "stage_sctl accepts matching SHA256" 0 $?

# 2. Bad checksum: must refuse.
write_manifest "$ZERO_SUM" "$CTL_SUM"
run_stage stage_binary "$WORK/t3"; [ $? -ne 0 ] && ok "stage_binary rejects mismatched SHA256" || bad "stage_binary rejects mismatched SHA256"
write_manifest "$BIN_SUM" "$ZERO_SUM"
run_stage stage_sctl "$WORK/t4"; [ $? -ne 0 ] && ok "stage_sctl rejects mismatched SHA256" || bad "stage_sctl rejects mismatched SHA256"

# 3. Missing manifest: must refuse (fail closed).
write_manifest "$BIN_SUM" "$CTL_SUM"
rm -f "$FIX/SHA256SUMS"
run_stage stage_binary "$WORK/t5"; [ $? -ne 0 ] && ok "stage_binary refuses when SHA256SUMS missing" || bad "stage_binary refuses when SHA256SUMS missing"

# 4. Manifest without the artifact entry: must refuse.
printf '%s  unrelated-artifact\n' "$BIN_SUM" > "$FIX/SHA256SUMS"
run_stage stage_sctl "$WORK/t6"; [ $? -ne 0 ] && ok "stage_sctl refuses when manifest entry missing" || bad "stage_sctl refuses when manifest entry missing"

# 5. load_health_port_from_config honours the configured port (incl. 0=off).
CFG="$WORK/config.yml"
printf 'instances:\n  - health_port: 12345\n' > "$CFG"
HEALTH_PORT=65530; HEALTH_ENABLED=1
load_health_port_from_config "$CFG"
[ "$HEALTH_PORT" = "12345" ] && [ "$HEALTH_ENABLED" = "1" ] && ok "health port loaded from config" || bad "health port loaded from config (got $HEALTH_PORT/$HEALTH_ENABLED)"
printf 'instances:\n  - health_port: 0\n' > "$CFG"
HEALTH_PORT=65530; HEALTH_ENABLED=1
load_health_port_from_config "$CFG"
[ "$HEALTH_PORT" = "0" ] && [ "$HEALTH_ENABLED" = "0" ] && ok "health port 0 disables health check" || bad "health port 0 disables health check (got $HEALTH_PORT/$HEALTH_ENABLED)"

# 6. require_reconfigure_confirmation: same identity passes, changed
#    identity is refused without --force-reconfigure and allowed with it.
printf 'instances:\n  - panel:\n      url: https://panel.example.com\n      node_id: 7\n' > "$CFG"
CONFIG_FILE="$CFG"
CURRENT_STATE="installed"
MODE="node"; NODE_ID="7"; MACHINE_ID=""; PANEL_URL="https://panel.example.com"; FORCE_RECONFIGURE=0
( trap - ERR EXIT; require_reconfigure_confirmation ) >/dev/null 2>&1
check_rc "reconfigure check passes for identical identity" 0 $?
PANEL_URL="https://other.example.com"
( trap - ERR EXIT; require_reconfigure_confirmation ) >/dev/null 2>&1
[ $? -ne 0 ] && ok "reconfigure check refuses changed panel without force flag" || bad "reconfigure check refuses changed panel without force flag"
FORCE_RECONFIGURE=1
( trap - ERR EXIT; require_reconfigure_confirmation ) >/dev/null 2>&1
check_rc "reconfigure check allows changed panel with --force-reconfigure" 0 $?


# 7. migrate_legacy_install: a failed merge move aborts and preserves
#    the legacy tree; a clean retry merges and removes it.
LEGACY_INSTALL_ROOT="$WORK/legacy-root"
INSTALL_ROOT="$WORK/new-root"
LEGACY_SERVICE_PATH="$WORK/no-legacy.service"
LEGACY_BINARY_PATH="$WORK/no-legacy-bin"
LEGACY_CLI_PATH="$WORK/no-legacy-cli"
mkdir -p "$LEGACY_INSTALL_ROOT/sub" "$INSTALL_ROOT"
printf 'old\n' > "$LEGACY_INSTALL_ROOT/sub/file.txt"
printf 'blocker\n' > "$INSTALL_ROOT/sub"
( trap - ERR EXIT; migrate_legacy_install ) >/dev/null 2>&1
[ $? -ne 0 ] && ok "migrate merge failure aborts" || bad "migrate merge failure aborts"
[ -f "$LEGACY_INSTALL_ROOT/sub/file.txt" ] && ok "legacy tree preserved on merge failure" || bad "legacy tree preserved on merge failure"
rm -f "$INSTALL_ROOT/sub"
( trap - ERR EXIT; migrate_legacy_install ) >/dev/null 2>&1
check_rc "migrate merge succeeds on retry" 0 $?
[ -f "$INSTALL_ROOT/sub/file.txt" ] && ok "legacy file merged after retry" || bad "legacy file merged after retry"
[ ! -d "$LEGACY_INSTALL_ROOT" ] && ok "legacy tree removed after successful merge" || bad "legacy tree removed after successful merge"

echo "install-sh-test: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
