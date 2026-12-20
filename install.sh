#!/usr/bin/env bash
set -Eeuo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

APP_NAME="snode"
INSTALL_ROOT="/etc/snode"
BACKUP_DIR="${INSTALL_ROOT}/backups"
INSTALL_META="${INSTALL_ROOT}/install-meta.json"
CONFIG_FILE="${INSTALL_ROOT}/config.yml"
CREDENTIALS_FILE="${INSTALL_ROOT}/credentials.env"
BINARY_PATH="/usr/local/bin/snode"
SERVICE_NAME="snode.service"
SERVICE_PATH="/etc/systemd/system/${SERVICE_NAME}"
CLI_PATH="/usr/local/bin/sctl"
INSTALLER_COPY_PATH="${INSTALL_ROOT}/install.sh"
CLI_BINARY_SOURCE=""
DEFAULT_HEALTH_PORT=65530
DEFAULT_KERNEL="singbox"
DEFAULT_MODE="node"
DEFAULT_ACTION="install"
DEFAULT_RELEASE_VERSION="latest"
DEFAULT_LOG_LEVEL="info"
DEFAULT_KERNEL_LOG_LEVEL="warn"
DEFAULT_DOWNLOAD_BASE="https://github.com/ziruiya/xboard-node/releases"
# Pre-rename install layout, recognised only for migration.
LEGACY_INSTALL_ROOT="/etc/xboard-node"
LEGACY_BINARY_PATH="/usr/local/bin/xboard-node"
LEGACY_CLI_PATH="/usr/local/bin/xbctl"
LEGACY_SERVICE_NAME="xboard-node.service"
LEGACY_SERVICE_PATH="/etc/systemd/system/xboard-node.service"
# Effective download base: SNODE_DOWNLOAD_BASE (injectable) wins,
# otherwise the built-in default above. Artifacts and the SHA256SUMS
# manifest are always derived from this same effective base.
effective_download_base() {
    printf '%s' "${SNODE_DOWNLOAD_BASE:-$DEFAULT_DOWNLOAD_BASE}"
}

ACTION="${DEFAULT_ACTION}"
MODE=""
PANEL_URL=""
TOKEN=""
NODE_ID=""
NODE_TYPE=""
MACHINE_ID=""
KERNEL_TYPE="${DEFAULT_KERNEL}"
RELEASE_VERSION="${DEFAULT_RELEASE_VERSION}"
HEALTH_PORT="${DEFAULT_HEALTH_PORT}"
HEALTH_ENABLED=1
RUNTIME_GOMEMLIMIT=""
RUNTIME_GOGC=""
BINARY_SOURCE=""
CLI_BINARY_SOURCE=""
FORCE_RECONFIGURE=0
HEALTH_PORT_EXPLICIT=0
CHECKSUMS_URL=""
PURGE=0
YES=0
ARCH=""
OS=""
DOWNLOAD_URL=""
CURRENT_STATE="fresh"
TMP_DIR=""
BACKUP_PATH=""
BACKUP_DIGEST=""
BACKUP_STOPPED=0
SERVICE_EXISTED=0
CLEANUP_DONE=0

log_info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }
log_step()  { echo -e "${CYAN}[STEP]${NC} ${BOLD}$1${NC}"; }

cleanup_tmp() {
    if [ "$CLEANUP_DONE" -eq 1 ]; then
        return
    fi
    CLEANUP_DONE=1
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}

load_health_port_from_config() {
    local cfg_path="$1"
    if [ ! -f "$cfg_path" ]; then
        return
    fi
    local parsed
    if [ -x "$CLI_PATH" ]; then
        parsed=$("$CLI_PATH" config health-port --config "$cfg_path" 2>/dev/null)
    else
        parsed=$(grep -m1 'health_port:' "$cfg_path" 2>/dev/null | sed 's/.*health_port:[[:space:]]*//' | tr -cd '0-9')
    fi
    if [ -n "$parsed" ] && [ "$parsed" -ge 0 ] 2>/dev/null; then
        HEALTH_PORT="$parsed"
        if [ "$HEALTH_PORT" -eq 0 ]; then
            HEALTH_ENABLED=0
        else
            HEALTH_ENABLED=1
        fi
    fi
}

rollback_install() {
    log_warn "Rolling back installation"
    # Validate the entire snapshot before touching any live file.
    if [ -z "$BACKUP_PATH" ] || [ -z "$BACKUP_DIGEST" ] ||
        ! (cd "$BACKUP_PATH" && printf '%s\n' "$BACKUP_DIGEST" | sha256sum -c - >/dev/null); then
        log_error "Missing or incomplete backup, refusing rollback"
        return 1
    fi
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        systemctl stop "$SERVICE_NAME" || { log_error "Cannot stop service for rollback"; return 1; }
    fi
    if ! tar -C / --extract --preserve-permissions --no-recursion --file="$BACKUP_PATH/state.tar" \
        --null --files-from="$BACKUP_PATH/manifest"; then
        log_error "Backup restore failed"
        return 1
    fi
    load_health_port_from_config "$CONFIG_FILE"
    systemctl daemon-reload || true
    if [ "$SERVICE_EXISTED" -eq 1 ] || [ -f "$SERVICE_PATH" ]; then
        systemctl reset-failed "$SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl restart "$SERVICE_NAME" >/dev/null 2>&1 || true
        if ! wait_for_health; then
            log_error "Rollback completed but restored service did not become healthy"
            show_recent_logs
            return 1
        fi
    else
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    log_warn "Rollback complete"
}

on_error() {
    local exit_code=$?
    local line_no=${1:-unknown}
    if [ "$exit_code" -ne 0 ]; then
        log_error "Install failed at line ${line_no} (exit=${exit_code})"
        if [ -n "$BACKUP_PATH" ]; then
            rollback_install || true
        elif [ "$BACKUP_STOPPED" -eq 1 ]; then
            systemctl start "$SERVICE_NAME" || log_error "Could not resume service after backup failure"
        fi
    fi
    cleanup_tmp
    exit "$exit_code"
}
trap 'on_error $LINENO' ERR
trap cleanup_tmp EXIT

usage() {
    cat <<'HELP'

  snode Installer

  ACTIONS:
    install      Install or reconcile the configured deployment (default)
    upgrade      Upgrade binary and restart service
    uninstall    Remove installed service and binary (config kept unless --purge)
    status       Show current installation status
    help         Show this help

  MODES (auto-detected from --node-id or --machine-id if omitted):
    --mode node      Panel single-node mode (default)
    --mode machine   Panel machine mode

  REQUIRED FOR NODE MODE:
    --panel, -a      Panel URL
    --token, -t      Panel server token
    --node-id, -n    Node ID

  REQUIRED FOR MACHINE MODE:
    --panel, -a       Panel URL
    --token, -t       Machine token
    --machine-id      Machine ID

  OPTIONAL:
    --node-type, -T     Explicit node type for node mode
    --kernel, -k        singbox or xray (default: singbox)
    --version           Release version or latest (default: latest)
    --binary            Use a local snode binary path instead of downloading
    --sctl-binary      Use a local sctl binary path instead of downloading
    --health-port       Local health port (default: 65530, use 0 to disable)
    --gomemlimit        Runtime GOMEMLIMIT value, e.g. 256MiB
    --gogc              Runtime GOGC value, e.g. 50
    --force-reconfigure Overwrite an existing install even if mode/target changed
    --purge             With uninstall, delete /etc/snode too
    --yes, -y           Non-interactive confirmation for destructive operations

  EXAMPLES:
    sudo bash install.sh --panel https://panel.example.com --token TOKEN --node-id 1
    sudo bash install.sh --panel https://panel.example.com --token TOKEN --machine-id 1
    sudo bash install.sh upgrade
    sudo bash install.sh uninstall --purge --yes

HELP
}

parse_args() {
    local positional=()
    while [ $# -gt 0 ]; do
        case "$1" in
            install|upgrade|uninstall|status|help)
                ACTION="$1"
                shift
                ;;
            --mode)
                MODE="$2"
                shift 2
                ;;
            --panel|-a|--api)
                PANEL_URL="$2"
                shift 2
                ;;
            --token|-t)
                TOKEN="$2"
                shift 2
                ;;
            --node-id|-n)
                NODE_ID="$2"
                shift 2
                ;;
            --node-type|-T)
                NODE_TYPE="$2"
                shift 2
                ;;
            --machine-id)
                MACHINE_ID="$2"
                shift 2
                ;;
            --kernel|-k)
                KERNEL_TYPE="$2"
                shift 2
                ;;
            --version)
                RELEASE_VERSION="$2"
                shift 2
                ;;
            --binary)
                BINARY_SOURCE="$2"
                shift 2
                ;;
            --sctl-binary|--xbctl-binary)
                CLI_BINARY_SOURCE="$2"
                shift 2
                ;;
            --health-port)
                HEALTH_PORT="$2"
                HEALTH_PORT_EXPLICIT=1
                shift 2
                ;;
            --gomemlimit)
                RUNTIME_GOMEMLIMIT="$2"
                shift 2
                ;;
            --gogc)
                RUNTIME_GOGC="$2"
                shift 2
                ;;
            --force-reconfigure)
                FORCE_RECONFIGURE=1
                shift
                ;;
            --purge)
                PURGE=1
                shift
                ;;
            --yes|-y)
                YES=1
                shift
                ;;
            --help|-h)
                ACTION="help"
                shift
                ;;
            *)
                positional+=("$1")
                shift
                ;;
        esac
    done

    if [ ${#positional[@]} -gt 0 ] && [ "$ACTION" = "install" ]; then
        ACTION="${positional[0]}"
    fi

    case "$KERNEL_TYPE" in
        singbox|SingBox|SINGBOX) KERNEL_TYPE="singbox" ;;
        xray|Xray|XRAY) KERNEL_TYPE="xray" ;;
        *) ;;
    esac

    # Auto-detect mode from arguments when --mode is not specified.
    if [ -z "$MODE" ]; then
        if [ -n "$MACHINE_ID" ]; then
            MODE="machine"
        else
            MODE="node"
        fi
    fi

    case "$MODE" in
        node|machine) ;;
        *)
            log_error "Unsupported mode: $MODE"
            usage
            exit 1
            ;;
    esac
}

check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        log_error "Please run as root or with sudo"
        exit 1
    fi
}

detect_arch() {
    local raw
    raw=$(uname -m)
    case "$raw" in
        x86_64|amd64) ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        *)
            log_error "Unsupported architecture: $raw"
            exit 1
            ;;
    esac
}

detect_os() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS="$ID"
    else
        OS="unknown"
    fi
}

ensure_systemd() {
    if ! command -v systemctl >/dev/null 2>&1; then
        log_error "systemd is required for this installer"
        exit 1
    fi
    if [ ! -d /run/systemd/system ]; then
        log_error "This host does not appear to be running systemd"
        exit 1
    fi
}

run_with_retry() {
    local attempts="$1"
    local delay="$2"
    shift 2
    local i=1
    while [ "$i" -le "$attempts" ]; do
        if "$@"; then
            return 0
        fi
        if [ "$i" -lt "$attempts" ]; then
            log_warn "Command failed, retrying in ${delay}s: $*"
            sleep "$delay"
        fi
        i=$((i + 1))
    done
    return 1
}

install_dependencies() {
    case "$OS" in
        ubuntu|debian)
            DEBIAN_FRONTEND=noninteractive run_with_retry 10 3 apt-get update -qq
            DEBIAN_FRONTEND=noninteractive run_with_retry 10 3 apt-get install -y -qq curl wget ca-certificates >/dev/null 2>&1
            ;;
        centos|rhel|rocky|almalinux|fedora)
            if command -v dnf >/dev/null 2>&1; then
                run_with_retry 5 3 dnf install -y -q curl wget ca-certificates >/dev/null 2>&1
            else
                run_with_retry 5 3 yum install -y -q curl wget ca-certificates >/dev/null 2>&1
            fi
            ;;
        *)
            log_warn "OS ${OS} is not in the official support set; continuing best-effort"
            ;;
    esac
}

ensure_dirs() {
    mkdir -p "$INSTALL_ROOT" "$BACKUP_DIR"
    chmod 700 "$INSTALL_ROOT"
}

validate_positive_int() {
    local label="$1"
    local value="$2"
    if ! [[ "$value" =~ ^[0-9]+$ ]] || [ "$value" -le 0 ]; then
        log_error "${label} must be a positive integer, got: ${value}"
        exit 1
    fi
}

validate_install_request() {
    if [ -z "$PANEL_URL" ]; then
        log_error "Panel URL is required"
        exit 1
    fi
    if [ -z "$TOKEN" ]; then
        log_error "Token is required"
        exit 1
    fi
    if ! [[ "$HEALTH_PORT" =~ ^[0-9]+$ ]]; then
        log_error "health-port must be a non-negative integer"
        exit 1
    fi
    if [ "$HEALTH_PORT" -eq 0 ]; then
        HEALTH_ENABLED=0
    fi
    case "$KERNEL_TYPE" in
        singbox|xray) ;;
        *)
            log_error "Kernel must be singbox or xray"
            exit 1
            ;;
    esac
    case "$MODE" in
        node)
            validate_positive_int "Node ID" "$NODE_ID"
            ;;
        machine)
            validate_positive_int "Machine ID" "$MACHINE_ID"
            ;;
    esac
}

detect_current_state() {
    local has_binary=0 has_config=0 has_service=0
    [ -x "$BINARY_PATH" ] && has_binary=1
    [ -f "$CONFIG_FILE" ] && has_config=1
    [ -f "$SERVICE_PATH" ] && has_service=1

    if [ "$has_binary" -eq 0 ] && [ "$has_config" -eq 0 ] && [ "$has_service" -eq 0 ]; then
        CURRENT_STATE="fresh"
    elif [ "$has_binary" -eq 1 ] && [ "$has_config" -eq 1 ] && [ "$has_service" -eq 1 ]; then
        CURRENT_STATE="installed"
    else
        CURRENT_STATE="partial"
    fi
}

require_reconfigure_confirmation() {
    # Only an already-installed deployment can be reconfigured.
    if [ "$CURRENT_STATE" != "installed" ] || [ ! -f "$CONFIG_FILE" ]; then
        return
    fi
    # Read the existing deployment identity from the live config.
    local existing_panel existing_mode existing_id requested_id changed=""
    existing_panel=$(grep -m1 'url:' "$CONFIG_FILE" 2>/dev/null | sed 's/.*url:[[:space:]]*//; s/[" ]//g')
    if grep -q 'machine_id:' "$CONFIG_FILE" 2>/dev/null; then
        existing_mode="machine"
        existing_id=$(grep -m1 'machine_id:' "$CONFIG_FILE" 2>/dev/null | sed 's/.*machine_id:[[:space:]]*//' | tr -cd '0-9')
    else
        existing_mode="node"
        existing_id=$(grep -m1 'node_id:' "$CONFIG_FILE" 2>/dev/null | sed 's/.*node_id:[[:space:]]*//' | tr -cd '0-9')
    fi
    requested_id="$NODE_ID"
    if [ "$MODE" = "machine" ]; then
        requested_id="$MACHINE_ID"
    fi
    if [ -n "$existing_panel" ] && [ "$existing_panel" != "$PANEL_URL" ]; then
        changed="panel URL (${existing_panel} -> ${PANEL_URL})"
    elif [ "$existing_mode" != "$MODE" ]; then
        changed="mode (${existing_mode} -> ${MODE})"
    elif [ -n "$existing_id" ] && [ -n "$requested_id" ] && [ "$existing_id" != "$requested_id" ]; then
        changed="target id (${existing_id} -> ${requested_id})"
    fi
    if [ -z "$changed" ]; then
        return
    fi
    if [ "$FORCE_RECONFIGURE" -eq 1 ]; then
        log_warn "Reconfiguring existing install (${changed}); proceeding because --force-reconfigure was given"
        return
    fi
    log_error "Existing install differs in ${changed}; re-run with --force-reconfigure to overwrite it"
    exit 1
}

select_binary_source() {
    if [ -n "$BINARY_SOURCE" ]; then
        if [ ! -f "$BINARY_SOURCE" ]; then
            log_error "Binary source not found: $BINARY_SOURCE"
            exit 1
        fi
        echo "$BINARY_SOURCE"
        return
    fi
    if [ -f "./snode" ]; then
        echo "./snode"
        return
    fi
    if [ -f "./snode-linux-${ARCH}" ]; then
        echo "./snode-linux-${ARCH}"
        return
    fi
    echo ""
}


# migrate_legacy_install moves a pre-rename install (/etc/xboard-node,
# xboard-node.service, old binaries/meta) to the neutral layout.
migrate_legacy_install() {
    if [ ! -d "$LEGACY_INSTALL_ROOT" ] && [ ! -f "$LEGACY_SERVICE_PATH" ] && [ ! -e "$LEGACY_BINARY_PATH" ]; then
        return 0
    fi
    log_step "Migrating legacy install from ${LEGACY_INSTALL_ROOT}"
    if [ -f "$LEGACY_SERVICE_PATH" ]; then
        systemctl stop "$LEGACY_SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl disable "$LEGACY_SERVICE_NAME" >/dev/null 2>&1 || true
        rm -f "$LEGACY_SERVICE_PATH"
    fi
    if [ -d "$LEGACY_INSTALL_ROOT" ]; then
        if [ ! -d "$INSTALL_ROOT" ]; then
            mv "$LEGACY_INSTALL_ROOT" "$INSTALL_ROOT"
        else
            # Merge: move only files missing at the destination, never
            # overwrite new-layout state, then drop the legacy tree.
            # Any failed move aborts the migration and keeps the
            # legacy tree intact (same fail-closed rule as the Go side).
            local merge_failed=0 rel
            while IFS= read -r -d '' rel; do
                if [ ! -e "${INSTALL_ROOT}/${rel}" ]; then
                    mkdir -p "${INSTALL_ROOT}/$(dirname "$rel")" || { merge_failed=1; break; }
                    mv "${LEGACY_INSTALL_ROOT}/${rel}" "${INSTALL_ROOT}/${rel}" || { merge_failed=1; break; }
                fi
            done < <(cd "$LEGACY_INSTALL_ROOT" && find . -type f -print0)
            if [ "$merge_failed" -ne 0 ]; then
                log_error "Legacy migration failed while merging ${LEGACY_INSTALL_ROOT}; legacy tree preserved, aborting"
                return 1
            fi
            rm -rf "$LEGACY_INSTALL_ROOT"
        fi
    fi
    rm -f "$LEGACY_BINARY_PATH" "$LEGACY_CLI_PATH" /usr/bin/xbctl 2>/dev/null || true
    systemctl daemon-reload >/dev/null 2>&1 || true
}

resolve_download_url() {
    local artifact="$1"
    if [ "$RELEASE_VERSION" = "latest" ]; then
        DOWNLOAD_URL="$(effective_download_base)/latest/download/${artifact}"
    else
        DOWNLOAD_URL="$(effective_download_base)/download/${RELEASE_VERSION}/${artifact}"
    fi
}

resolve_checksums_url() {
    if [ "$RELEASE_VERSION" = "latest" ]; then
        CHECKSUMS_URL="$(effective_download_base)/latest/download/SHA256SUMS"
    else
        CHECKSUMS_URL="$(effective_download_base)/download/${RELEASE_VERSION}/SHA256SUMS"
    fi
}

# Fail-closed SHA256 verification for downloaded artifacts. The expected
# digest comes from the SHA256SUMS manifest published in the same release
# as the artifact itself; an unreachable manifest, a missing entry or a
# digest mismatch aborts before the artifact is executed or installed.
verify_downloaded_artifact() {
    local file_path="$1"
    local artifact="$2"
    resolve_checksums_url
    local sums_file="$TMP_DIR/SHA256SUMS.${artifact}"
    if ! curl -fsSL "$CHECKSUMS_URL" -o "$sums_file"; then
        log_error "Failed to download SHA256SUMS manifest from ${CHECKSUMS_URL}; refusing unverified artifact ${artifact}"
        exit 1
    fi
    local expected actual
    expected=$(awk -v name="$artifact" '{n=$2; sub(/^\*/, "", n); if (n == name) {print tolower($1); exit}}' "$sums_file")
    if ! [[ "$expected" =~ ^[0-9a-f]{64}$ ]]; then
        log_error "No valid SHA256 entry for ${artifact} in ${CHECKSUMS_URL}; refusing unverified artifact"
        exit 1
    fi
    actual=$(sha256sum "$file_path" | awk '{print tolower($1)}')
    if [ "$actual" != "$expected" ]; then
        log_error "SHA256 mismatch for ${artifact}: expected ${expected}, got ${actual}; refusing to install"
        exit 1
    fi
    log_info "SHA256 verified for ${artifact}"
}

stage_binary() {
    local staged="$TMP_DIR/snode"
    local local_src
    local_src=$(select_binary_source)
    if [ -n "$local_src" ]; then
        log_step "Using local binary: ${local_src}"
        cp "$local_src" "$staged"
    else
        resolve_download_url "snode-linux-${ARCH}"
        log_step "Downloading binary: ${DOWNLOAD_URL}"
        if ! curl -fsSL "$DOWNLOAD_URL" -o "$staged"; then
            log_error "Failed to download binary from ${DOWNLOAD_URL}"
            exit 1
        fi
        verify_downloaded_artifact "$staged" "snode-linux-${ARCH}"
    fi
    chmod +x "$staged"
    if ! "$staged" -v >/dev/null 2>&1; then
        log_error "Downloaded binary failed version check"
        exit 1
    fi
}

stage_sctl() {
    local staged="$TMP_DIR/sctl"
    local local_src=""
    if [ -n "$CLI_BINARY_SOURCE" ]; then
        if [ ! -f "$CLI_BINARY_SOURCE" ]; then
            log_error "sctl binary source not found: $CLI_BINARY_SOURCE"
            exit 1
        fi
        local_src="$CLI_BINARY_SOURCE"
    elif [ -f "./sctl" ]; then
        local_src="./sctl"
    elif [ -f "./sctl-linux-${ARCH}" ]; then
        local_src="./sctl-linux-${ARCH}"
    fi
    if [ -n "$local_src" ]; then
        log_step "Using local sctl binary: ${local_src}"
        cp "$local_src" "$staged"
    else
        resolve_download_url "sctl-linux-${ARCH}"
        log_step "Downloading sctl: ${DOWNLOAD_URL}"
        if ! curl -fsSL "$DOWNLOAD_URL" -o "$staged"; then
            log_error "Failed to download sctl from ${DOWNLOAD_URL}"
            exit 1
        fi
        verify_downloaded_artifact "$staged" "sctl-linux-${ARCH}"
    fi
    chmod +x "$staged"
    if ! "$staged" version > /dev/null 2>&1; then
        log_error "Downloaded sctl failed version check"
        exit 1
    fi
}

render_config() {
    local init_args=(
        config init
        --mode "$MODE"
        --panel-url "$PANEL_URL"
        --kernel "${KERNEL_TYPE:-singbox}"
        --health-port "${HEALTH_PORT:-0}"
        --version "$RELEASE_VERSION"
        --output "$TMP_DIR/config.yml"
        --credentials-out "$TMP_DIR/credentials.env"
        --meta "$TMP_DIR/install-meta.json"
        --install-root "$INSTALL_ROOT"
    )
    if [ -f "$CONFIG_FILE" ]; then
        init_args+=(--config "$CONFIG_FILE")
    fi
    if [ -f "$CREDENTIALS_FILE" ]; then
        init_args+=(--credentials-in "$CREDENTIALS_FILE")
    fi
    if [ "$MODE" = "machine" ]; then
        init_args+=(--machine-id "$MACHINE_ID")
    else
        init_args+=(--node-id "$NODE_ID")
        if [ -n "$NODE_TYPE" ]; then
            init_args+=(--node-type "$NODE_TYPE")
        fi
    fi
    if [ -n "$RUNTIME_GOMEMLIMIT" ]; then
        init_args+=(--gomemlimit "$RUNTIME_GOMEMLIMIT")
    fi
    if [ -n "$RUNTIME_GOGC" ] && [ "$RUNTIME_GOGC" -gt 0 ] 2>/dev/null; then
        init_args+=(--gogc "$RUNTIME_GOGC")
    fi

    local output
    output=$(SCTL_TOKEN="$TOKEN" "$TMP_DIR/sctl" "${init_args[@]}") || {
        log_error "sctl config init failed"
        exit 1
    }

    INSTANCE_ID=$(echo "$output" | grep '^INSTANCE_ID=' | cut -d= -f2-)
    chmod 600 "$TMP_DIR/credentials.env"
}

render_service() {
    cat >"$TMP_DIR/${SERVICE_NAME}" <<EOF_UNIT
[Unit]
Description=Node Backend
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_ROOT}
EnvironmentFile=-${CREDENTIALS_FILE}
ExecStart=${BINARY_PATH} -c ${CONFIG_FILE}
Restart=always
RestartSec=5
LimitNOFILE=1048576
NoNewPrivileges=true
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF_UNIT
}

snapshot_files() {
    local path
    # NUL-delimited paths relative to /, including dotfiles and instance trees.
    find -H "${INSTALL_ROOT#/}" -mindepth 1 -path "${BACKUP_DIR#/}" -prune -o -print0 || return 1
    for path in "$BINARY_PATH" "$CLI_PATH" "$SERVICE_PATH"; do
        if [ -e "$path" ] || [ -L "$path" ]; then
            printf '%s\0' "${path#/}" || return 1
        fi
    done
}

backup_existing_state() {
    local stage final digest
    BACKUP_PATH=""
    BACKUP_DIGEST=""
    SERVICE_EXISTED=0
    if [ -f "$SERVICE_PATH" ]; then
        SERVICE_EXISTED=1
    fi
    stage=$(mktemp -d "$BACKUP_DIR/.pending.XXXXXXXX") || return 1
    final="$BACKUP_DIR/$(date +%Y%m%d-%H%M%S)-${stage##*.}"
    # Flush agent state and hold writers stopped through replacement.
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        systemctl stop "$SERVICE_NAME" || return 1
        BACKUP_STOPPED=1
    fi
    (cd / && snapshot_files) > "$stage/manifest" || return 1
    tar -C / --create --no-recursion --file="$stage/state.tar" \
        --null --files-from="$stage/manifest" || return 1
    tar -C / --compare --no-recursion --file="$stage/state.tar" \
        --null --files-from="$stage/manifest" || return 1
    (cd / && snapshot_files) | cmp -s - "$stage/manifest" || return 1
    digest=$(cd "$stage" && sha256sum manifest state.tar) || return 1
    printf '%s\n' "$digest" > "$stage/SHA256SUMS" || return 1
    (cd "$stage" && sha256sum -c SHA256SUMS >/dev/null) || return 1
    mv -T "$stage" "$final" || return 1
    BACKUP_DIGEST="$digest"
    BACKUP_PATH="$final"
}

stop_existing_service() {
    if [ -f "$SERVICE_PATH" ] || systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
}

install_staged_files() {
    stop_existing_service
    install -m 755 "$TMP_DIR/snode" "$BINARY_PATH"
    install -m 600 "$TMP_DIR/config.yml" "$CONFIG_FILE"
    install -m 600 "$TMP_DIR/credentials.env" "$CREDENTIALS_FILE"
    install -m 644 "$TMP_DIR/install-meta.json" "$INSTALL_META"
    if [ -f "$0" ] && [ "$(realpath "$0")" != "$(realpath "$INSTALLER_COPY_PATH" 2>/dev/null || echo "$INSTALLER_COPY_PATH")" ]; then
        install -m 755 "$0" "$INSTALLER_COPY_PATH"
    fi
    install -m 755 "$TMP_DIR/sctl" "$CLI_PATH"
    ln -sf "$CLI_PATH" /usr/bin/sctl 2>/dev/null || true
    install -m 644 "$TMP_DIR/${SERVICE_NAME}" "$SERVICE_PATH"
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" > /dev/null 2>&1
}

wait_for_health() {
    if ! systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
        return 1
    fi
    if [ "$HEALTH_ENABLED" -eq 0 ]; then
        return 0
    fi
    local attempt=0
    local max_attempts=30
    while [ "$attempt" -lt "$max_attempts" ]; do
        if ! systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
            return 1
        fi
        if curl -fsS "http://127.0.0.1:${HEALTH_PORT}/healthz" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
        attempt=$((attempt + 1))
    done
    return 1
}

show_recent_logs() {
    if command -v journalctl >/dev/null 2>&1; then
        journalctl -u "$SERVICE_NAME" -n 30 --no-pager || true
    fi
}

start_service() {
    if systemctl is-enabled "$SERVICE_NAME" >/dev/null 2>&1; then
        systemctl restart "$SERVICE_NAME"
    else
        systemctl start "$SERVICE_NAME"
    fi
    if ! wait_for_health; then
        log_error "Service failed health check"
        show_recent_logs
        return 1
    fi
}

perform_install() {
    migrate_legacy_install
    validate_install_request
    detect_current_state
    require_reconfigure_confirmation
    TMP_DIR=$(mktemp -d)
    ensure_dirs
    stage_binary
    stage_sctl
    render_config
    render_service
    backup_existing_state
    install_staged_files
    start_service

    log_info "Installation succeeded"
    log_info "Service: ${SERVICE_NAME}"
    log_info "Config: ${CONFIG_FILE}"
    log_info "Credentials: ${CREDENTIALS_FILE}"
    if [ "$HEALTH_ENABLED" -eq 1 ]; then
        log_info "Health: http://127.0.0.1:${HEALTH_PORT}/healthz"
    fi
    log_info "CLI: ${CLI_PATH}  (run '${CLI_PATH} list' if sctl is not in PATH)"
}

perform_upgrade() {
    migrate_legacy_install
    detect_current_state
    if [ "$CURRENT_STATE" = "fresh" ]; then
        log_warn "No existing install found; falling back to install"
        perform_install
        return
    fi
    if [ "$HEALTH_PORT_EXPLICIT" -eq 0 ]; then
        load_health_port_from_config "$CONFIG_FILE"
    fi
    TMP_DIR=$(mktemp -d)
    ensure_dirs
    stage_binary
    stage_sctl
    render_service
    backup_existing_state
    install -m 755 "$TMP_DIR/snode" "$BINARY_PATH"
    install -m 755 "$TMP_DIR/sctl" "$CLI_PATH"
    ln -sf "$CLI_PATH" /usr/bin/sctl 2>/dev/null || true
    install -m 644 "$TMP_DIR/${SERVICE_NAME}" "$SERVICE_PATH"
    systemctl daemon-reload
    systemctl restart "$SERVICE_NAME"
    if ! wait_for_health; then
        log_error "Upgrade health check failed"
        show_recent_logs
        return 1
    fi
    log_info "Upgrade succeeded"
}

confirm_uninstall() {
    if [ "$YES" -eq 1 ]; then
        return
    fi
    echo
    read -r -p "Proceed with uninstall? [y/N]: " answer
    if ! [[ "$answer" =~ ^[Yy]$ ]]; then
        log_warn "Uninstall cancelled"
        exit 0
    fi
}

perform_uninstall() {
    confirm_uninstall
    if [ -f "$SERVICE_PATH" ]; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
        rm -f "$SERVICE_PATH"
        systemctl daemon-reload || true
    fi
    rm -f "$BINARY_PATH"
    rm -f "$CLI_PATH"
    rm -f /usr/bin/sctl 2>/dev/null || true
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$INSTALL_ROOT"
        log_info "Removed ${INSTALL_ROOT}"
    else
        rm -f "$INSTALL_META"
        log_info "Config preserved under ${INSTALL_ROOT}"
    fi
    log_info "Uninstall complete"
}

perform_status() {
    detect_current_state
    echo
    echo -e "${BOLD}snode install status${NC}"
    echo "  state:   ${CURRENT_STATE}"
    if [ -f "$INSTALL_META" ]; then
        echo "  meta:    ${INSTALL_META}"
        if [ -x "$CLI_PATH" ]; then
            "$CLI_PATH" list 2>/dev/null || true
        else
            # Simple key extraction from JSON (no Python needed)
            local val
            for key in config_mode version latest_instance_id instance_count updated_at; do
                val=$(sed -n "s/.*\"${key}\": *\"\{0,1\}\([^\"]*\)\"\{0,1\}.*/\1/p" "$INSTALL_META" | head -1)
                val="${val%,}"  # strip trailing comma from numeric JSON values
                [ -n "$val" ] && echo "  ${key}: ${val}"
            done
        fi
    fi
    if [ -f "$SERVICE_PATH" ]; then
        echo "  service: ${SERVICE_NAME}"
        systemctl status "$SERVICE_NAME" --no-pager || true
    fi
}

main() {
    parse_args "$@"
    case "$ACTION" in
        help)
            usage
            exit 0
            ;;
        status)
            ensure_systemd
            perform_status
            exit 0
            ;;
    esac

    check_root
    detect_arch
    detect_os
    ensure_systemd
    install_dependencies

    case "$ACTION" in
        install)
            perform_install
            ;;
        upgrade)
            perform_upgrade
            ;;
        uninstall)
            perform_uninstall
            ;;
        *)
            log_error "Unknown action: $ACTION"
            usage
            exit 1
            ;;
    esac
}

main "$@"
