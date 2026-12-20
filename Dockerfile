# Build stage
FROM golang:1.26-alpine AS builder

RUN apk add --no-cache git

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 go build -ldflags "-s -w \
    -X main.version=$(git describe --tags --always --dirty 2>/dev/null || echo dev) \
    -X main.buildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    -tags "with_quic with_utls with_wireguard with_clash_api" \
    -o snode ./cmd/xboard-node

# Runtime stage — sing-box & xray-core are embedded as Go libraries
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata

COPY --from=builder /build/snode /usr/local/bin/snode

RUN mkdir -p /etc/snode

WORKDIR /etc/snode

# Config can be provided via file mount OR environment variables.
# Preferred: mount a config file with restrictive permissions (0600),
# because tokens passed with -e are visible in `docker inspect` and in
# the host process list (FIX-G1, M-3885/M-3896).
#   docker run -d --network=host \
#     -v /path/to/config.yml:/etc/snode/config.yml:ro \
#     <registry>/<node-image>:<tag>
# Env var mode (no config file needed) remains supported; prefer an
# env-file with 0600 permissions over inline -e flags for the token.
#
# Supported env vars (neutral PANEL_* names are primary; the legacy
# names in parentheses remain accepted as fallbacks for one release):
#   PANEL_URL     (apiHost  / API_HOST)   → panel URL
#   PANEL_TOKEN   (apiKey   / API_KEY)    → server token
#   PANEL_NODE_ID (nodeID   / NODE_ID)    → node ID
#   PANEL_NODE_TYPE (nodeType / NODE_TYPE) → node type (optional)
#   PANEL_KERNEL  (kernel   / KERNEL_TYPE) → singbox (default) or xray
#   PANEL_DOMAIN  (domain   / DOMAIN)     → TLS domain (enables auto_tls)
#   certFile / CERT_FILE   → TLS cert path
#   keyFile  / KEY_FILE    → TLS key path
#   logLevel / LOG_LEVEL   → log level

ENTRYPOINT ["snode"]
CMD ["-c", "/etc/snode/config.yml"]
