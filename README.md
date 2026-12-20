# xboard-node

Node backend for Xboard. Supports `sing-box` / `xray-core` dual kernels.

> **Disclaimer**: This project is for educational and learning purposes only.

## Features

- Protocols: V2Ray family, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS
- Sync: WebSocket push + REST polling dual channel
- User controls: speed limit, device limit, alive-IP tracking, hot update
- Deploy modes: node mode, machine mode, standalone mode
- Multi-instance: single process binding multiple panels / nodes

## Install

### Docker

```bash
docker run -d --restart=always --network=host \
  -e PANEL_URL=https://panel.com -e PANEL_TOKEN=TOKEN -e PANEL_NODE_ID=1 \
  ghcr.io/ziruiya/xboard-node:latest
```

### Docker Compose

```bash
git clone -b compose --depth 1 https://github.com/ziruiya/xboard-node.git
cd xboard-node
vim config/config.yml   # set panel.url / token / node_id
docker compose up -d
```

### Installer (Linux systemd)

```bash
# Node mode
curl -fsSL https://raw.githubusercontent.com/ziruiya/xboard-node/dev/install.sh | \
  sudo bash -s -- --mode node --panel https://panel.example.com --token TOKEN --node-id 1

# Machine mode
curl -fsSL https://raw.githubusercontent.com/ziruiya/xboard-node/dev/install.sh | \
  sudo bash -s -- --mode machine --panel https://panel.example.com --token TOKEN --machine-id 1

## sctl

Run `sctl` after installation for help. Common commands:

```bash
sctl list                          # list all instances
sctl status                        # running status
sctl bind add-node --panel URL --token TOKEN --node-id 1
sctl bind add-machine --panel URL --token TOKEN --machine-id 1
sctl bind remove-node --panel URL --node-id 1
sctl service restart
```

## Configuration

Legacy single-panel config is fully compatible. Appending bindings auto-migrates to `instances` format. See `config.yml.example`.

## Extensions

- Custom routes: [docs-custom-routes.md](docs-custom-routes.md)
- Custom outbounds: [docs-custom-outbounds.md](docs-custom-outbounds.md)
- DNS providers (ACME DNS-01): [docs-dns-providers.md](docs-dns-providers.md)

## License

MPL-2.0.

Legacy environment names (apiHost/API_HOST, apiKey/API_KEY, nodeID/NODE_ID, nodeType/NODE_TYPE, kernel/KERNEL_TYPE, domain/DOMAIN) remain accepted as fallbacks for one release; the PANEL_* names above take precedence.
