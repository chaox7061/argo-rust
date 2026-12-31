# argo-rust

Rust Cloudflare Tunnel (Argo) client, HTTP/2 only. Forwards tunnel
HTTP/WebSocket streams to a local origin (e.g. VLESS-WS server).

No QUIC stack: tunnel transport is TCP+TLS+HTTP/2 to the Cloudflare edge
(SNI `h2.cftunnel.com`), control stream runs Cap'n Proto RPC
(registerConnection), data streams are dispatched by
`Cf-Cloudflared-Proxy-Connection-Upgrade` header.

## Usage

```
argo-rust --token <TUNNEL_TOKEN> --forward 127.0.0.1:18081
# or: TUNNEL_TOKEN=... argo-rust --forward 127.0.0.1:18081
```

## Install (v1)

```
curl -fsSL https://raw.githubusercontent.com/chaox7061/argo-rust/v1.5/scripts/argo-rust.sh -o t.sh && sh t.sh <TUNNEL_TOKEN> <本地WS端口>
```

Verified 2026-12-31 on hk01 (Alpine, NAT): registered hkg09,
VLESS-WS through tunnel works, RSS ~2.8-4.4MB.

v1.5: capnp segment-table header fix, control-stream buffer cap.
v1.4: XHTTP global 16MB upload budget, single-thread runtime.
v1.3: musl static binaries (amd64 2.17MB / arm64 1.87MB).
v1.2: built-in VLESS server (WS + XHTTP packet-up, TCP) — single process,
no local origin needed: --uuid <UUID> --ws-path /path.
v1.1: HA multi-connection (--ha N, default 2), reconnect with backoff.
Not yet: UDP, TCP/UDP tunnel data plane.
