#!/bin/sh
# argo-rust v1.2 installer: sh argo-rust.sh <TUNNEL_TOKEN> <local_ws_port>
set -e
TOKEN=$1; PORT=${2:-18081}
[ -n "$TOKEN" ] || { echo "usage: sh argo-rust.sh <TUNNEL_TOKEN> [port]"; exit 1; }
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) echo "arm64 binary not in v1"; exit 1 ;;
  *) echo "unsupported arch $(uname -m)"; exit 1 ;;
esac
curl -fsSL "https://raw.githubusercontent.com/chaox7061/argo-rust/v1.2/bin/argo-rust-$ARCH" -o /usr/local/bin/argo-rust.new
chmod +x /usr/local/bin/argo-rust.new
mv /usr/local/bin/argo-rust.new /usr/local/bin/argo-rust
umask 077
printf 'TUNNEL_TOKEN=%s\n' "$TOKEN" > /etc/argo-rust.env
chmod 600 /etc/argo-rust.env
if command -v rc-service >/dev/null 2>&1; then
  # stop using the old script before replacing it
  rc-service argo-rust stop 2>/dev/null || true
  cat > /etc/init.d/argo-rust <<EOS
#!/sbin/openrc-run
name="argo-rust"
command="/usr/local/bin/argo-rust"
command_args="--forward 127.0.0.1:$PORT"
supervisor=supervise-daemon
respawn_delay=10
respawn_max=0
pidfile="/run/argo-rust.pid"
output_log="/var/log/argo-rust.log"
error_log="/var/log/argo-rust.log"
depend() { need net; }
set -a; . /etc/argo-rust.env; set +a
EOS
  chmod +x /etc/init.d/argo-rust
  rc-update add argo-rust default
  rc-service argo-rust restart
elif command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/argo-rust.service <<EOS
[Unit]
Description=argo-rust tunnel
After=network-online.target
Wants=network-online.target
[Service]
EnvironmentFile=/etc/argo-rust.env
ExecStart=/usr/local/bin/argo-rust --forward 127.0.0.1:$PORT
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
EOS
  systemctl daemon-reload
  systemctl enable argo-rust
  systemctl restart argo-rust
fi
sleep 5
echo "argo-rust v1.2 installed, forward 127.0.0.1:$PORT"
