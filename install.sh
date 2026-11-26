#!/usr/bin/env bash
set -euo pipefail

REPO="${REPO:-Kazuho0v0/vgproxy}"
WORK_DIR="${WORK_DIR:-/var/lib/vgproxy}"
BIN="/usr/local/bin/vgproxy"

if [[ ${EUID} -ne 0 ]]; then
  echo "请使用 root 权限运行安装脚本（需要创建 netns 与配置 iptables）" >&2
  exit 1
fi

echo "[1/5] 检查运行环境 (/dev/net/tun & init)"
if [[ ! -c /dev/net/tun ]]; then
  mkdir -p /dev/net
  if ! mknod /dev/net/tun c 10 200 2>/dev/null; then
    echo "错误: /dev/net/tun 不可用（常见于未开启 TUN 权限的 LXC 容器）" >&2
    exit 1
  fi
  chmod 666 /dev/net/tun
fi

INIT_SYS=""
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  INIT_SYS="systemd"
elif command -v rc-service >/dev/null 2>&1; then
  INIT_SYS="openrc"
else
  echo "错误: 仅支持 systemd 或 OpenRC" >&2
  exit 1
fi

echo "[2/5] 检查并安装系统依赖"
detect_mgr() {
  for m in apt-get dnf yum pacman apk zypper; do
    command -v "$m" >/dev/null 2>&1 && { echo "$m"; return; }
  done
  echo ""
}

install_pkgs() {
  local mgr="$1"; shift
  case "$mgr" in
    apt-get)
      apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
      ;;
    dnf)    dnf install -y -q "$@" ;;
    yum)    yum install -y -q "$@" ;;
    pacman) pacman -Sy --noconfirm --needed "$@" ;;
    apk)    apk add --no-cache "$@" ;;
    zypper) zypper --non-interactive install -y "$@" ;;
  esac
}

MGR=$(detect_mgr)
need_pkgs=()
command -v openvpn >/dev/null 2>&1 || need_pkgs+=(openvpn)
command -v curl >/dev/null 2>&1 || need_pkgs+=(curl)
command -v tar >/dev/null 2>&1 || need_pkgs+=(tar)
command -v iptables >/dev/null 2>&1 || need_pkgs+=(iptables)
if ! command -v ip >/dev/null 2>&1; then
  case "$MGR" in
    apt-get|apk|pacman) need_pkgs+=(iproute2) ;;
    *) need_pkgs+=(iproute) ;;
  esac
fi

if [[ ${#need_pkgs[@]} -gt 0 ]]; then
  if [[ -z "$MGR" ]]; then
    echo "错误: 未识别包管理器，请手动安装: ${need_pkgs[*]}" >&2
    exit 1
  fi
  echo "      安装: ${need_pkgs[*]}"
  install_pkgs "$MGR" "${need_pkgs[@]}"
fi

echo "[3/5] 获取 vgproxy 程序"
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)        GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "错误: 不支持的 CPU 架构: $ARCH" >&2; exit 1 ;;
esac

SERVICE_SRC=""
if [[ -f main.go && -f go.mod ]] && command -v go >/dev/null 2>&1; then
  echo "      从当前源码编译..."
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$BIN" .
  chmod 755 "$BIN"
  [[ -f vgproxy.service ]] && SERVICE_SRC="vgproxy.service"
else
  URL="https://github.com/${REPO}/releases/latest/download/vgproxy-linux-${GOARCH}.tar.gz"
  echo "      下载预编译版本 (${GOARCH}): $URL"
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  if ! curl -fsSL "$URL" -o "$TMP/vgproxy.tar.gz"; then
    echo "下载失败: $URL" >&2
    exit 1
  fi
  tar xzf "$TMP/vgproxy.tar.gz" -C "$TMP"
  install -m 755 "$TMP/vgproxy" "$BIN"
  [[ -f "$TMP/vgproxy.service" ]] && SERVICE_SRC="$TMP/vgproxy.service"
fi

echo "[4/5] 配置内核转发与服务"
sysctl -qw net.ipv4.ip_forward=1
if [[ -d /etc/sysctl.d ]]; then
  echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-vgproxy.conf
else
  grep -q '^net.ipv4.ip_forward=1' /etc/sysctl.conf 2>/dev/null \
    || echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf
fi

if ! iptables -w 5 -C FORWARD -s 10.199.0.0/16 -j ACCEPT 2>/dev/null; then
  iptables -w 5 -I FORWARD 1 -s 10.199.0.0/16 -j ACCEPT || true
fi
if ! iptables -w 5 -C FORWARD -d 10.199.0.0/16 -j ACCEPT 2>/dev/null; then
  iptables -w 5 -I FORWARD 1 -d 10.199.0.0/16 -j ACCEPT || true
fi

mkdir -p "$WORK_DIR"
chmod 700 "$WORK_DIR"

if [[ "$INIT_SYS" == "systemd" ]]; then
  if [[ -n "$SERVICE_SRC" && -f "$SERVICE_SRC" ]]; then
    sed "s#-dir /var/lib/vgproxy#-dir ${WORK_DIR}#" "$SERVICE_SRC" \
      > /etc/systemd/system/vgproxy.service
  else
    cat > /etc/systemd/system/vgproxy.service <<EOF
[Unit]
Description=vgproxy - VPNGate SOCKS5 Proxy Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN} daemon -dir ${WORK_DIR}
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
KillMode=mixed

[Install]
WantedBy=multi-user.target
EOF
  fi
  systemctl daemon-reload
  systemctl enable vgproxy >/dev/null 2>&1
  systemctl restart vgproxy
else
  cat > /etc/init.d/vgproxy <<EOF
#!/sbin/openrc-run
name="vgproxy"
description="vgproxy - VPNGate SOCKS5 Proxy Gateway"
command="${BIN}"
command_args="daemon -dir ${WORK_DIR}"
command_background=true
pidfile="/run/vgproxy.pid"
output_log="/var/log/vgproxy.log"
error_log="/var/log/vgproxy.log"
respawn_delay=5
respawn_max=0
supervisor=supervise-daemon
depend() { need net; after firewall; }
EOF
  chmod +x /etc/init.d/vgproxy
  rc-update add vgproxy default >/dev/null 2>&1 || true
  rc-service vgproxy restart
fi

echo "[5/5] 等待服务就绪"
for _ in $(seq 1 15); do
  [[ -S "${WORK_DIR}/vgproxy.sock" ]] && break
  sleep 1
done

if [[ ! -S "${WORK_DIR}/vgproxy.sock" ]]; then
  echo "警告: 控制套接字尚未就绪，请检查服务日志" >&2
  exit 1
fi

echo
echo "================================================================"
echo "  vgproxy 安装成功！(${INIT_SYS})"
echo "  输入 vgproxy 打开交互式 CLI 管理菜单"
echo "  常用命令:"
echo "    vgproxy status                 # 查看出口状态"
echo "    vgproxy nodes --refresh        # 刷新并查看节点列表"
echo "    vgproxy add --country JP       # 一键开启日本出口 (127.0.0.1:1080)"
echo "    vgproxy swap 1                 # 换一个同区节点（端口不变）"
echo "    vgproxy test 1                 # 实测出口 IP 与延迟"
echo "================================================================"
