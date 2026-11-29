#!/bin/bash
# ufwui 一键安装脚本（Debian 12/13、Ubuntu 22.04/24.04）
#
# 用法（在解压/克隆出来的目录里，以 root 身份）：
#   bash install.sh
#
# 它会做这些事：
#   1. 装依赖：python3、python3-venv、dnsutils（nslookup）、ufw、sudo
#   2. 把 ufwui.py 放到 /opt/ufwui/，建专用 venv 并装 textual 8.2.8
#   3. 在 /usr/local/bin/ufwui 建启动命令（非 root 时自动 sudo）
#   4. 建 /etc/ufwui/state.json（不存在时才建，不覆盖已有配置）
#   5. 装 systemd 服务 ufwui-watcher，开机自启并立即启动
#
# 装完直接敲 `ufwui` 进界面；watcher 在后台每分钟解析域名、同步 ufw 规则。
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
INSTALL_DIR="/opt/ufwui"
TEXTUAL_VERSION="8.2.8"

# --- 必须是 root（不是就自动 sudo 提权）---
if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
        exec sudo bash "$0" "$@"
    fi
    echo "请用 root 身份运行：sudo bash install.sh" >&2
    exit 1
fi

# --- 只支持 Debian / Ubuntu ---
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}" in
        debian|ubuntu) ;;
        *) echo "只支持 Debian / Ubuntu，当前是 ${ID:-未知}，退出。" >&2; exit 1 ;;
    esac
else
    echo "读不到 /etc/os-release，无法确认系统，退出。" >&2
    exit 1
fi

echo "==> [1/6] 安装依赖（python3、venv、dnsutils、ufw、sudo）"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv dnsutils ufw sudo

echo "==> [2/6] 复制程序到 $INSTALL_DIR"
mkdir -p "$INSTALL_DIR" /etc/ufwui /var/log/ufwui
cp "$REPO_DIR/ufwui.py" "$INSTALL_DIR/ufwui.py"
chmod 755 "$INSTALL_DIR/ufwui.py"

echo "==> [3/6] 建专用 venv 并安装 textual $TEXTUAL_VERSION"
if [ ! -x "$INSTALL_DIR/.venv/bin/python" ]; then
    python3 -m venv "$INSTALL_DIR/.venv"
fi
"$INSTALL_DIR/.venv/bin/pip" install -q --upgrade pip
"$INSTALL_DIR/.venv/bin/pip" install -q "textual==$TEXTUAL_VERSION"

echo "==> [4/6] 创建启动命令 /usr/local/bin/ufwui"
cat > /usr/local/bin/ufwui <<'EOF'
#!/bin/bash
# ufwui 启动器：用专用 venv 跑 TUI；非 root 时自动 sudo（ufw 要 root 才能改规则）
if [ "$(id -u)" -ne 0 ]; then
    exec sudo "$0" "$@"
fi
exec /opt/ufwui/.venv/bin/python /opt/ufwui/ufwui.py "$@"
EOF
chmod 755 /usr/local/bin/ufwui

echo "==> [5/6] 初始化状态文件 /etc/ufwui/state.json（已有则不动）"
if [ ! -f /etc/ufwui/state.json ]; then
    cat > /etc/ufwui/state.json <<'EOF'
{
  "version": 1,
  "interval_sec": 60,
  "domains": [],
  "runtime": {}
}
EOF
    chmod 600 /etc/ufwui/state.json
fi

echo "==> [6/6] 安装并启动 systemd 服务 ufwui-watcher"
cp "$REPO_DIR/ufwui-watcher.service" /etc/systemd/system/ufwui-watcher.service
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable --now ufwui-watcher.service
    echo "服务状态："
    systemctl status ufwui-watcher.service --no-pager | head -5 || true
else
    echo "当前环境没有运行 systemd（比如容器），服务已装好但没启动；"
    echo "在真实 Debian 上跑：systemctl enable --now ufwui-watcher"
fi

echo
echo "安装完成。"
echo "  进界面管理：  ufwui"
echo "  看 watcher：   systemctl status ufwui-watcher"
echo "  看日志：      tail -f /var/log/ufwui/watcher.log"
echo "  先确认 ufw 已启用（否则规则不生效）： ufw status"
