#!/usr/bin/env bash
set -euo pipefail

# V6Forge Debian 10/11/12/13 一键安装与管理脚本
# 项目地址: https://github.com/fox-baixi/v6forge
#
# 最简安装（默认端口 8090，账号 admin，自动生成 16 位随机密码）：
#   curl -fsSL https://raw.githubusercontent.com/fox-baixi/v6forge/main/scripts/install.sh | sudo bash
#
# 自定义参数安装（均可选）：
#   curl -fsSL https://raw.githubusercontent.com/fox-baixi/v6forge/main/scripts/install.sh | sudo PANEL_PORT=8090 ADMIN_USER=admin ADMIN_PASS=你的强密码 bash
#
# 支持从旧版 Realm-Panel 自动无损迁移（保留端口、账号密码、IP 池、转发规则及 WireGuard 节点）。
# 已安装时再次运行会自动弹出管理菜单（回车默认更新面板）。

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 权限运行，例如:"
  echo "  curl -fsSL https://raw.githubusercontent.com/fox-baixi/v6forge/main/scripts/install.sh | sudo bash"
  exit 1
fi

REPO="${REPO:-fox-baixi/v6forge}"
PANEL_PORT_EXPLICIT="${PANEL_PORT:+1}"
DATA_DIR_EXPLICIT="${DATA_DIR:+1}"
PANEL_PORT="${PANEL_PORT:-8090}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-}"
DATA_DIR="${DATA_DIR:-/var/lib/v6forge}"
INSTALL_BIN="/usr/local/bin/v6forge"
REALM_BIN="/usr/local/bin/realm"
SERVICE_FILE="/etc/systemd/system/v6forge.service"
SYSCTL_FILE="/etc/sysctl.d/99-v6forge.conf"

# 旧版 Realm-Panel 路径（用于自动无损迁移）
LEGACY_BIN="/usr/local/bin/realm-panel"
LEGACY_SERVICE="/etc/systemd/system/realm-panel.service"
LEGACY_DATA_DIR="/var/lib/realm-panel"
LEGACY_SYSCTL="/etc/sysctl.d/99-realm-panel.conf"

is_installed() {
  [[ -x "${INSTALL_BIN}" || -f "${SERVICE_FILE}" ]]
}

has_legacy_realm_panel() {
  [[ -x "${LEGACY_BIN}" || -f "${LEGACY_SERVICE}" || -f "${LEGACY_DATA_DIR}/state.json" ]]
}

# 读取已有 systemd 配置中的端口和数据目录（避免更新/迁移时丢失自定义设置）
load_existing_config() {
  local svc="${SERVICE_FILE}"
  if [[ ! -f "${svc}" && -f "${LEGACY_SERVICE}" ]]; then
    svc="${LEGACY_SERVICE}"
  fi
  if [[ -f "${svc}" ]]; then
    local exec_line=""
    exec_line="$(grep -E '^ExecStart=' "${svc}" | head -n 1 || true)"
    if [[ -z "${PANEL_PORT_EXPLICIT}" && "${exec_line}" =~ -port[[:space:]]+([0-9]+) ]]; then
      PANEL_PORT="${BASH_REMATCH[1]}"
    fi
    if [[ "${svc}" == "${SERVICE_FILE}" && -z "${DATA_DIR_EXPLICIT}" && "${exec_line}" =~ -data[[:space:]]+([^[:space:]]+) ]]; then
      DATA_DIR="${BASH_REMATCH[1]}"
    fi
  fi
}

detect_arch() {
  local arch_raw
  arch_raw="$(uname -m)"
  case "${arch_raw}" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)
      echo "暂不支持的 CPU 架构: ${arch_raw}"
      exit 1
      ;;
  esac
}

detect_ipv4() {
  local ip=""
  for url in "https://api.ipify.org" "https://ipv4.icanhazip.com" "https://ifconfig.me/ip"; do
    ip="$(curl -4fsS --max-time 3 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
      echo "${ip}"
      return 0
    fi
  done
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
  if [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    echo "${ip}"
    return 0
  fi
  ip="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' | grep -v '^127\.' | head -n 1 || true)"
  if [[ -n "${ip}" ]]; then
    echo "${ip}"
    return 0
  fi
  return 0
}

detect_ipv6() {
  local ip=""
  for url in "https://api6.ipify.org" "https://ipv6.icanhazip.com"; do
    ip="$(curl -6fsS --max-time 3 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "${ip}" == *:* && "${ip}" =~ ^[0-9a-fA-F:]+$ ]]; then
      echo "${ip}"
      return 0
    fi
  done
  ip="$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/ {split($2,a,"/"); print a[1]; exit}' || true)"
  if [[ "${ip}" == *:* && "${ip}" =~ ^[0-9a-fA-F:]+$ ]]; then
    echo "${ip}"
    return 0
  fi
  return 0
}

print_access_urls() {
  local server_ipv4 server_ipv6
  server_ipv4="$(detect_ipv4)"
  server_ipv6="$(detect_ipv6)"
  if [[ -n "${server_ipv4}" ]]; then
    echo " 访问地址(IPv4): http://${server_ipv4}:${PANEL_PORT}"
  fi
  if [[ -n "${server_ipv6}" ]]; then
    echo " 访问地址(IPv6): http://[${server_ipv6}]:${PANEL_PORT}"
  fi
  if [[ -z "${server_ipv4}" && -z "${server_ipv6}" ]]; then
    echo " 访问地址: http://<服务器IP>:${PANEL_PORT}"
  fi
}

download_or_build_binary() {
  detect_arch
  local download_url="https://github.com/${REPO}/releases/latest/download/v6forge-linux-${ARCH}"
  local tmp_bin="${INSTALL_BIN}.tmp"

  if [[ "${USE_LOCAL_BIN:-0}" == "1" && -f "./v6forge" ]]; then
    echo "使用当前目录的预编译二进制 ./v6forge"
    cp -f "./v6forge" "${tmp_bin}"
  elif curl -fsSL -o "${tmp_bin}" "${download_url}"; then
    echo "已从 GitHub Releases 下载最新版本 (${download_url})"
  elif [[ -f "./go.mod" ]] && command -v go >/dev/null 2>&1; then
    echo "未发现 Release 资产，正在本地使用 Go 编译..."
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${tmp_bin}" .
  else
    rm -f "${tmp_bin}"
    echo "下载 Release 失败，且当前目录无本地源码或 Go 环境。"
    echo "请先在 GitHub 推送 tag (如 git tag v0.1.0 && git push --tags) 触发自动发布，或在 Debian 上安装 Go 1.22+ 后克隆仓库运行。"
    exit 1
  fi
  chmod +x "${tmp_bin}"
  mv -f "${tmp_bin}" "${INSTALL_BIN}"
  local ver=""
  ver="$("${INSTALL_BIN}" -version 2>/dev/null || true)"
  if [[ -n "${ver}" ]]; then
    echo "当前二进制版本: ${ver}"
  fi
}

write_service_file() {
  cat >"${SERVICE_FILE}" <<EOF
[Unit]
Description=V6Forge (IPv6 /64 WireGuard Distribution & Realm/nftables Dual Engine)
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=simple
Environment="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ExecStart=${INSTALL_BIN} -listen [::]:${PANEL_PORT} -port ${PANEL_PORT} -data ${DATA_DIR}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
}

migrate_from_realm_panel() {
  if ! has_legacy_realm_panel; then
    return 0
  fi

  local legacy_data="${LEGACY_DATA_DIR}"
  if [[ -f "${LEGACY_SERVICE}" ]]; then
    local exec_line=""
    exec_line="$(grep -E '^ExecStart=' "${LEGACY_SERVICE}" | head -n 1 || true)"
    if [[ "${exec_line}" =~ -data[[:space:]]+([^[:space:]]+) ]]; then
      legacy_data="${BASH_REMATCH[1]}"
    fi
  fi

  echo "=================================================="
  echo " 检测到旧版 Realm-Panel，正在执行自动无损迁移 → V6Forge..."
  echo "=================================================="
  systemctl stop realm-panel >/dev/null 2>&1 || true
  systemctl disable realm-panel >/dev/null 2>&1 || true
  rm -f "${LEGACY_SERVICE}" "${LEGACY_BIN}" "${LEGACY_SYSCTL}"
  systemctl daemon-reload >/dev/null 2>&1 || true

  pkill -f "${legacy_data}/realm.toml" >/dev/null 2>&1 || true
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet realm_panel >/dev/null 2>&1 || true
  fi

  mkdir -p "${DATA_DIR}"
  chmod 700 "${DATA_DIR}"
  if [[ -f "${legacy_data}/state.json" && ! -f "${DATA_DIR}/state.json" ]]; then
    cp -p "${legacy_data}/state.json" "${DATA_DIR}/state.json"
    chmod 600 "${DATA_DIR}/state.json"
    echo "已无损迁移配置文件到 ${DATA_DIR}/state.json（原目录 ${legacy_data} 已保留作备份）"
  fi
}

install_panel() {
  local migrated=0
  if has_legacy_realm_panel; then
    migrate_from_realm_panel
    migrated=1
  fi

  echo "[1/5] 检查 Debian 基础依赖 (nftables, iproute2, tar)..."
  local missing_pkgs=()
  command -v nft >/dev/null 2>&1 || missing_pkgs+=(nftables)
  command -v ip >/dev/null 2>&1 || missing_pkgs+=(iproute2)
  command -v tar >/dev/null 2>&1 || missing_pkgs+=(tar)
  if [[ ${#missing_pkgs[@]} -eq 0 ]]; then
    echo "基础依赖已安装，跳过。"
  else
    echo "正在安装缺失依赖: ${missing_pkgs[*]}..."
    apt-get update -qq
    apt-get install -y -qq "${missing_pkgs[@]}"
  fi

  echo "[2/5] 检查 Linux IPv4/IPv6 转发与 NonLocalBind..."
  local v4_fwd v6_fwd v6_nlb
  v4_fwd="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)"
  v6_fwd="$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null || echo 0)"
  v6_nlb="$(sysctl -n net.ipv6.ip_nonlocal_bind 2>/dev/null || echo 0)"
  if [[ "${v4_fwd}" == "1" && "${v6_fwd}" == "1" && "${v6_nlb}" == "1" ]]; then
    if [[ ! -f "${SYSCTL_FILE}" ]]; then
      cat >"${SYSCTL_FILE}" <<EOF
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv6.ip_nonlocal_bind = 1
EOF
    fi
    echo "Linux IPv4/IPv6 转发与 NonLocalBind 已开启，跳过。"
  else
    cat >"${SYSCTL_FILE}" <<EOF
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv6.ip_nonlocal_bind = 1
EOF
    sysctl --system >/dev/null
  fi

  echo "[3/5] 获取 v6forge 可执行文件..."
  download_or_build_binary

  echo "[4/5] 初始化凭据并写入 systemd 服务..."
  mkdir -p "${DATA_DIR}"
  chmod 700 "${DATA_DIR}"

  local state_initialized=0
  if [[ ! -f "${DATA_DIR}/state.json" ]]; then
    if [[ -z "${ADMIN_PASS}" ]]; then
      ADMIN_PASS="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-HJ-NP-Za-km-z2-9' | cut -c1-16)"
    fi
    V6FORGE_INIT_USER="${ADMIN_USER}" V6FORGE_INIT_PASS="${ADMIN_PASS}" \
      "${INSTALL_BIN}" -data "${DATA_DIR}" -port "${PANEL_PORT}" -init-only
    state_initialized=1
  fi

  write_service_file

  echo "[5/5] 启动并设置开机自启..."
  systemctl daemon-reload
  systemctl enable --now nftables >/dev/null 2>&1 || true
  systemctl restart v6forge
  systemctl enable v6forge >/dev/null 2>&1 || true

  local cur_ver=""
  cur_ver="$("${INSTALL_BIN}" -version 2>/dev/null || echo unknown)"
  echo "=================================================="
  if [[ "${migrated}" -eq 1 ]]; then
    echo " V6Forge 迁移并部署完成！（已保留原配置、账号密码与 WireGuard 节点）"
  else
    echo " V6Forge 部署完成！"
  fi
  echo " 当前版本: ${cur_ver}"
  print_access_urls
  if [[ "${state_initialized}" -eq 1 ]]; then
    echo " 初始账号: ${ADMIN_USER}"
    echo " 初始密码: ${ADMIN_PASS}  (仅本次显示，不会写入 systemd 服务文件)"
  else
    echo " 账号密码: 已沿用现有配置 (${DATA_DIR}/state.json)"
  fi
  echo " 管理菜单: 再次运行同一条安装命令即可进行 更新/看日志/重置密码/卸载"
  echo "=================================================="
}

update_panel() {
  echo "[1/3] 下载最新版 v6forge..."
  download_or_build_binary

  echo "[2/3] 检查数据目录权限与 systemd 服务配置..."
  mkdir -p "${DATA_DIR}"
  chmod 700 "${DATA_DIR}"
  if [[ ! -f "${SERVICE_FILE}" ]] || grep -q -- ' -pass ' "${SERVICE_FILE}" || ! grep -q '^Environment="PATH=' "${SERVICE_FILE}" || [[ -n "${PANEL_PORT_EXPLICIT}" || -n "${DATA_DIR_EXPLICIT}" ]]; then
    write_service_file
    systemctl daemon-reload
  fi

  echo "[3/3] 重启 v6forge 服务..."
  systemctl restart v6forge
  systemctl enable v6forge >/dev/null 2>&1 || true

  local cur_ver=""
  cur_ver="$("${INSTALL_BIN}" -version 2>/dev/null || echo unknown)"
  echo "=================================================="
  echo " V6Forge 更新完成！（已保留现有配置与账号密码）"
  echo " 当前版本: ${cur_ver}"
  print_access_urls
  echo " 服务状态: $(systemctl is-active v6forge 2>/dev/null || echo unknown)"
  echo "=================================================="
}

show_status() {
  echo "=================================================="
  echo " V6Forge 运行状态"
  echo "--------------------------------------------------"
  echo " 服务状态: $(systemctl is-active v6forge 2>/dev/null || echo unknown)"
  echo " 监听端口: ${PANEL_PORT}"
  echo " 数据目录: ${DATA_DIR}"
  print_access_urls
  echo "=================================================="
  systemctl status v6forge --no-pager -l || true
}

show_logs() {
  echo "正在显示 v6forge 实时日志（按 Ctrl+C 退出）..."
  journalctl -u v6forge -n 50 -f
}

restart_panel() {
  echo "正在重启 v6forge..."
  systemctl restart v6forge
  echo "重启完成，当前状态: $(systemctl is-active v6forge 2>/dev/null || echo unknown)"
}

reset_password() {
  if [[ ! -x "${INSTALL_BIN}" ]]; then
    echo "未找到 ${INSTALL_BIN}，请先安装面板。"
    exit 1
  fi
  local new_pass="${ADMIN_PASS:-}"
  if [[ -z "${new_pass}" && -r /dev/tty ]]; then
    echo "直接回车将自动生成 16 位高强度随机密码，或手动输入新密码（至少 8 位）："
    read -r -s -p "新密码（留空随机生成）: " new_pass </dev/tty || true
    echo ""
    if [[ -n "${new_pass}" && "${#new_pass}" -lt 8 ]]; then
      echo "错误：新密码长度至少 8 位。"
      exit 1
    fi
  fi

  local out
  out="$(V6FORGE_INIT_PASS="${new_pass}" "${INSTALL_BIN}" -data "${DATA_DIR}" -port "${PANEL_PORT}" -reset-pass)"
  systemctl restart v6forge >/dev/null 2>&1 || true

  local out_user out_pass
  out_user="$(echo "${out}" | awk -F= '/^ADMIN_USER=/{print $2}')"
  out_pass="$(echo "${out}" | awk -F= '/^ADMIN_PASS=/{print $2}')"
  echo "=================================================="
  echo " 管理员密码已重置（所有旧登录会话已失效）"
  echo " 管理员账号: ${out_user:-${ADMIN_USER}}"
  echo " 新密码:     ${out_pass}"
  echo "=================================================="
}

cleanup_network_bindings() {
  local state_file="${DATA_DIR}/state.json"
  if [[ ! -f "${state_file}" ]]; then
    return 0
  fi

  if [[ -x "${INSTALL_BIN}" ]] && "${INSTALL_BIN}" -help 2>&1 | grep -q -- '-cleanup-network'; then
    "${INSTALL_BIN}" -data "${DATA_DIR}" -cleanup-network || true
    return 0
  fi

  local unbound_ips=0 removed_routes=0
  local kind col1 col2 col3
  while read -r kind col1 col2 col3; do
    case "${kind}" in
      ADDR)
        if [[ "${col1}" == "ipv6" ]]; then
          if ip -6 addr del "${col2}/128" dev "${col3}" >/dev/null 2>&1; then
            unbound_ips=$((unbound_ips + 1))
          fi
        else
          if ip -4 addr del "${col2}/32" dev "${col3}" >/dev/null 2>&1; then
            unbound_ips=$((unbound_ips + 1))
          fi
        fi
        ;;
      ANYIP)
        if ip -6 route del local "${col1}" dev "${col2}" >/dev/null 2>&1; then
          removed_routes=$((removed_routes + 1))
        fi
        ;;
    esac
  done < <(awk '
    /"managed_ips"[[:space:]]*:/ { sec="ips"; next }
    /"anyip_routes"[[:space:]]*:/ { sec="anyip"; next }
    /"rules"[[:space:]]*:/ { sec=""; next }
    sec == "ips" {
      if ($0 ~ /\{/) { addr=""; fam=""; iface=""; mode="" }
      if ($0 ~ /"address"[[:space:]]*:/) { sub(/^.*"address"[[:space:]]*:[[:space:]]*"/, ""); sub(/".*$/, ""); addr=$0 }
      if ($0 ~ /"family"[[:space:]]*:/) { sub(/^.*"family"[[:space:]]*:[[:space:]]*"/, ""); sub(/".*$/, ""); fam=$0 }
      if ($0 ~ /"interface"[[:space:]]*:/) { sub(/^.*"interface"[[:space:]]*:[[:space:]]*"/, ""); sub(/".*$/, ""); iface=$0 }
      if ($0 ~ /"bind_mode"[[:space:]]*:/) { sub(/^.*"bind_mode"[[:space:]]*:[[:space:]]*"/, ""); sub(/".*$/, ""); mode=$0 }
      if ($0 ~ /\}/) {
        if (mode == "addr" && addr != "" && iface != "") {
          if (fam == "") { fam = (index(addr, ":") > 0 ? "ipv6" : "ipv4") }
          printf "ADDR %s %s %s\n", fam, addr, iface
        }
        addr=""; fam=""; iface=""; mode=""
      }
    }
    sec == "anyip" {
      if ($0 ~ /\{/) { cidr=""; iface="" }
      if ($0 ~ /"cidr"[[:space:]]*:/) { sub(/^.*"cidr"[[:space:]]*:[[:space:]]*"/, ""); sub(/".*$/, ""); cidr=$0 }
      if ($0 ~ /"interface"[[:space:]]*:/) { sub(/^.*"interface"[[:space:]]*:[[:space:]]*"/, ""); sub(/".*$/, ""); iface=$0 }
      if ($0 ~ /\}/) {
        if (cidr != "") {
          if (iface == "") { iface = "lo" }
          printf "ANYIP %s %s\n", cidr, iface
        }
        cidr=""; iface=""
      }
    }
  ' "${state_file}")

  echo "已解绑面板添加的 IP: ${unbound_ips} 条，已清理遗留路由: ${removed_routes} 条"
}

uninstall_panel() {
  echo "[1/5] 停止并移除 systemd 服务..."
  systemctl stop v6forge >/dev/null 2>&1 || true
  systemctl disable v6forge >/dev/null 2>&1 || true
  rm -f "${SERVICE_FILE}"
  systemctl daemon-reload >/dev/null 2>&1 || true

  echo "[2/5] 清理运行中的 realm 进程与 nftables 规则..."
  pkill -f "${DATA_DIR}/realm.toml" >/dev/null 2>&1 || true
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet v6forge >/dev/null 2>&1 || true
  fi

  echo "[3/5] 解绑面板添加的 IP 与 WireGuard 接口（不影响系统原有主 IP）..."
  cleanup_network_bindings

  echo "[4/5] 移除程序文件与内核参数配置..."
  rm -f "${INSTALL_BIN}"
  if [[ "${KEEP_REALM:-0}" != "1" ]]; then
    rm -f "${REALM_BIN}"
  fi
  rm -f "${SYSCTL_FILE}"
  sysctl --system >/dev/null 2>&1 || true

  echo "[5/5] 清理数据目录..."
  if [[ "${KEEP_DATA:-0}" != "1" ]]; then
    rm -rf "${DATA_DIR}"
  else
    echo "已保留数据目录: ${DATA_DIR}"
  fi

  echo "=================================================="
  echo " V6Forge 已卸载完成！"
  echo "=================================================="
}

interactive_uninstall() {
  local confirm="" keep_data_ans=""
  read -r -p "确定要卸载 V6Forge 吗？[Y/n]: " confirm </dev/tty || true
  if [[ "${confirm}" =~ ^[Nn]$ ]]; then
    echo "已取消卸载。"
    return 0
  fi
  read -r -p "是否保留数据目录 (${DATA_DIR}) 中的配置与规则？[Y/n]: " keep_data_ans </dev/tty || true
  if [[ ! "${keep_data_ans}" =~ ^[Nn]$ ]]; then
    KEEP_DATA=1
  else
    KEEP_DATA=0
  fi
  uninstall_panel
}

show_manage_menu() {
  local svc_state
  svc_state="$(systemctl is-active v6forge 2>/dev/null || echo inactive)"
  echo "=================================================="
  echo " 检测到已安装 V6Forge"
  echo " 服务状态: ${svc_state} | 端口: ${PANEL_PORT} | 数据目录: ${DATA_DIR}"
  echo "=================================================="
  echo " 请选择下一步操作："
  echo "  1) 更新面板"
  echo "  2) 查看服务状态与访问地址"
  echo "  3) 查看实时日志"
  echo "  4) 重启面板服务"
  echo "  5) 重置管理员密码"
  echo "  6) 卸载面板"
  echo "  0) 退出"
  echo "=================================================="

  if [[ ! -r /dev/tty ]]; then
    echo "当前为非交互终端，可通过子命令执行，例如: update / status / logs / restart / reset-pass / uninstall"
    exit 0
  fi

  local choice=""
  read -r -p "请输入选项 [默认 1]: " choice </dev/tty || true
  case "${choice}" in
    1|"") update_panel ;;
    2) show_status ;;
    3) show_logs ;;
    4) restart_panel ;;
    5) reset_password ;;
    6) interactive_uninstall ;;
    0) echo "已退出。" ;;
    *)
      echo "无效选项: ${choice}"
      exit 1
      ;;
  esac
}

# 主流程分发
load_existing_config
ACTION="${1:-}"

case "${ACTION}" in
  uninstall|--uninstall|-u)
    uninstall_panel
    ;;
  update|--update)
    update_panel
    ;;
  status|--status)
    show_status
    ;;
  logs|--logs)
    show_logs
    ;;
  restart|--restart)
    restart_panel
    ;;
  reset-pass|--reset-pass)
    reset_password
    ;;
  install|--install)
    install_panel
    ;;
  "")
    if is_installed; then
      show_manage_menu
    else
      install_panel
    fi
    ;;
  *)
    echo "未知操作: ${ACTION}"
    echo "可用子命令: install | update | status | logs | restart | reset-pass | uninstall"
    exit 1
    ;;
esac
