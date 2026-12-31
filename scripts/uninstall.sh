#!/usr/bin/env bash
set -euo pipefail

# V6Forge 一键卸载脚本
# 项目地址: https://github.com/fox-baixi/v6forge
if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 权限运行: sudo bash scripts/uninstall.sh"
  exit 1
fi

DATA_DIR="${DATA_DIR:-/var/lib/v6forge}"
INSTALL_BIN="/usr/local/bin/v6forge"
REALM_BIN="/usr/local/bin/realm"
SERVICE_FILE="/etc/systemd/system/v6forge.service"
SYSCTL_FILE="/etc/sysctl.d/99-v6forge.conf"

if [[ -f "${SERVICE_FILE}" ]]; then
  EXEC_LINE="$(grep -E '^ExecStart=' "${SERVICE_FILE}" | head -n 1 || true)"
  if [[ "${EXEC_LINE}" =~ -data[[:space:]]+([^[:space:]]+) ]]; then
    DATA_DIR="${BASH_REMATCH[1]}"
  fi
fi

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
