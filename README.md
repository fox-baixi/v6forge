# V6Forge

[![Release](https://img.shields.io/github/v/release/fox-baixi/v6forge?label=Release)](https://github.com/fox-baixi/v6forge/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.22+-00ADD8)](https://go.dev/)

轻量的 IPv6 `/64` 分发与端口转发面板，纯 Go 零依赖单二进制部署，适用于 Debian 10–13。

## 功能

- **IPv6 WireGuard 分发**：自动检测整段 `/64` 权限，支持 `/128`、`/120`、`/112`、`/96`、`/80` 分配，配合 `ndppd` 代理 NDP。
- **三段式自动协商**：按 `正向 IPv4 → 正向 IPv6 → 反向 IPv4` 自动建连，兼容 NAT IPv4 及 Cloudflare 反代。
- **自动接入与回收**：支持自动发现密钥批量部署、3 天无握手自动废弃，以及客户端一键卸载回收。
- **双引擎转发与 IP 池**：`Realm` 负责单/多端口与跨协议转发，`nftables` 负责全端口内核 NAT，自动隔离 WireGuard 子网防冲突。
- **软件管理与安全**：内置 `realm`、`wireguard-tools`、`ndppd`、`nftables` 安装管理；支持防爆破、自适应验证码与改密强制重登。

## 快速安装

```bash
curl -fsSL https://raw.githubusercontent.com/fox-baixi/v6forge/main/scripts/install.sh | sudo bash
```

默认监听 `8090` 端口、账号 `admin`、随机 16 位密码；已安装时再次运行弹出管理菜单（回车默认更新）。

- **自定义参数**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/fox-baixi/v6forge/main/scripts/install.sh | sudo PANEL_PORT=8090 ADMIN_USER=admin ADMIN_PASS=你的密码 bash
  ```
- **从旧版 Realm-Panel 迁移**：直接运行上方安装命令即可自动停用旧服务并无损迁移配置与 WireGuard 节点。

## 卸载

卸载面板：

```bash
curl -fsSL https://raw.githubusercontent.com/fox-baixi/v6forge/main/scripts/uninstall.sh | sudo bash
```

> 可在命令前加 `KEEP_DATA=1` 或 `KEEP_REALM=1` 保留数据或 `realm`。

卸载已接入的分发节点：

```bash
sudo wg-v6-uninstall
```

## 从源码编译

需要 Go 1.22+：

```bash
git clone https://github.com/fox-baixi/v6forge.git
cd v6forge
sudo bash scripts/install.sh
```

交叉编译：

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o v6forge .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o v6forge .
```
