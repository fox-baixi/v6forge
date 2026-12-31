# V6Forge — IPv6 `/64` WireGuard 分发 & Realm + nftables 双引擎转发面板

[![GitHub Repo](https://img.shields.io/badge/GitHub-fox--baixi%2Fv6forge-blue)](https://github.com/fox-baixi/v6forge)

一个纯 Go 编写、零外部依赖、前端内嵌的单二进制 Linux（Debian 10/11/12/13）Web 管理面板，专为拥有完整 IPv6 `/64`（或 `/56`、`/48`）的服务器打造，集 **IPv6 WireGuard 跨机分发** 与 **Realm + nftables 双引擎转发** 于一体。

## 核心功能

1. **IPv6 `/64` WireGuard 分发（纯 IPv6 · 智能三段协商）**
   - **完整 `/64` 权限探测**：自动校验服务器是否真正拥有整段 IPv6 出站权限（避免仅单条可用误开启）。
   - **智能三段式自动协商**：支持 **正向 IPv4 → 正向 IPv6 → 反向 IPv4** 自动握手协商，原生兼容服务端 NAT IPv4 只出不进、反向回连以及通过 Cloudflare 反代控制面协商。
   - **灵活分配与优先度控制**：支持 `/128`、`/120`、`/112`、`/96`、`/80` 分配（子网段自动配合 `ndppd` 代理 NDP）；默认**自动优先度**（有原生 IPv6 仅入站/兜底出站，无原生 IPv6 正常双栈出入）。
   - **自动发现密钥与一键管理**：支持自定义或随机生成自动发现密钥批量接入多台机器；支持 3 天无握手自动废弃清理；已接入节点可直接执行 `sudo wg-v6-uninstall` 或短链一键卸载并同步回收服务端节点。

2. **转发规则与本机 IP 池（Realm + nftables 双引擎）**
   - **本机 IP 池**：自动识别服务器主 IP 与公网物理前缀，一键从 `/64` 抽取并绑定转发专用 IP，**自动隔离 WireGuard 网卡与已分发子网**避免冲突。
   - **Realm 引擎**：负责指定单端口、多端口、小端口段、域名目标及 IPv4 ↔ IPv6 跨协议转发，支持出口源 IP（`through`）绑定。
   - **nftables 内核引擎**：负责全部端口（`1-65535`）与大端口段高速 NAT，独立管理 `table inet v6forge` 不干扰系统防火墙或 Docker 规则；支持保护端口防失联、主 IP 全端口高危二次确认及域名 DDNS 定时刷新。

3. **统一软件管理与登录安全加固**
   - **软件管理**：在「系统设置」中集中安装、更新、卸载 `realm`、`wireguard-tools`、`ndppd`、`nftables`。
   - **安全防护**：PBKDF2-HMAC-SHA256 密码哈希、首次免验证码 + 输错后自适应 SVG 图形验证码、IP 防爆破锁定（兼容本地反代与 Cloudflare）、改密强制重新登录、同源 CSRF 校验与 CSP/HSTS 加固。

---

## Debian 快速部署

### 方式一：一键安装 / 管理 / 从旧版 Realm-Panel 无损迁移（推荐）

无需填写任何参数，默认监听 `8090` 端口、管理员账号 `admin`、自动生成 16 位随机密码：

```bash
curl -fsSL https://raw.githubusercontent.com/fox-baixi/v6forge/main/scripts/install.sh | sudo bash
```

> - **自定义安装参数（均可选）**：`curl -fsSL https://raw.githubusercontent.com/fox-baixi/v6forge/main/scripts/install.sh | sudo PANEL_PORT=8090 ADMIN_USER=admin ADMIN_PASS=你的强密码 bash`
> - **从旧版 `Realm-Panel` 升级迁移**：直接运行上方命令即可自动停用旧服务并无损迁移 `state.json`（保留端口、账号密码、IP 池、转发规则和全部 WireGuard 节点，远端节点无需重装）。
> - **已安装时再次运行同一条命令**：弹出交互式管理菜单（直接回车默认更新面板）。

### 方式二：源码编译部署（需 Go 1.22+）

```bash
git clone https://github.com/fox-baixi/v6forge.git
cd v6forge
sudo bash scripts/install.sh
```

### 手动交叉编译

```bash
# 编译 Debian x86_64 (amd64)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o v6forge .

# 编译 Debian ARM64 (aarch64)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o v6forge .
```

### 一键卸载

```bash
curl -fsSL https://raw.githubusercontent.com/fox-baixi/v6forge/main/scripts/uninstall.sh | sudo bash
```

> 如需保留数据目录或 `realm` 二进制，可在命令前加 `KEEP_DATA=1` 或 `KEEP_REALM=1`。
