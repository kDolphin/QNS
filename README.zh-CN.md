# QNS

<p align="center">
  <img src="QNS/Assets.xcassets/AppIcon.appiconset/icon_128x128.png" width="96" alt="QNS">
</p>

<p align="center"><b>macOS 局域网快速扫描</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.0-blue" />
  <img src="https://img.shields.io/badge/platform-macOS%2014%2B-blue" />
  <img src="https://img.shields.io/badge/arch-Apple%20Silicon-green" />
  <img src="https://img.shields.io/badge/license-MIT-orange" />
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b>
</p>

给需要**设备清单**的人用的原生 Mac 小工具，不是命令行大杂烩。

选好网段、点扫描，表格会先列出在线主机，再陆续补上 MAC、厂商、主机名和开放端口。适合酒店楼层、办公室 VLAN、机房网段这类会反复去看的网络。

## 为什么用 QNS

**一次扫描，一行信息尽量全。**  
不只是「通不通」。每台设备可以包含 IP、MAC、厂商、主机名、发现方式、常用开放端口，边扫边刷新，不用在终端和 Excel 之间来回倒腾。

**按你的工作方式管理网段。**  
`192.168.x`、`10.x`、`172.x` 可以并存，带备注和历史记录，每个网段还能单独保存网关设置。换场地扫，昨天的结果还在。

**跨 VLAN 也能想办法补 MAC。**  
常见尴尬：主机在线，但本机 ARP 里没有 MAC。QNS 会尝试从网关或核心交换机拉远端 ARP；你若已知可用配置，也可以手动固定。

**端口结果不说假话。**  
开着 Surge、Clash TUN 等代理时，会明确提示端口不可靠，而不是刷出一屏假的「开放端口」。

**复制和导出自带四种厂商 MAC 格式。**  
右键单行可复制 **Cisco / Windows / Unix/Linux / 华为** 四种写法——配交换机 ACL、DHCP、工单时不用再手改分隔符。**导出 CSV** 前同样四选一，整表 MAC 列统一格式。

**够轻、够本地。**
单窗口、Apple Silicon 原生、中英文界面、离线厂商库，无需账号、不上传云端。可选 Homebrew 工具能更快；只扫本机网段可以不装。

## 下载

在 [Releases](https://github.com/kDolphin/QNS/releases) 下载 **`QNS.zip`** → 解压 → 将 **`QNS.app`** 拖入「应用程序」。

首次打开：**右键 → 打开**（未公证）。  
系统提示时允许 **本地网络** 访问。

## 构建

```bash
git clone https://github.com/kDolphin/QNS.git
cd QNS
bash build.sh
open build/QNS.app
```

## 系统要求

- Apple Silicon Mac  
- macOS 14（Sonoma）或更高

## 表格里有什么

| 列 | 含义 |
|----|------|
| IP | 在线地址 |
| MAC | 能拿到时的硬件地址 |
| 厂商 | 由 MAC 识别的设备厂商 |
| 主机名 | 能解析时的名称 |
| 方法 | 如何发现这台主机 |
| 开放端口 | 常用端口；代理干扰时会提示 |

另有：过滤，以及右键复制（IP、厂商、主机名、四种 MAC 格式）。

## 复制与导出 — 四种 MAC 格式

同一地址，四种厂商常见写法（示例 `a4:5e:60:1b:2c:3d`）：

| 格式 | 示例 | 常见场景 |
|------|------|----------|
| **Cisco** | `a45e.601b.2c3d` | IOS/NX-OS ACL、`show mac` |
| **Windows** | `a4-5e-60-1b-2c-3d` | DHCP 保留、AD |
| **Unix/Linux** | `a4:5e:60:1b:2c:3d` | `ip neigh`、脚本、Wireshark |
| **华为** | `a45e-601b-2c3d` | VRP MAC 表、端口安全 |

- **单条** — 右键行 → **复制 MAC 地址** → 选格式（菜单里带预览）。  
- **整表** — **导出 CSV** → 四种格式选一，文件中 MAC 列统一。

## 使用

1. 点 **+**，输入网段（如 `192.168.1.0/24`）。  
2. 点 **扫描**，等表格填满。  
3. 过滤、右键复制（MAC / IP / 厂商 / 主机名），或按所选 MAC 格式 **导出 CSV**。

跨 VLAN 补 MAC：会话右键 → **SNMP 配置**，或使用自动发现。

## 可选工具

```bash
brew install fping net-snmp
```

扫得更快、跨网段 MAC 更完整。只扫本机所在网段可以不装。

## 说明

| 项目 | 内容 |
|------|------|
| **SNMP** | v2c 自动发现；会话级 v1/v2c 手动配置；暂不支持 v3。 |
| **隐私** | 扫描数据留在本机。 |

## 许可证

[MIT](LICENSE)