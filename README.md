# vgproxy

纯 Linux CLI 驱动的 VPNGate 节点转本地 SOCKS5 出口代理网关。

## 特性

- **纯命令行控制，无 Web 面板**：管理面仅通过 root 权限的本地 Unix Domain Socket (`/var/lib/vgproxy/vgproxy.sock`) 通信，不开放任何 Web 或管理端口。
- **纯 SOCKS5 协议**：支持 TCP `CONNECT` 与 UDP `ASSOCIATE`，无冗余协议或第三方面板组件。
- **网络命名空间隔离**：每条隧道独立运行在 `netns` (`vg1`, `vg2`, ...) 中，出站流量强制通过 `SO_BINDTODEVICE="tun0"` 与独立 DNS 解析走 VPN，绝不污染母机路由或泄漏真实 IP。
- **多出口支持**：可同时开启多个 SOCKS5 出口端口（默认从 `1080` 起步），分别对应不同国家或指定的 VPNGate 节点。
- **监听与安全认证**：默认仅监听 `127.0.0.1`；也支持按出口或全局设为 `0.0.0.0` 对外提供服务，绑定非回环地址时自动强制开启 RFC 1929 用户名/密码认证。
- **自动保活与无感换线**：后台持续监测隧道与真实出口 IP，断线自动重连或切换同地区备用节点，保持本地 SOCKS5 端口不变。

## 一键安装

需要 Linux root 权限及 `/dev/net/tun` 设备支持（systemd 或 OpenRC）：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Kazuho0v0/vgproxy/main/install.sh)
```

## 快速使用

安装完成后直接运行：

```bash
vgproxy
```

即可进入交互式菜单，支持浏览/筛选/自选 VPNGate 节点、一键新建出口、切换节点、连通性测试、修改监听与认证等全部功能。

也支持非交互式子命令：

```bash
vgproxy nodes --refresh --country JP     # 刷新并查看日本节点
vgproxy add --country JP --port 1080     # 开一个日本出口监听 127.0.0.1:1080
vgproxy add --node <HostName> --listen 0.0.0.0 --port 1081  # 指定节点公网监听（自动生成账密）
vgproxy status                           # 查看所有出口状态
vgproxy test 1                           # 实测 1 号出口 IP 与延迟
vgproxy swap 1                           # 换一个同地区节点（端口不变）
vgproxy config 1 --listen 0.0.0.0        # 修改监听并自动生成认证凭据
vgproxy rm 1                             # 停止并删除 1 号出口
```
