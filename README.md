# 岚桥 LanQiao · LQ/3

在 Linux VPS 与 ARM64 OpenWrt 主路由之间建立实验性 IPv4 隧道。Mac 连家里的 Wi-Fi 即可。客户端只运行在路由器上。

## VPS 一键部署

适合干净的 Debian 12 / 13 或 Ubuntu 22.04 / 24.04 专用 VPS。需要 systemd、可用的 `/dev/net/tun`、IPv4 出口、curl 和 SHA-256 工具。以 **root** 登录 VPS，复制整行执行。未安装 curl 时先运行 `apt-get update && apt-get install -y ca-certificates curl`。

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 https://raw.githubusercontent.com/agntspark/LanQiao/main/install.sh -o "$f"; echo "1b3c098b238c3a2e5962636a8538e8da8f263aee845dfbf43398a7f8a88bd27d  $f" | sha256sum -c -; bash "$f")
```

命令先下载到临时文件，校验本版摘要，通过后才执行。如果 GitHub 访问受限，可将同版 [install.sh](install.sh) 通过可信 SSH 传到 VPS，进入文件所在目录后执行以下离线入口。安装依赖仍需访问系统软件源。

```bash
echo '1b3c098b238c3a2e5962636a8538e8da8f263aee845dfbf43398a7f8a88bd27d  install.sh' | sha256sum -c - && bash install.sh
```

**运行前请确认** 你希望在这台 VPS 启用主机级 IPv4 转发、为隧道增加独立的 nftables 表和 NAT、创建 lqudp 服务账户并设置开机启动。已有其他 VPN、多租户、Docker 转发或复杂防火墙规则的机器，先阅读[手工部署说明](docs/MANUAL.md)。Linux 切换 ip_forward 可能重置部分 IPv4 参数，见[内核文档](https://docs.kernel.org/networking/ip-sysctl.html)。

### 命令会完成哪些步骤

1. 检查端口、10.77.39.0/30 网段、服务名和旧配置冲突。安装编译和运行依赖，识别出口网卡。
2. 在 VPS 编译原生服务端。使用临时凭据在本地回环地址测试双向身份认证和 1252 字节 UDP 载荷，然后才生成正式身份。
3. 生成两端密钥并固定对端证书。服务器密钥仅写在 VPS。默认安装还会在 VPS 生成一份包含路由器私钥的配对包，保存在 `/etc/lqudp/export/router.tar`，权限 600。该文件等同于客户端身份，**不要上传到 GitHub 或发送到聊天**。若要求客户端私钥只在路由器生成，改用下文的自带证书方式。
4. 启用 systemd 服务并检查主进程、监听套接字、TUN、转发和 nftables 表。末尾出现 `Service active` 表示本机检查已通过。重复执行只检查现有受管安装，不会更换密钥或自动升级。失败时尝试撤销本次新建的文件、账号、服务及转发变更，已经安装的系统软件包会保留。

**必须另行核对** 云安全组和主机现有防火墙是否允许来自家庭网络的 **UDP 41178**，以及 VPS 是否允许 lq0 至公网网卡的转发和已建立连接返回。脚本不会替你修改云安全组、关闭 UFW 或清空原有防火墙。VPS 本机成功不证明外网能连接。

## 路由器配对

以下步骤适用于首次安装，使用默认的完整配对包。路由器需为 64 位 ARM Linux、使用标准 firewall4，且有 br-lan、lan 与 wan。先备份配置并保留另一台局域网管理设备。旧版用户先读[升级注意事项](docs/MANUAL.md)。

**1. 在装有 Docker Desktop 的 Mac 或 Docker BuildKit 的 Linux 主机上**，进入源码根目录，构建并传送安装文件。替换路由器地址。构建会在隔离环境运行测试并核验 ARM64 客户端握手。

```sh
sh build-router.sh
R=root@192.168.1.1
ssh "$R" 'umask 077; mkdir /tmp/lq-install'
COPYFILE_DISABLE=1 tar -cf - -C dist lq-arm64 SHA256SUMS keygen.sh lqudp.init lq-route lq-fw | ssh "$R" 'cd /tmp/lq-install && tar -xf -'
```

**2. 在 OpenWrt 的 SSH 终端中**安装依赖。`203.0.113.20` 是文档示例，务必换成 VPS 公网 IPv4。若已有 /etc/lqudp，请先核对旧配置，不要覆盖。

```sh
set -e
cd /tmp/lq-install
sha256sum -c SHA256SUMS
if command -v apk >/dev/null; then apk -U add kmod-tun ip-full; else opkg update && opkg install kmod-tun ip-full; fi
test -c /dev/net/tun
umask 077
mkdir -m 700 /etc/lqudp
cp lq-arm64 /usr/bin/lq
cp lq-route lq-fw /usr/sbin/
cp lqudp.init /etc/init.d/lqudp
chmod 755 /usr/bin/lq /usr/sbin/lq-route /usr/sbin/lq-fw /etc/init.d/lqudp
echo 203.0.113.20 > /etc/lqudp/server.ip
```

**3. 在 Mac 终端中**核对过两台机器的 SSH 主机指纹后，通过 SSH 管道把凭据从 VPS 传到路由器。请替换两个地址。如果 VPS 只允许普通账户 SSH 登录，使用已有的管理员通道读取归档，无需开启 root 远程登录。

```sh
set -o pipefail
V=root@203.0.113.20
R=root@192.168.1.1
ssh "$V" 'cat /etc/lqudp/export/router.tar' | ssh "$R" 'set -e; umask 077; cd /etc/lqudp; test ! -e keys; d=$(mktemp -d ./pair.XXXXXX); tar -xf - -C "$d"; chmod 600 "$d"/*; /usr/bin/lq verify client "$d"; mv "$d" keys'
```

**4. 在 OpenWrt 上**，首次连接前运行下面的检查。看到 `OK LQ/3` 和 `UDP=1252` 后再启动。单个 VPS 端口仅服务一个客户端，正式隧道运行时不要再并行运行 check。

```sh
lq check "$(cat /etc/lqudp/server.ip)" 41178 /etc/lqudp/keys && /etc/init.d/lqudp start
sleep 3
logread | grep -i lqudp | tail
ping -c 3 10.77.39.1
```

确认成功后，在 VPS 执行 `rm -f /etc/lqudp/export/router.tar` 删除配对包副本，尤其注意 VPS 快照和备份。删除前妥善保管路由器凭据，脚本不会重新生成被删除的导出包。

**5. 仅让选定 Mac 使用隧道**。按[手工部署说明第 5 节](docs/MANUAL.md#select-mac)配置静态租约、DNS、保护规则与分流。先确认 MAC 和 IP，开启后断线时该设备可能无法上网，保护规则会一直保留到手工撤销。其他终端沿用原有出口。此模式不传输 IPv6。

### 可选方式：在路由器本地生成私钥

希望 VPS 不接触客户端私钥时，在第一次安装 VPS **之前**，按[手工说明](docs/MANUAL.md)生成客户端密钥，只把客户端公开证书 me.pem 传至 VPS。使用同版已校验脚本执行 `bash install.sh --client-cert /root/router-me.pem`。此时导出包仅含 peer.pem 和 pair.key，请将它们放入路由器已有的私有密钥目录，再执行 `lq verify client /etc/lqudp/keys`。不要套用上面第 3 步的新建目录命令。

## 检查、停用和恢复

在 VPS 执行。前两项检查当前状态，第三项查看日志，最后一项只在确认需要停用时执行。

```sh
systemctl status lqudp --no-pager
ss -ulnp 'sport = :41178'
journalctl -u lqudp -n 60 --no-pager
# systemctl disable --now lqudp
```

先按[手工说明第 6 节](docs/MANUAL.md#restore-network)恢复路由器，再停用 VPS 服务。停用会撤销本项目的 lq0 设备与 ip lqudp 表，保留配置和密钥。若 `/etc/lqudp/installed-by-lq3` 记录 previous_forward=0，且确认其他服务不依赖转发，才可删除安装器创建的 `/etc/sysctl.d/90-lqudp.conf` 并执行 `sysctl -w net.ipv4.ip_forward=0`。从云安全组撤销项目端口规则。

## 协议及验证

- [协议说明](PROTOCOL.md) · [协议测试报告](TESTS.md) · [VPS 安装器测试](docs/DEPLOY-TESTS.md)
- [VPS 安装逻辑](vps/install.sh) · [systemd 单元](vps/lqudp.service) · [TUN 与 NAT](vps/net.sh)
- 安装包由 `python3 tools/build_installer.py` 从项目中选取 7 个文本文件合成。改动源码后要更新 README 中的校验值，再执行 `python3 tools/build_installer.py --check`。

LQ/3 是单对端实验协议。尚未经过独立安全审计或真实 ARM64 路由器与公网链路验证，无法保证不被识别或封锁。
