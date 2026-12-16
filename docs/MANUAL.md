# LQ/3 手工部署与维护

如果已按 [README](../README.md) 一键安装 VPS，请勿再次执行本文的手工安装和配对步骤。文中所有文件路径与命令均以项目根目录为起点。

这是单台路由器到单台 VPS 的实验性 UDP 三层隧道。Mac 连接家中 Wi-Fi 即可。默认方案只为指定 Mac 选择 IPv4 出口，其他终端和路由器本机保持原有路由。代码可查阅、编译和测试，尚未经过独立密码学审计、真实跨网验证或路由器实测。没有预置密钥或可执行文件。

**先读** `PROTOCOL.md` 了解设计、开源参考与限制，`TESTS.md` 有实测结果。在准备好两端程序与凭据后，先做第 3 步的 `check`，通过后再启用转发。若网络无法到达该 VPS 的 UDP 端口，更换加密算法也无法恢复可达性。仅用于自己管理的设备与网络连接，注意所在地的适用规定。

### 升级注意事项

LQ/3 和 LQ/2 的报文格式、会话密钥、握手步骤与 MTU 都不同，必须同步更新两端。新版不接受旧版本数据包，也没有自动回退。若已经部署 LQ/2，先用旧版文档和脚本从局域网控制台撤销旧策略及旧防火墙配置，并停止两端服务。保存旧程序和密钥的离线备份。仅替换程序、脚本、服务单元，不要重复建立账号或覆盖原私钥。可沿用符合新权限检查的密钥，建议在测试完毕后重新配对。恢复旧版也要同时恢复两端。若从未装过旧版，直接按下文操作。

新版默认约束单台指定设备。它禁止这台设备从 br-lan 经其他转发接口直接访问公网，也会影响该设备跨 VLAN、跨子网访问。Lua、UCI 或内核模块经过厂商定制的固件不一定适用。需要访问其他子网时先在隔离环境评估。不要在没有备用管理通道的情况下远程改变路由器防火墙。

## 0　适用条件与恢复准备

- VPS 示例按 Debian 12/13 或 Ubuntu 24.04、systemd、独立 IPv4 出口、nftables、可访问 `/dev/net/tun` 编写。专用 VPS 更容易核对转发规则。VPS 若已运行 Docker、UFW、其他 VPN 或采用多网卡，先核对现有转发策略。脚本不会清除原有防火墙。
- 主路由运行 64 位 ARM Linux，`uname -m` 应为 `aarch64`。以下假定 OpenWrt firewall4、网络接口 `br-lan`、区域 `lan` 和 `wan`，IPv6 出口也在 wan 区域，路由表 186、优先级 11301 和 11302、网卡名 lq0、子网 10.77.39.0/30 均空闲。多 WAN、旁路由、访客 VLAN、PBR 等需要调整脚本。启用前关闭软件、硬件流量卸载并核对其他分流插件。脚本会检查 firewall4 的两项标准卸载开关，无法识别厂商的全部加速组件。
- 在 OpenWrt 给 Mac 绑定一个固定的 DHCP 地址。以路由器租约里看到的 Wi-Fi 地址为准，Mac 的专用 Wi-Fi 地址选固定，避免轮换。示例 `192.168.1.40` 和 `02:11:22:33:44:55` 必须替换。保留另一台局域网管理设备或有线控制台。先从 LuCI 下载配置备份，确保没有未保存的防火墙改动。
- 两端校时。示例 UDP 端口 41178。VPS 云安全组及主机防火墙需允许该端口入站，能限定家庭公网来源时可限定。密钥通过已核验主机指纹的 SSH 通道传递。不要上传私钥到聊天、代码仓库或公用构建服务。
- 建议先在临时 Linux 环境编译。以下命令按所在设备分别执行，VPS 安装及路由器命令使用 root。Mac 可作为 SSH 管理终端。

## 1　编译

在 VPS 解压项目并进入源码根目录。先确认系统时间和 TUN。

```sh
date -u
test -c /dev/net/tun
apt-get update
apt-get install -y build-essential libssl-dev libsodium-dev iproute2 nftables openssl python3
make
make test
python3 tests/policy.py
# 可选，约一分钟，包含 40 秒静默断网
python3 -B tests/soak.py
```

在有 Docker BuildKit 的 Linux amd64/arm64 主机或 Mac 的 Docker Desktop 进入同一个源码目录。这个构建不依赖路由器固件里是否开启了 OpenSSL DTLS。构建阶段会在容器内执行 Linux 测试，随后让 ARM64 客户端与本机回环服务端握手。amd64 构建机利用 QEMU 运行该客户端。只有构建通过才会导出文件。

```sh
sh build-router.sh
```

若路由器已具备与固件相符的原生编译环境及完整 OpenSSL 3（含 DTLS）和 libsodium 开发库，也可原生 make。静态版需定期重建来纳入加密库的安全更新。不要把 VPS 上普通 make 生成的 x86 程序复制给 ARM64 路由器。

构建脚本会把安装所需的六个文件集中放在 dist 目录。用 SSH 把这六个文件传给路由器。Mac 在构建目录可执行如下命令，替换实际地址。旧版 Dropbear 不提供 SFTP 时可用如下 tar 管道。

```sh
R=root@192.168.1.1
ssh "$R" 'umask 077; mkdir /tmp/lq-install'
COPYFILE_DISABLE=1 tar -cf - -C dist lq-arm64 SHA256SUMS keygen.sh lqudp.init lq-route lq-fw |
  ssh "$R" 'cd /tmp/lq-install && tar -xf -'
```

## 2　生成两套独立身份

在 VPS 项目根目录准备服务账号与服务端密钥。只执行一次，若已有同名账号或目录请先检查。`pair.key` 是双方共享的 32 字节随机外层密钥。每个路由器使用独立的一套。

```sh
set -e
umask 077
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin lqudp
install -d -m 750 -o root -g lqudp /etc/lqudp
sh keygen.sh server /etc/lqudp/keys
openssl rand -out /etc/lqudp/keys/pair.key 32
install -m 755 lq /usr/local/bin/lq
install -D -m 755 vps/net.sh /usr/local/libexec/lq-net
install -m 644 vps/lqudp.service /etc/systemd/system/lqudp.service
```

在 OpenWrt 安装与当前固件内核版本匹配的组件。出现包冲突时先确认固件软件源，勿强制覆盖。下方 `203.0.113.20` 仅为文档示例地址，必须换成 VPS 的公网 IPv4。

```sh
set -e
cd /tmp/lq-install
uname -m
sha256sum -c SHA256SUMS
if command -v apk >/dev/null; then
    apk -U add kmod-tun ip-full openssl-util
else
    opkg update
    opkg install kmod-tun ip-full openssl-util
fi
test -c /dev/net/tun
umask 077
mkdir -m 700 /etc/lqudp
cp lq-arm64 /usr/bin/lq
cp lq-route lq-fw /usr/sbin/
cp lqudp.init /etc/init.d/lqudp
chmod 755 /usr/bin/lq /usr/sbin/lq-route /usr/sbin/lq-fw /etc/init.d/lqudp
echo '203.0.113.20' > /etc/lqudp/server.ip
sh keygen.sh client /etc/lqudp/keys
```

通过 Mac 上已核验的 SSH 连接交换公钥证书和外层共享密钥。以下以两台主机都支持 root SSH 为例。若 VPS 只允许普通账号登录，使用已有的受控 sudo 通道读写对应文件，无需为此启用 root 远程登录。两端的 `key.pem` 始终保留在本机。逐项核对输出指纹与另一端生成时的一致。

```sh
set -e
set -o pipefail
R=root@192.168.1.1
V=root@203.0.113.20
ssh "$R" 'cat /etc/lqudp/keys/me.pem' | ssh "$V" 'umask 077; cat > /etc/lqudp/keys/peer.pem'
ssh "$V" 'cat /etc/lqudp/keys/me.pem' | ssh "$R" 'umask 077; cat > /etc/lqudp/keys/peer.pem'
ssh "$V" 'cat /etc/lqudp/keys/pair.key' | ssh "$R" 'umask 077; cat > /etc/lqudp/keys/pair.key'
for host in "$R" "$V"; do
  ssh "$host" 'cd /etc/lqudp/keys && test "$(wc -c < pair.key)" -eq 32 && openssl x509 -in peer.pem -noout -fingerprint -sha256'
done
```

## 3　先验证加密通道，不改任何路由

在 VPS 前台运行。echo 只响应经双重认证的 LQ 检查，不提供通用 UDP 回显。

```sh
chown -R lqudp:lqudp /etc/lqudp/keys
runuser -u lqudp -- /usr/local/bin/lq verify server /etc/lqudp/keys
runuser -u lqudp -- /usr/local/bin/lq echo 0.0.0.0 41178 /etc/lqudp/keys
```

在 OpenWrt 检查。应看到 `OK LQ/3 DTLSv1.2 ... peer-pinned`。verify 仅在本地检查证书、有效期、角色、密钥文件权限、长度及公钥配对。核对本端 own 和对端 peer 的指纹。check 要求加密握手通过、双向 1252 字节 UDP 载荷通过以及随机挑战的两端确认。成功输出含 UDP=1252。不能据此判断网页访问、DNS 分流、公网 NAT 或长期可达性。失败时先查 IP、端口、两端时钟、密钥长度、证书指纹和权限。单个端口只服务一个对端，运行正式 client 后不能并行 check。

```sh
lq verify client /etc/lqudp/keys
lq check "$(cat /etc/lqudp/server.ip)" 41178 /etc/lqudp/keys
```

返回 VPS 用 Ctrl+C 结束 echo，确认端口空闲。

## 4　开启 VPS 转发与 OpenWrt 隧道

在 VPS 检查出口网卡及现有策略。将 `eth0` 改为路由查询中 dev 后的真实网卡名。先记录原 ip_forward 值。开启转发影响整台主机，Linux 可能重设部分 IPv4 配置，需先评估其他服务的影响。以下仅在明确需要开启转发的专用机器上执行。

```sh
ip -4 route get 1.1.1.1
sysctl net.ipv4.ip_forward
nft list ruleset
echo 'WAN=eth0' > /etc/lqudp/vps.conf
sysctl -w net.ipv4.ip_forward=1
systemctl daemon-reload
systemctl start lqudp
systemctl status lqudp --no-pager
ip -4 address show dev lq0
nft list table ip lqudp
```

VPS 只创建独立的 `ip lqudp` 表。若其他防火墙默认拒绝转发，需要在现有防火墙中允许 lq0 到指定出口、源为 10.77.39.2 的 IPv4 转发和相应的已建立连接返回。不要清空防火墙。不要使用与现有私网地址重叠的 10.77.39.0/30。

在 OpenWrt 启动后台服务并检查隧道。先不接管 Mac。

```sh
/etc/init.d/lqudp start
sleep 3
logread | grep -i lqudp | tail
ping -c 3 10.77.39.1
```

看到 `tunnel ready` 且 ping 成功后再继续。若日志已认证但 ping 不通，核对 VPS 的 input 与 OpenWrt 的 output 规则。`ping` 只验证隧道内端点，外网出口要单独测。

<a id="select-mac"></a>

## 5　选择一台 Mac

Mac 上记录原 DNS 设置。将 Wi-Fi 的 DNS 指向你信任的公网 IPv4 解析器，避免把 DNS 发给本地路由器。示例使用 1.1.1.1 和 1.0.0.1。若原来是手工 DNS，退出时必须恢复原值。

```sh
networksetup -getdnsservers "Wi-Fi"
sudo networksetup -setdnsservers "Wi-Fi" 1.1.1.1 1.0.0.1
```

在 OpenWrt 执行。启用 guard 时，对选中 Mac 的直连转发和本机 53 端口解析施加限制。防火墙先于选路安装，期间这台 Mac 可能短时断网。旧版的 on 模式已移除。启动前先确认同一台机器的地址和 MAC，防止影响他人。

```sh
SRC=192.168.1.40
WIFI_MAC=02:11:22:33:44:55
lq-fw guard "$SRC" "$WIFI_MAC" && lq-route on "$SRC"
lq-fw status
lq-route status
ip -4 route get 1.1.1.1 from "$SRC" iif br-lan
ip -4 rule show
nft list chain inet fw4 lq3_forward
nft list chain inet fw4 lq3_dns
```

预期路由结果含 `dev lq0`。指定 IPv4 源按表 186 转发，失败时由下一条 prohibit 规则拒绝回退。独立的 nftables 规则在优先级 -15 检查经过 br-lan 的转发，按 MAC 限制 IPv6、按 IP 或 MAC 限制其他出口、限制访问路由器本机 DNS。访问同网段设备和路由器管理地址通常无需跨网段转发。状态命令只是初步检查。停止旧连接、重新连接 Wi-Fi，防止已建立的直连会话或流量卸载干扰测试。在 Mac 和 VPS 分别执行 `curl -4 https://api.ipify.org`，核对 IPv4 出口相同。此操作会把出口 IP 暴露给该查询服务，也可换成自己管理的测试站点。在 Mac 执行 `curl -6 --max-time 6 https://api64.ipify.org`，guard 模式下应无法通过当前 Wi-Fi 直达 IPv6。还应检查其他设备的出口没有变化。另一个网卡、外部代理、其他 WAN 区域、私密转送、旧连接和更早的放行规则都可能改变结果。守护规则不能保证零泄漏。

验证后若需开机启用，在 VPS 确认文件名未占用后写入 `/etc/sysctl.d/90-lqudp.conf`，内容为 `net.ipv4.ip_forward=1`，再执行 `systemctl enable lqudp`。在 OpenWrt 执行 `echo 192.168.1.40 > /etc/lqudp/source.ip`（替换为实际 IP）和 `/etc/init.d/lqudp enable`。防火墙配置本身在运行 lq-fw 时已保存。重启后复核路由、DNS 和出口。

### 模拟断线的验收条件

从另一台管理设备操作。先在 Mac 关闭已有连接，再在路由器执行 /etc/init.d/lqudp stop。确认 lq-fw status 仍显示保护链存在，并观察所选 Mac 新建的公网 IPv4 和 IPv6 连接都失败、其他终端照常工作。若未配置开机分流，重新启动服务后再手工执行 lq-route on 和同一个内网 IP。若任何流量直连，停止用它处理敏感数据。MAC 与 IP 同时变化、另一张网卡、旁路由、同网段代转、其他 DNS 代理、卸载或厂商防火墙都可能超出保护边界。

<a id="restore-network"></a>

## 6　恢复网络

若 Mac 断网，从路由器本地控制台、其他 LAN 设备或仍可用的 LAN SSH 执行。先撤销选路、停止隧道，最后手工解除持久防火墙保护。只停止服务会保留阻断，直到 lq-fw off 成功。

```sh
rm -f /etc/lqudp/source.ip
lq-route off
/etc/init.d/lqudp disable
/etc/init.d/lqudp stop
lq-fw off
```

若 Mac 原来自动获得 DNS，可执行 `sudo networksetup -setdnsservers "Wi-Fi" Empty`。若原来手动填写，恢复之前记录的地址。VPS 执行 `systemctl disable --now lqudp`，核对 `nft list tables` 和 `ip link`。仅在确认是本项目新建、且没有其他服务依赖时，移除本项目 sysctl 文件，把 ip_forward 恢复为原值，并关闭云防火墙中为项目新增的端口规则。不要删除其他项目的配置。

### 诊断

| 现象 | 首先检查 |
|---|---|
| verify 失败 | 目录 700、私钥与 pair.key 为 600，文件属主与进程一致。检查证书角色、有效期及时钟 |
| 加密握手失败 | 两端需一致使用 LQ/3，核实证书指纹与共享密钥，确保 VPS 没有其他客户端占用 |
| path check timeout | 小包握手可能已经通过，双向 1252 字节 UDP 载荷或后续确认未通过。排查链路 MTU 与丢包 |
| ping 隧道通但无法上网 | 检查 VPS 转发、出口接口和 NAT，路由器 lq-route status、fw4 的 lq3 区域与 DNS |
| 防火墙拒绝安装 | 检查固件的 /etc/nftables.d 自动包含、未保存的 UCI 修改、流量卸载及旧版规则。不要跳过保护直接改路由 |

## 7　维护

证书有效期 365 天。到期前在新目录重建对应密钥对，验证指纹并同步对端的 peer.pem。密钥泄漏时同时更换双方的 pair.key 和受影响证书，并重启两端。没有集中撤销服务。请勿将任何包含密钥的目录打包给第三方。
