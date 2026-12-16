# VPS 一键部署脚本测试记录

2026-12-17 · Linux x86_64 · Bash · OpenSSL 3 · libsodium

| 测试 | 结果 | 边界 |
|---|---|---|
| 单文件构建与比对 | 通过 | 重新生成后与仓库中的安装脚本、校验文件及 README 摘要一致 |
| 复制 README 整行运行 | 通过 | 本地模拟 curl 下载，正常文件转入自检，改动一个文件后拒绝执行 |
| 实际编译与认证 | 通过 | 临时密钥、真实本机 UDP、双向证书认证、1252 字节路径确认、导出包解包校验 |
| 首次安装和再次安装 | 通过 | 模拟包管理、系统账户、TUN、systemd 与 nftables。检查服务监听进程、保留原密钥和导出文件权限 |
| 异常回滚 | 通过 | 模拟 UDP 端口占用、地址段冲突、启动失败和健康检查失败，检查临时配置清理和转发状态还原 |
| 自带客户端证书 | 通过 | 导出包不含客户端私钥，部署前已启用的转发设置保持不变 |

测试环境没有真实 VPS、systemd 管理权限、TUN 和云防火墙。测试没有在公网安装服务。OpenWrt 配对仍需在自己的设备上确认。协议本身的实测范围见 [TESTS.md](../TESTS.md)。

## 在具备编译依赖的 Linux 主机上复查

用普通用户在项目根目录执行。模拟安装脚本拒绝使用 root 运行，无需授予系统管理权限。

```bash
python3 tools/build_installer.py --check
sha256sum -c install.sh.sha256
bash install.sh --self-test
python3 tests/one_line.py
python3 tests/vps_install.py
```
