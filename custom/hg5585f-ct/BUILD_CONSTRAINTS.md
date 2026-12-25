# HG5585F-CT 自定义编译约束

## 当前网络拓扑约束

- 192.168.8.44 是跳板机，双网卡；其主网卡连接 ponwrt，用于从内网访问 ponwrt。
- 跳板机 192.168.8.44 的网关是 192.168.99.1，该地址是 ponwrt 的下级设备。
- 192.168.199.100 是 ponwrt 的 WAN IP。
- 实机分流、PPe 和 audit 打流统一使用测试客户端 `192.168.8.44`（主机名
  `ponclient`，`eth0=192.168.99.181/24`，`eth1=192.168.8.44/24`）。它的默认
  路由必须是 `default via 192.168.99.1 dev eth0`。不得再使用 `pve`
  （`192.168.8.2` / `vmbr3=192.168.99.100`）作为流量发生器。测试端 root
  密码只在会话中临时使用，禁止写入仓库、日志或构建产物。
- 排查 ponwrt 网络或 DNS 问题时，必须先区分跳板机、ponwrt WAN/LAN 与 ponwrt 下级设备三层，不得把 192.168.199.100 当作跳板机网关。

- 排查 ponwrt 网络或 DNS 问题时，必须先区分跳板机、ponwrt WAN/LAN 与 ponwrt 下级设备三层，不得把 192.168.199.100 当作跳板机网关。
- **禁止把 honk 编入固件**。后置脚本必须禁用 `honk`、`luci-app-honk`、`luci-i18n-honk-zh-cn`、`yq`、`btrfs-progs`、`kmod-fs-btrfs` 和 `luci-app-diskman_INCLUDE_btrfs_progs`（diskman 对 btrfs 的可选依赖会把它们重新拉回）。honk 关闭后 `v2ray-geoip`、`v2ray-geosite` 不再有依赖方，一并禁用。后置脚本还必须删除上游的 `files/usr/libexec/honk-ppe-gate.sh`、`files/usr/bin/sb-honk`（honk/sing-box 管理脚本）和 firewall4 的 `002-firewall4-add-honk-ppe-offload-gate.patch`（它只服务于 honk 的 PPE mark 门控），让 forward 链回到 fw4 默认的 `flow offload @ft`。生成的 `99-custom-settings` 要删除 `firewall.honk_ppe_gate` include，避免保留配置升级后 fw4 引用已不存在的脚本。设备上保留的 `/etc/honk`、`/etc/config/honk` 不再被任何进程使用。

## 1. 目的与适用范围

本文约束 ponwrt-5585F-ct 仓库中 HG5585F-CT 机型的定制编译。目标是在不修改上游原始源码的前提下，通过独立目录中的配置补丁和后置脚本复现定制固件，并在 CCS 上长期复用构建环境。

本约束仅适用于 custom/hg5585f-ct/ 内的文件以及由后置脚本生成的构建工作副本改动。适用机型只有 fiberhome_hg5585f-ct；原 GitHub Action build-zn504.yml 中的 AN7581 目标与通用配置是编译流程基准。

### 1.1 实机操作强制安全门禁

任何可能修改运行中路由器的 FE、GDM、PPe、NPU、QDMA、PON、Wi-Fi、防火墙、
路由、flash 或启动状态的操作，执行前必须逐项通过
[`LIVE_DEVICE_SAFETY.md`](LIVE_DEVICE_SAFETY.md) 的风险、地址、回滚、OOB
恢复和中止条件检查。

- 失败后只能人工拔电才能恢复的操作，禁止执行。
- 内存易失写不等于可回滚；恢复路径不得依赖被修改的网口、SSH、进程、CPU、
  中断或硬件块。
- 禁止在实机上用临时 `devmem` 绝对地址写寄存器。硬件写入必须使用已审查、
  默认关闭、带所有权/代次校验、超时和自动 `clear` 的内核测试接口。
- 地址必须由寄存器基址与源码符号偏移推导，先读旧值、单变量修改、验证读回。
- 每次实机操作前必须明确判断是否会造成 CPU hang、管理口失联、SoC 复位、
  看门狗失效、流量黑洞或启动失败；有一项未知即停止。

## 2. 源码变更边界

以下路径是唯一允许人工修改的仓库路径：

```text
custom/hg5585f-ct/
```

严禁直接编辑或提交对以下上游路径的修改：configs/、scripts/、package/、files/、target/、patches/、feeds.conf.default、.github/workflows/ 以及仓库中其他既有源码。发现上游缺陷时，必须在后置脚本中对构建工作副本做可重建的修改，并在此文档中说明，不得把修改固化进上游目录。

允许由编译工具生成的 .config、feeds/、.ccache/、dl/、staging_dir/、build_dir/、bin/、tmp/ 等文件只能存在于构建工作副本，不能提交到 Git 仓库。仓库必须保持 .gitignore 对这些产物的现有忽略规则。

## 3. Git 流程约束

所有变更必须先在 local checkout 完成、检查并提交，再推送到 GitHub：

```sh
git status --short
git diff --check
git add custom/hg5585f-ct
git commit -m "..."
git push origin master
```

CCS 上的源码只通过 Git 获取：

```sh
git clone https://github.com/bingbaga/ponwrt-5585F-ct.git
git fetch origin
git reset --hard origin/master
```

禁止使用 SSH 通道上传或下载源码、配置、脚本或缓存。代码与配置只能通过 Git 流转；SSH 只用于向 CCS 发送命令、检查状态、查看远程日志，以及把最终成品固件和日志下载到 local。禁止使用 scp、rsync、sftp 或 SSH MCP 上传/下载工具传输项目源码或构建缓存。

每次编译前必须记录 local commit 与 CCS 工作树 commit，并确认两者一致。禁止在 CCS 上直接修改源码、提交代码或使用 SSH 反向同步。remote 上的异常改动用 git fetch --force 与 git reset --hard origin/master 丢弃。

## 4. 编译基准

编译流程严格对齐 .github/workflows/build-zn504.yml，但只构建 HG5585F-CT：

1. 使用 GCC、glibc 和 make 的标准 OpenWrt/ImmortalWrt 构建路径，不切换 clang、musl 或其他工具链。
2. feeds 必须使用 feeds.conf.default 从 GitHub 拉取，并执行 ./scripts/feeds update -a 与 ./scripts/feeds install -a。
3. 基础配置使用 scripts/kconfig.pl + configs/an7581.config configs/release.config 生成 .config。
4. 按 workflow 移除 CONFIG_KERNEL_DEBUG_INFO_REDUCED，追加 workflow 中的 BTF、kprobe、BPF event 等内核选项，并启用 CONFIG_DEVEL=y 与 CONFIG_CCACHE=y。
5. 执行后置脚本 custom/hg5585f-ct/apply-customizations.sh 后，再运行 make defconfig、make download -jN、make -jN；失败时按 workflow 追加 make -j1 V=s。
6. 目标设备只保留 fiberhome_hg5585f-ct。最终固件从 bin/targets/airoha/an7581/ 中选取 HG5585F-CT 的 sysupgrade、recovery 与 manifest 文件，不打包其他机型。
7. 后置脚本可以删除构建工作副本中其他设备的 CONFIG_TARGET_DEVICE_*=y 配置，避免编译无关机型，但不得修改仓库内 configs/an7581.config。

8. 已知上游 feeds 中存在 qt5base 与 fwknopd 的 Kconfig 递归依赖告警；它们与 HG5585F-CT 定制无关，make defconfig 仍会生成配置，构建日志必须保留这些告警，不为此修改上游源码。

9. CCS 容器以 root 运行，GNU tar 的 configure 需要 FORCE_UNSAFE_CONFIGURE=1；该变量只作用于构建容器环境，不修改上游 Makefile。

10. 构建日志 05-build.log 只记录顶层和并行阶段的摘要；最终成功以 bin/targets/airoha/an7581 下的 HG5585F-CT 产物、manifest 与 06-verification.log 为准。

11. 刷入本机编译成品时必须保留配置：先备份 `/etc/backup.tar.gz` 与目标设备当前配置，再使用带保留配置语义的 sysupgrade 参数刷入；禁止使用会清除配置的默认覆盖方式。刷机前必须确认目标设备型号与 HG5585F-CT 固件匹配。

12. `scripts/customize.sh` 是原 GitHub Action 导入外部 Maofan 主题包的必要步骤，后置脚本必须执行它；不得把保留配置中的 Maofan 主题强制改成 Bootstrap，否则会掩盖包缺失问题。构建前必须验证 `maofan-data`、`luci-theme-maofan`、`luci-app-maofan` 三个包的配置与源码同时存在。

13. 必须启用 `nano`。必须导入并启用 `https://git.routeros.cc/david/supervisor-go.git` 提供的 `supervisord` 包，使用 procd init 脚本并设置开机自启；构建前必须验证 `CONFIG_PACKAGE_nano=y`、`CONFIG_PACKAGE_supervisord=y` 与 `package/supervisor-go/Makefile` 同时存在。
14. git.routeros.cc 认证只能由构建命令临时传入 `SUPERVISOR_GIT_USER`、`SUPERVISOR_GIT_PASSWORD` 环境变量。禁止把用户名、密码或带凭据 URL 写入仓库文件、commit、日志、manifest 或产物；后置脚本必须用临时 Git askpass helper 完成 HTTPS 拉取并在完成后删除。

15. 当 CCS 无法访问 git.routeros.cc 时，允许在 local checkout 中从私有仓库拉取 supervisor-go 源码，并把它作为构建工作副本的外部包导入 CCS；该例外仅限 supervisor-go 这一个包，仍禁止 SSH/SFTP 上传通用源码，凭据不得写入仓库、日志或产物。执行前必须先提交并推送本目录变更。

16. 必须编译 UPnP IGD 服务端 `miniupnpd-nftables` 与管理页面 `luci-app-upnp`。防火墙是 nftables/fw4，只能使用 nftables 变体，`miniupnpd-iptables` 必须保持未选中。构建前必须验证 `CONFIG_PACKAGE_miniupnpd-nftables=y` 与 `CONFIG_PACKAGE_luci-app-upnp=y`，最终 manifest 中必须同时存在 `miniupnpd-nftables`、`luci-app-upnp`，且不存在 `miniupnpd-iptables`。`files/etc/uci-defaults/99-custom-settings` 在首次启动时把 `upnpd.config.enabled` 设为 1，并把 `ext_allow_private_ipv4` 设为 1，因为本机型的 WAN 通常是私网地址，miniupnpd 默认拒绝为私网 WAN 建立端口转发。

17. 审计固件 ABI 必须为 v4，并与 `airoha-npu-audit` CLI 共用 `custom/hg5585f-ct/npu-fw/audit/npu_audit_abi.h`。必须编译 `kmod-airoha-npu-audit-acct`（源码在 `custom/hg5585f-ct/npu-fw/audit/acct`，由后置脚本复制到 `package/kernel/`），它把 conntrack 字节增量按每流记录写入 NPU 保留区 `0x84980000`，由 Core 4 聚合每主机正在使用的协议与端口。硬件转发的流在首包之后不再经过 CPU，conntrack 字节计数不完整，因此审计页不得展示每主机字节数；后置脚本必须断言 `CONFIG_PACKAGE_kmod-airoha-npu-audit-acct=y` 和 ABI 版本为 4，构建时必须通过 `audit_selftest.c` 的主机侧测试。

18. **主 NPU Wi-Fi 固件必须使用开源 `ClankerNPU` 固件**（禁止打包原厂闭源 98K 二进制 `en7581_MT7916_npu_rv32.bin`，包括旧版 `258208 B` / SHA-256 `c2ac0920cf8ba5cf9a3168335ab0557d04cf83afc5090b40afaff207c3140339`、`patch_tdma_lock.py` 修补版，以及 Linux 6.18.67 上游 `PKG_RELEASE:=5` 的 `98260 B` / SHA-256 `d74aa2f81214fda24725529a6000bb05c22c2da6f40dfd63f0c20ef067db08af`；以及原厂 `en7581_MT7916_npu_data.bin`、`2940 B` / SHA-256 `11013d492120f406586413bad2689305f2713da2f0ebdde21feaf03fc93b0e3a`）。源码仓库为 `https://github.com/bingbaga/hg5585f-npu-core.git` 的 `feat/an7581-mt7916-98k-compat` 分支（`COMPAT_98K=1`，构建需保持干净 `GITREV` 无 `-dirty`），预编译产物直接提交在 `custom/hg5585f-ct/npu-fw/clanker-98k/`（含 `SHA256SUMS` 与 `README.md`），PonWrt 构建完全自包含、不依赖外部 NPU 源码目录。`apply-customizations.sh` 必须在构建工作副本中覆盖 `package/firmware/airoha-en7581-mt7916-npu-firmware/files/`、校验 `SHA256SUMS`、拒绝原厂闭源哈希、断言包含 `ClankerNOPU` 开源版本标识、禁用仅针对原厂 98K 哈希的 `CONFIG_AIROHA_MT7916_TDMA_LENGTH_GUARD` / `CONFIG_AIROHA_MT7916_PIPELINE_ORDER` / `CONFIG_AIROHA_MT7916_TDMA_ENQUEUE_LOCK`（Linux 6.18.67 上游新增，默认 `y`）、将 `PKG_RELEASE` 升为 `8`（每次更新固件产物时递增）并执行 `cmp -s` 校验。Core 6 隧道卸载（`tunnel_core6`，独占 `0x84700000`）与 Core 4/5 审计（`npu_audit` ABI v4，流记录区 `0x84980000`）保持隔离，Core 7 释放进 AMP 热加载空闲核池（`998-90` `aux_cores_mask=0xf0`，harts 4–7 每核 16 KiB 对称栈位于 `0x84408000..0x84418000`）。
    - **防回退硬约束（2026-12-25 踩坑补充）**：
      - CCS 执行任何 `git reset --hard` 或切换 commit 后，**禁止手工散拷单个补丁或包跳过 `apply-customizations.sh`**，否则工作副本会被还原为上游 `PKG_RELEASE:=5` 的闭源原厂 98K，也会导致自定义包路径漂移（如 `package/airoha-npu-audit` vs `package/network/utils/airoha-npu-audit`）。必须重新执行 `custom/hg5585f-ct/apply-customizations.sh`。
      - `airoha-en7581-mt7916-npu-firmware` 属于机型 `DEVICE_PACKAGES`，**不会出现在通用 `ponwrt-airoha-an7581.manifest` 中**，仅凭通用 manifest 无法发现固件退回。每次构建后与刷机前，必须额外核对：
        1. 构建日志中必须出现 `Installing airoha-en7581-mt7916-npu-firmware (8)`（或当前递增版本），严禁为 `(5)`；
        2. `staging_dir/target-*/root-airoha/lib/firmware/airoha/en7581_MT7916_npu_*.bin` 的 SHA-256 必须与 `custom/hg5585f-ct/npu-fw/clanker-98k/SHA256SUMS` 完全一致；
        3. 刷机后在实机执行 `sha256sum /lib/firmware/airoha/en7581_MT7916_npu_*.bin` 二次确认。

## 5. 定制内容

- 将原版 package/luci-app-airoha-npu 替换为 https://github.com/Enceka/luci-app-airoha-npu 的 main 分支。当前固定 commit 为 `6bfd3877bae156ce6376cedf307259eccd1693b2`。替换发生在构建工作副本，并固定记录 commit。
- 确保 kmod-nft-tproxy 在最终 .config 中启用。
- 移除 Tailscale、Vantage、CPUFreq 与 TTYD 相关包和菜单入口。
- 特别移除 LuCI 路径 /cgi-bin/luci/admin/system/cpufreq；脚本不得删除 Airoha NPU 插件自身报告 CPU 频率所需的内核接口。
- 在构建工作副本中幂等注入来自 `czghzh/ponwrt@63e46786` 的 `fullconenat-nft` 补丁（`custom/hg5585f-ct/patches/fullconenat-nft/011-honour-port-range-and-flags.patch`、`012-avoid-quadratic-tuple-scans-and-lock-stalls.patch`），并将工作副本 `package/network/utils/fullconenat-nft/Makefile` 的 `PKG_RELEASE` 调整为 `5`（修复端口范围/flags 解析、除零与高并发 UDP 下的 $O(N^2)$ 自旋锁死锁；不修改上游仓库文件）。
- 在构建工作副本中幂等修改 `991-net-airoha-ppe-direct-cpu-programming-for-AN7581.patch` 的早期 bind rate 为 5 pps，并注入 `999-10-net-airoha-ppe-an7581-bind-rate.patch`，让最终执行的 `airoha_ppe_hw_init()` 对 AN7581 的全部 PPE 设置 L2B/L3 为 5 pps。原实现仅修改早期写入，随后会被通用初始化覆盖为 30 pps。修复同时覆盖重复初始化，其他 SoC 的通用初始化仍取 30 pps。
- 在构建工作副本中重写 `files/usr/libexec/ponwrt-net-tuning.sh`（保持 `0755` 可执行权限）、`files/etc/hotplug.d/iface/98-ponwrt-tuning` 与 `files/etc/uci-defaults/99-custom-settings`：恢复 HG5585F-CT 四核零冲突 IRQ 绑核（并吸收 `xhci-hcd -> CPU3` 与 `airoha_eth.[0-7]` 分核）、关闭常规网卡 RPS、保留 5GHz `phy1-ap0` 轻度 RPS/RFS（`rps_cpus=3`、`rps_flow_cnt=4096`）、关闭 `pon0` GRO、默认启用 `flow_offloading=1` / `flow_offloading_hw=1` / `packet_steering=0`，并移除对 Maofan 主题的 Bootstrap 覆盖（仍排除 Tailscale、Vantage、CPUFreq、TTYD）。
- 不合入 `czghzh/ponwrt@63e46786` 的 `mt76` 补丁 `135`（上游已有更完整的 `137`/`138`）和 `airoha_wed` 补丁 `997`（避免 `MTK_WED_PCIE_INT_CTRL=0` 在 `mtk_wed_stop()` 影响 L1 SER 的 `MT_INT_MCU_CMD` 投递）。
- 在构建工作副本中按顺序注入 Airoha 补丁 `999-08` 和 `999-09`。前者在策略出口独立复用同一代的正向候选，按需补建 Wi-Fi 或跨 GDM 的二层回程候选，后者让 ARM64 以单次 32 位写发布对齐的审计共享环索引，避免 Core 5 读到逐字节更新的中间值。
- 后置脚本必须有幂等性，重复执行不能产生重复配置或累积修改。

## 6. CCS 复用约束

CCS 项目根目录固定为 /data/app/ponwrt-5585f-ct，逻辑结构如下：

```text
/data/app/ponwrt-5585f-ct/
  compose.yaml                  # 仅首次创建，后续保持不变
  repo/                         # Git 工作树；只由 Git 更新
  artifacts/                    # 最终固件与日志
  volumes/
    build-cache/                # 命名卷挂载点：dl、staging_dir、build_dir、.ccache
```

必须复用已有的 ponwrt-hg5585f-ct-builder:local 镜像和项目专有容器。不得删除镜像、容器或缓存卷，不得执行 docker system prune、docker image prune 等广泛清理，也不得因为构建成功而回收环境。

源码、下载缓存、工具链、中间产物和 ccache 必须在容器重启后继续存在。后续迭代只执行：

```sh
git -C /workspace/repo fetch --force origin
git -C /workspace/repo reset --hard origin/master
```

工作树更新后只清理仓库意外新增的未跟踪文件，必须保留映射到缓存卷的 dl、staging_dir、build_dir、.ccache。若配置或工具链指纹变化，需要重建时，只能停止并重建本项目自己的容器，保留命名卷中的缓存，并记录原因。

## 7. 验证与交付

每次编译必须保存构建命令、镜像 ID、Git commit、工具链版本、退出状态、完整日志、固件 SHA256 和关键配置摘要。后置脚本退出后必须验证：

- .config 中 CONFIG_TARGET_DEVICE_airoha_an7581_DEVICE_fiberhome_hg5585f-ct=y；
- 禁用包的 Kconfig 为 not set；
- CONFIG_PACKAGE_kmod-nft-tproxy=y；
- CONFIG_PACKAGE_wireguard-tools=y 和 CONFIG_PACKAGE_luci-proto-wireguard=y（WireGuard 接口依赖 wg 命令和 netifd 协议脚本；kmod-wireguard 已随基础配置编入）；
- CONFIG_PACKAGE_xl2tpd=y（L2TP 客户端；LuCI 的 l2tp 协议界面随 luci-proto-ppp 已有，但依赖 xl2tpd 和 ppp-mod-pppol2tp）；
- CONFIG_PACKAGE_openvpn-openssl=y 和 CONFIG_PACKAGE_luci-proto-openvpn=y（OpenVPN 客户端，OpenSSL 加密后端，libopenssl 已在基础配置中；LuCI 的 openvpn 接口协议由 luci-proto-openvpn 提供）；luci-proto-openvpn 使用 custom/hg5585f-ct/luci-proto-openvpn 下的自研精简版替换上游包：只保留连接和路由两组字段，支持导入 .ovpn、直接粘贴证书和填写用户名密码，可选择是否接收服务端推送路由、是否由隧道接管默认路由（不接管时通过 /etc/hotplug.d/openvpn/90-ovpn-default-route 删除 netifd 因 route-gateway 加入的隧道默认路由）；
- 构建工作副本中的 package/luci-app-airoha-npu/Makefile 指向 Enceka 仓库；
- 最终 manifest 中包含 miniupnpd-nftables 和 luci-app-upnp，不包含 miniupnpd-iptables；
- 最终固件内 `lib/firmware/airoha/en7581_MT7916_npu_rv32.bin` 与 `en7581_MT7916_npu_data.bin` 的 SHA-256 与 `custom/hg5585f-ct/npu-fw/clanker-98k/SHA256SUMS` 一致，且不是原厂闭源 98K 哈希（含 `ClankerNOPU` 标识）；
- 最终固件中没有 tailscale、vantage、cpufreq、ttyd 安装包；
- 最终只发布 HG5585F-CT 的固件文件。

最终成品固件与日志可以通过 SSH 从 CCS 下载到 local output 目录；源码、配置、脚本、构建中间产物和缓存不得通过 SSH 传输。

## 8. CCS 构建工作区纪律

CCS 上的构建工作区（容器 `ponwrt-5585f-ct-builder` 内的 `/workspace/repo`）只能以 git 为准，禁止在 CCS 上直接编辑文件后再编译、出包或刷机。

- 每次构建前必须先把工作区对齐到远端分支，丢弃所有本地修改：

  ```
  cd /workspace/repo
  git fetch origin exp/master1214
  git reset --hard origin/exp/master1214
  ```

  然后再运行 `custom/hg5585f-ct/apply-customizations.sh`、`make defconfig` 和 `make`。后置脚本生成的文件属于构建产物，不在 git 里，由脚本每次重新生成。
- 需要在 CCS 上做临时试验时可以修改，但试验结束后必须再次执行上面的 `git reset --hard`；有效的修改必须先提交并推送到 `exp/master1214`，再重新执行完整的构建流程。
- 构建日志、镜像和哈希以 git 提交号为准；任何本地修改状态下编出的镜像都不得刷机。
- 新增或修改内核补丁后，重编内核的同时必须清理并重编 `package/kernel/linux`、`package/kernel/mt76`、`package/kernel/mac80211`、`package/kernel/gpio-button-hotplug`，并在刷机后检查 module compat 错误和各模块的 vermagic 一致。

## 9. 失败处理

Git 状态不一致、目标仓库不可访问、CCS 镜像缺失、构建失败、关键验证失败或产物缺失时必须停止，不得通过修改上游源码绕过问题。日志和 CCS 工作区必须保留以便诊断。
