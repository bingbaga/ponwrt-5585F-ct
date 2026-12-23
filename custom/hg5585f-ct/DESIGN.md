# HG5585F-CT 自定义编译设计

## 意图

在保持 PonWrt 上游源码不被入侵的前提下，用独立目录管理 HG5585F-CT 的定制项，按照现有 AN7581 GitHub Action 的编译路径，在 CCS 上生成可复现的定制固件，并让后续迭代复用已有构建环境与缓存。

## 目标与非目标

目标：独立配置与后置脚本；仅构建 HG5585F-CT；替换 Airoha NPU LuCI 插件；启用 nft-tproxy；移除 Tailscale、Vantage、CPUFreq、TTYD 与 /cgi-bin/luci/admin/system/cpufreq；代码严格走 Git；成品可经 SSH 回传；CCS 环境复用。

非目标：不修改 AN7583；不重构上游 workflow；不修改上游目录中的源码；不生成其他机型固件；不把构建中间产物提交进 Git。

反目标：直接在 CCS 上编辑源码；用 SSH/SFTP 同步代码或配置；每次迭代删除容器或缓存；为了绕过编译错误而改动上游源码。

## 约束

全部硬约束见 BUILD_CONSTRAINTS.md。其中最关键的是：local 先提交并推送，CCS 只通过 Git 获取；SSH 只执行命令；禁止入侵源码；容器、下载缓存、工具链和 ccache 必须长期复用。

## 方案

### 方案 A：修改上游配置和源码

直接修改 configs/release.config、package/luci-app-airoha-npu、files/ 等目录。实现直接，但会入侵源码并让定制项与上游更新冲突，违反本任务约束，因此不采用。

### 方案 B：独立定制目录加后置脚本

在 custom/hg5585f-ct/ 中维护配置补丁、后置脚本和文档。脚本在构建工作副本中执行，修改 .config、替换插件、裁剪不用的预置文件并清理产物。这样 Git 历史清晰，上游源码保持不变，可重复执行，适合持续迭代。采用此方案。

### 方案 C：维护独立 fork

单独维护整套源码 fork，自由度最高，但需要持续同步上游且增加维护成本，不符合当前仓库内最小改动的目标，因此不采用。

## 实现结构

```text
custom/hg5585f-ct/
  BUILD_CONSTRAINTS.md        # 编译、Git 与 CCS 复用硬约束
  DESIGN.md                   # 本设计
  config-patches/             # 仅供后置脚本读取的 Kconfig 片段
  apply-customizations.sh     # 幂等后置脚本，只在构建工作副本改动
```

后置脚本接收构建根目录参数，默认当前目录为 OpenWrt 源码根。它必须在检查到 configs/an7581.config、configs/release.config 和 scripts/kconfig.pl 后才执行，防止误用于其他目录。

## CCS 构建结构

首次在远程 /data/app/ponwrt-5585f-ct 创建项目，使用已有 ponwrt-hg5585f-ct-builder:local 镜像。Git clone 到 repo/，固件与日志写入 artifacts/，构建缓存放在专用命名卷中。容器保持可复用状态；后续迭代只更新 Git 工作树并重新执行后置脚本与 make。

## 构建顺序

1. local 提交并推送。
2. CCS 用 Git 拉取指定 commit。
3. 安装 feeds。
4. 按 workflow 合成 .config 并做同样的内核参数调整。
5. 执行后置脚本。
6. make defconfig、make download、make，失败时单线程详细输出。
7. 验证配置、安装包与产物，写入日志。

## 构建检查要点

实现计划必须回答以下问题，答案必须来自本设计或约束文档：

1. 如何保证 Vantage、Tailscale、CPUFreq、TTYD 即使被其他配置片段重新启用，也会在 make defconfig 前被强制关闭？
2. 如何验证 `/cgi-bin/luci/admin/system/cpufreq` 对应的 LuCI 菜单项被移除，同时保留 Airoha NPU 状态页？
3. 如何固定 Enceka 插件版本并保证重复执行脚本不会累积修改？
4. 如何在 Git commit 推送之后才让 CCS 获取代码，并验证 remote commit 与 local commit 一致？
5. 如何确认容器、下载缓存、工具链、中间产物和 ccache 在重启后仍然存在？
6. 如何只产出 HG5585F-CT 固件，并在日志中证明禁用的包没有进入最终镜像？

## 未由设计指定的实现细节

脚本实现可以使用配置片段和幂等 sed/Python 操作；这些具体方式属于实现细节。不得改变约束边界、编译基准或定制目标。
最终固件与日志可以通过 SSH 下载到本机 output 目录；源码、脚本、配置和缓存只能走 Git 与容器卷。
