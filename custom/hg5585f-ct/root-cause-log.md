# Maofan 主题缺失根因记录

## 现象

设备保留配置升级后，`luci.main.mediaurlbase` 仍为 `/luci-static/maofan`，但 LuCI 报错：
`No such file or directory: /usr/lib/lua/luci/view/themes/maofan/header.htm`。

## 证据链

1. 本地 `configs/release.config` 中明确存在 `CONFIG_PACKAGE_luci-theme-maofan=y`、`CONFIG_PACKAGE_maofan-data=y`、`CONFIG_PACKAGE_luci-app-maofan=y`。
2. 当前构建流程在 `custom/hg5585f-ct/apply-customizations.sh` 中重新执行 `scripts/kconfig.pl + configs/an7581.config configs/release.config > .config`，然后执行 `make defconfig`。
3. 现有 manifest `output/hg5585f-ct/ponwrt-airoha-an7581.manifest` 中没有 maofan 相关包。
4. 当前设备的 `apk info -vv` 与文件系统均未找到 maofan 主题包或模板。

## 根因

原 GitHub Action 在配置前执行 `scripts/customize.sh`，该脚本会从 `huladabang/luci-theme-maofan` 导入 `maofan-data`、`luci-theme-maofan`、`luci-app-maofan` 三个包到构建工作副本。`configs/release.config` 只负责启用这些 Kconfig 选项，并不包含源码。

HG5585F-CT 后置脚本为了同时执行原脚本的 Tailscale/TTYD 修补与 Airoha NPU 替换，只复刻了部分逻辑，漏掉了执行 `scripts/customize.sh`。因此 `make defconfig` 时这些包没有 Makefile，`CONFIG_PACKAGE_*=y` 被静默丢弃，manifest 和固件中都没有 Maofan。

## 修复方向

在生成 .config 后、替换 Enceka NPU 插件前调用仓库自带的 `scripts/customize.sh`，让外部 Maofan 包先进入构建工作副本，随后再做本定制的裁剪。保留配置中的 Maofan 设置应继续生效，无需改回 Bootstrap。
同时增加构建前强校验：`maofan-data`、`luci-theme-maofan`、`luci-app-maofan` 的配置项和 Makefile 必须同时存在，避免 Kconfig 静默丢弃再次发生。
## 后续新增约束

新增 nano 与 supervisor-go 包，并把私有仓库认证限定为构建时环境变量传入，源码在构建工作副本导入，不写入 Git 仓库。
