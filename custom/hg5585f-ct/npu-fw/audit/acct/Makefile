include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=airoha-npu-audit-acct
PKG_RELEASE:=2
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define KernelPackage/airoha-npu-audit-acct
  SUBMENU:=Network Devices
  TITLE:=Airoha NPU audit flow accounting
  DEPENDS:=@TARGET_airoha +kmod-nf-conntrack
  FILES:=$(PKG_BUILD_DIR)/airoha_npu_audit_acct.ko
  AUTOLOAD:=$(call AutoLoad,90,airoha_npu_audit_acct,1)
  KCONFIG:=
endef

define KernelPackage/airoha-npu-audit-acct/description
  Publishes per-flow conntrack byte deltas to the Airoha NPU audit
  firmware so Core 4 can aggregate real LAN-host traffic. The module
  only runs while the auditor enables it through debugfs.
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

$(eval $(call KernelPackage,airoha-npu-audit-acct))
