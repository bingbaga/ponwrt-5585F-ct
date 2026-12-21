include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-npu-audit-acct
PKG_RELEASE:=1

include $(INCLUDE_DIR)/kernel.mk

define KernelPackage/airoha-npu-audit-acct
  SUBMENU:=Network Devices
  TITLE:=Airoha NPU audit flow accounting
  DEPENDS:=@TARGET_airoha +kmod-nf-conntrack
  FILES:=$(PKG_BUILD_DIR)/airoha_npu_audit_acct.ko
  AUTOLOAD:=$(call AutoProbe,airoha_npu_audit_acct)
endef

define KernelPackage/airoha-npu-audit-acct/description
  Publishes per-flow conntrack byte deltas to the Airoha NPU audit
  firmware so Core 4 can aggregate real LAN-host traffic. The module
  only runs while the auditor enables it through debugfs.
endef

$(eval $(call KernelPackage,airoha-npu-audit-acct))
