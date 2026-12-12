include $(TOPDIR)/rules.mk

PKG_NAME:=npu-policy
PKG_RELEASE:=2

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)

include $(INCLUDE_DIR)/package.mk

define Package/npu-policy
  SECTION:=net
  CATEGORY:=Network
  TITLE:=AN7581 stateless NPU policy PoC
  DEPENDS:=+nftables-json +ip-full
  DEFAULT:=y
endef

define Package/npu-policy/description
Declarative destination-prefix policy for AN7581 NPU Core 6 with nftables fail-open.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./npu-policy-netlink.c $(PKG_BUILD_DIR)/
	$(CP) ./npu_policy_abi.h $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) -I$(PKG_BUILD_DIR) \
		-Wall -Wextra -Werror \
		$(PKG_BUILD_DIR)/npu-policy-netlink.c -o $(PKG_BUILD_DIR)/npu-policy-netlink
endef

define Package/npu-policy/conffiles
/etc/config/npu_policy
/etc/npu-policy/lists/
endef

define Package/npu-policy/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/npu-policy-netlink $(1)/usr/sbin/npu-policy-netlink
	$(INSTALL_BIN) ./files/usr/sbin/npu-policyctl $(1)/usr/sbin/npu-policyctl
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/npu-policy $(1)/etc/init.d/npu-policy
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/npu_policy $(1)/etc/config/npu_policy
	$(INSTALL_DIR) $(1)/etc/npu-policy/lists
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	printf '/etc/npu-policy/lists/\n' > $(1)/lib/upgrade/keep.d/npu-policy
	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) ./files/usr/libexec/rpcd/luci.npu_policy $(1)/usr/libexec/rpcd/luci.npu_policy
	$(INSTALL_DIR) $(1)/usr/libexec/npu-policy
	$(INSTALL_BIN) ./probes/ppe-probe.sh $(1)/usr/libexec/npu-policy/ppe-probe.sh
	$(INSTALL_BIN) ./probes/ppe-one-way-probe.sh $(1)/usr/libexec/npu-policy/ppe-one-way-probe.sh
endef

$(eval $(call BuildPackage,npu-policy))
