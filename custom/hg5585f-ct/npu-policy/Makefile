include $(TOPDIR)/rules.mk

PKG_NAME:=npu-policy
PKG_RELEASE:=6

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)

include $(INCLUDE_DIR)/package.mk

define Package/npu-policy
  SECTION:=net
  CATEGORY:=Network
  TITLE:=AN7581 PPe-first policy routing
  DEPENDS:=+nftables-json +ip-full
  DEFAULT:=y
endef

define Package/npu-policy/description
Declarative IPv4 policy routing with nftables first-packet classification and AN7581 PPe-first one-way hardware FOE offload.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
endef

define Package/npu-policy/conffiles
/etc/config/npu_policy
endef

define Package/npu-policy/install
	$(INSTALL_DIR) $(1)/usr/sbin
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
	$(INSTALL_BIN) ./probes/ppe-one-way-probe.sh $(1)/usr/libexec/npu-policy/ppe-one-way-probe.sh
endef

$(eval $(call BuildPackage,npu-policy))
