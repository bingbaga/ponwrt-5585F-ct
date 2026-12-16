include $(TOPDIR)/rules.mk

# Vendored replacement for the feed's luci-proto-openvpn: a client-only form
# with inline certificates, username/password and pushed-route handling.
LUCI_TITLE:=LuCI support for OpenVPN (simplified client)
LUCI_DEPENDS:=+openvpn-openssl
LUCI_PKGARCH:=all

PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=Apache-2.0

include $(TOPDIR)/feeds/luci/luci.mk

$(eval $(call BuildPackage,luci-proto-openvpn))
