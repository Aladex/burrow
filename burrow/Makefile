# SPDX-License-Identifier: MIT
# Copyright 2026 Andrey Aleksandrov <aladex@gmail.com>

include $(TOPDIR)/rules.mk

PKG_NAME:=burrow
PKG_VERSION:=0.0.0
PKG_RELEASE:=1
PKG_MAINTAINER:=Andrey Aleksandrov <aladex@gmail.com>
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/burrow
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=burrow multi-provider WireGuard client (core)
  URL:=https://github.com/Aladex/burrow
  PKGARCH:=all
# Placeholder dependency: the full list (curl, ip, kmod-wireguard, the ucode
# modules, rpcd, wireguard-tools) moves in with the core code, when there is
# code to need it. Until then `+ucode` is what common.uc runs on.
  DEPENDS:=+ucode
endef

define Package/burrow/description
The provider-independent core of burrow, a multi-provider WireGuard client
for OpenWrt: instances, interface generation, routing, kill switch, IPv6,
server rotation and the server cache. Provider support arrives in separate
packages on a fixed contract; this package is the skeleton those parts
move into, and does nothing on its own yet.
endef

define Package/burrow/conffiles
/etc/config/burrow
endef

# Script-only package: nothing to compile.
define Build/Configure
endef

define Build/Compile
endef

define Package/burrow/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/burrow $(1)/etc/config/burrow

	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/*.uc $(1)/usr/share/ucode/burrow/
	$(SED) "s|^const VERSION = .*|const VERSION = '$(PKG_VERSION)-r$(PKG_RELEASE)';|" \
		$(1)/usr/share/ucode/burrow/common.uc
endef

$(eval $(call BuildPackage,burrow))
