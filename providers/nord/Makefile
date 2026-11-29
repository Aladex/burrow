# SPDX-License-Identifier: MIT
# Copyright 2026 Andrey Aleksandrov <aladex@gmail.com>

include $(TOPDIR)/rules.mk

PKG_NAME:=burrow-nord
PKG_VERSION:=0.0.0
PKG_RELEASE:=1
PKG_MAINTAINER:=Andrey Aleksandrov <aladex@gmail.com>
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/burrow-nord
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=NordVPN provider for burrow (unofficial)
  URL:=https://github.com/Aladex/burrow
  PKGARCH:=all
# The core only. This provider runs no command at all: it talks to the
# NordVPN API through the core's ctx.http and needs nothing the core does
# not already bring (tests/test_target_commands.uc checks both).
  DEPENDS:=+burrow
endef

define Package/burrow-nord/description
The NordVPN provider for burrow, the multi-provider WireGuard client for
OpenWrt: sign-in with the access token from the NordVPN dashboard, the
account's assigned NordLynx key, and the public server list with its
single-hop, Double VPN and Onion over VPN servers. Ships the LuCI plugin for
luci-app-burrow (token sign-in, labels); it is unused without LuCI.
Unofficial; not affiliated with Nord Security.
endef

# Script-only package: nothing to compile.
define Build/Configure
endef

define Build/Compile
endef

define Package/burrow-nord/install
	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow/provider
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/provider/nord.uc $(1)/usr/share/ucode/burrow/provider/

	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow/provider/nord
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/provider/nord/*.uc $(1)/usr/share/ucode/burrow/provider/nord/

	# The LuCI plugin: the token sign-in, the provider's labels. A plain file
	# under the web root, inert without LuCI: luci-app-burrow loads it when
	# it is installed, and nothing here depends on it.
	$(INSTALL_DIR) $(1)/www/luci-static/resources/burrow/provider
	$(INSTALL_DATA) ./htdocs/luci-static/resources/burrow/provider/nord.js \
		$(1)/www/luci-static/resources/burrow/provider/
endef

$(eval $(call BuildPackage,burrow-nord))
