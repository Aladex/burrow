# SPDX-License-Identifier: MIT
# Copyright 2026 Andrey Aleksandrov <aladex@gmail.com>

include $(TOPDIR)/rules.mk

PKG_NAME:=burrow-wireguard
PKG_VERSION:=0.3.0
PKG_RELEASE:=1
PKG_MAINTAINER:=Andrey Aleksandrov <aladex@gmail.com>
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/burrow-wireguard
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=Generic WireGuard provider for burrow (imported .conf files)
  URL:=https://github.com/Aladex/burrow
  PKGARCH:=all
# The core only. This provider runs no command and makes no network request:
# its servers are the configuration files the user imports, kept in the
# core's secret store (tests/test_target_commands.uc checks both).
  DEPENDS:=+burrow
endef

define Package/burrow-wireguard/description
The generic WireGuard provider for burrow, the multi-provider VPN
client for OpenWrt: import the standard WireGuard configuration files a VPN
service or your own server hands out, and burrow's routing, kill switch,
rotation across their peers, watchdog and handshake check work with them.
No sign-in. The files are kept in a root-only file, never in UCI. Ships the
LuCI plugin for luci-app-burrow (import, list, remove); it is unused without
LuCI.
endef

# The provider's modules are loaded into rpcd too (burrow/Makefile postinst):
# it is refreshed so the new code is what answers, once for the whole
# transaction, after it (the core's rpcd-refresh; rpcd is reloaded here only
# without it, unless a refresh is already pending). The burrow service loads them as
# well, and this package has no init script of its own for OpenWrt to restart:
# a running service is restarted here. A stopped one stays stopped, and one
# held for removal (/etc/burrow/uninstalling) is left alone, since starting it
# lifts the hold.
define Package/burrow-wireguard/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
if [ -x /usr/libexec/burrow-rpcd-refresh ]; then
	/usr/libexec/burrow-rpcd-refresh
elif [ -x /etc/init.d/rpcd ] && { [ ! -e /var/run/burrow-rpcd.lock ] || flock -n /var/run/burrow-rpcd.lock true; }; then
	/etc/init.d/rpcd reload
fi >/dev/null 2>&1
if [ ! -e /etc/burrow/uninstalling ] && /etc/init.d/burrow running >/dev/null 2>&1; then
	/etc/init.d/burrow restart >/dev/null 2>&1
fi
exit 0
endef

# Removed, the provider's modules would go on being served by rpcd and used by
# a running service from memory: both are refreshed once the files are gone,
# the service on the terms of the postinst. Only on a removal of the live
# system: never into a staging root, never on an upgrade (opkg passes
# "upgrade"; apk runs no post-deinstall then and exports PKG_UPGRADE), where
# the new version's postinst refreshes it. A reload rpcd refuses does not
# fail the removal.
define Package/burrow-wireguard/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
[ "$${PKG_UPGRADE}" = "1" ] && exit 0
case "$$1" in
	upgrade) exit 0 ;;
esac
if [ -x /usr/libexec/burrow-rpcd-refresh ]; then
	/usr/libexec/burrow-rpcd-refresh
elif [ -x /etc/init.d/rpcd ] && { [ ! -e /var/run/burrow-rpcd.lock ] || flock -n /var/run/burrow-rpcd.lock true; }; then
	/etc/init.d/rpcd reload
fi >/dev/null 2>&1
if [ ! -e /etc/burrow/uninstalling ] && /etc/init.d/burrow running >/dev/null 2>&1; then
	/etc/init.d/burrow restart >/dev/null 2>&1
fi
exit 0
endef

# Script-only package: nothing to compile.
define Build/Configure
endef

define Build/Compile
endef

define Package/burrow-wireguard/install
	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow/provider
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/provider/wireguard.uc $(1)/usr/share/ucode/burrow/provider/

	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow/provider/wireguard
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/provider/wireguard/*.uc $(1)/usr/share/ucode/burrow/provider/wireguard/

	# The LuCI plugin: importing, listing and removing configuration files.
	# A plain file under the web root, inert without LuCI: luci-app-burrow
	# loads it when it is installed, and nothing here depends on it.
	$(INSTALL_DIR) $(1)/www/luci-static/resources/burrow/provider
	$(INSTALL_DATA) ./htdocs/luci-static/resources/burrow/provider/wireguard.js \
		$(1)/www/luci-static/resources/burrow/provider/
endef

$(eval $(call BuildPackage,burrow-wireguard))
