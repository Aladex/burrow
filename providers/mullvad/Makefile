# SPDX-License-Identifier: MIT
# Copyright 2026 Andrey Aleksandrov <aladex@gmail.com>

include $(TOPDIR)/rules.mk

PKG_NAME:=burrow-mullvad
PKG_VERSION:=0.5.1
PKG_RELEASE:=1
PKG_MAINTAINER:=Andrey Aleksandrov <aladex@gmail.com>
PKG_LICENSE:=MIT
# The core of the same release: its transports are what this package speaks
# of. Its own value, not PKG_VERSION.
CORE_MIN_VERSION:=0.5.0

include $(INCLUDE_DIR)/package.mk

define Package/burrow-mullvad
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=Mullvad VPN provider for burrow (unofficial)
  URL:=https://github.com/Aladex/burrow
  PKGARCH:=all
# The core only. This provider runs no command at all: it talks to the
# Mullvad API through the core's ctx.http, and its WireGuard keys are the
# core's, made with the openssl the core already brings
# (tests/test_target_commands.uc checks both).
  DEPENDS:=+burrow
# No space after `(`: the apk build takes the word after the name as the whole
# constraint.
  EXTRA_DEPENDS:=burrow (>=$(CORE_MIN_VERSION))
endef

define Package/burrow-mullvad/description
The Mullvad VPN provider for burrow, the multi-provider VPN client for
OpenWrt: sign-in with the account number, one device of the account per
instance (five per account) with a WireGuard key of its own, the public
relay list with standard and multihop connections, Mullvad's in-tunnel and
content-blocking resolvers.
DAITA, quantum-resistant tunnels and the obfuscation modes (Shadowsocks,
QUIC, LWO) need Mullvad's own client and are not supported. The device key
is kept for the life of an instance: unlike Mullvad's app, burrow does not
rotate it. Ships the LuCI
plugin for luci-app-burrow (sign-in, devices, labels); it is unused without
LuCI.
Unofficial; not affiliated with Mullvad VPN AB.
endef

# The provider's modules are loaded into rpcd too (burrow/Makefile postinst):
# it is refreshed so the new code is what answers, once for the whole
# transaction, after it (the core's rpcd-refresh; rpcd is reloaded here only
# without it, unless a refresh is already pending). The burrow service loads them as
# well, and this package has no init script of its own for OpenWrt to restart:
# a running service is restarted here. A stopped one stays stopped, and one
# held for removal (/etc/burrow/uninstalling) is left alone, since starting it
# lifts the hold.
define Package/burrow-mullvad/postinst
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
define Package/burrow-mullvad/postrm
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

define Package/burrow-mullvad/install
	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow/provider
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/provider/mullvad.uc $(1)/usr/share/ucode/burrow/provider/

	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow/provider/mullvad
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/provider/mullvad/*.uc $(1)/usr/share/ucode/burrow/provider/mullvad/

	# The LuCI plugin: the account-number sign-in, the devices, the
	# provider's labels and its port setting. A plain file under the web
	# root, inert without LuCI: luci-app-burrow loads it when it is
	# installed, and nothing here depends on it.
	$(INSTALL_DIR) $(1)/www/luci-static/resources/burrow/provider
	$(INSTALL_DATA) ./htdocs/luci-static/resources/burrow/provider/mullvad.js \
		$(1)/www/luci-static/resources/burrow/provider/
endef

$(eval $(call BuildPackage,burrow-mullvad))
