# SPDX-License-Identifier: MIT
# Copyright 2026 Andrey Aleksandrov <aladex@gmail.com>

include $(TOPDIR)/rules.mk

PKG_NAME:=burrow-proton
PKG_VERSION:=0.5.1
PKG_RELEASE:=1
PKG_MAINTAINER:=Andrey Aleksandrov <aladex@gmail.com>
PKG_LICENSE:=MIT
# The core of the same release: its transports are what this package speaks
# of. Its own value, not PKG_VERSION.
CORE_MIN_VERSION:=0.5.0

include $(INCLUDE_DIR)/package.mk

define Package/burrow-proton
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=Proton VPN provider for burrow (unofficial)
  URL:=https://github.com/Aladex/burrow
  PKGARCH:=all
# The core only. Every command this provider runs (openssl, wg) goes through
# ctx.exec, which admits exactly the forms in burrow.contract EXEC_ALLOW, and
# each of those is shipped by a package the core declares (openssl-util,
# wireguard-tools; tests/test_target_commands.uc checks both sides). Nothing
# here needs a package the core does not already bring.
  DEPENDS:=+burrow
# No space after `(`: the apk build takes the word after the name as the whole
# constraint.
  EXTRA_DEPENDS:=burrow (>=$(CORE_MIN_VERSION))
endef

define Package/burrow-proton/description
The Proton VPN provider for burrow, the multi-provider VPN client for
OpenWrt: SRP sign-in relayed from the LuCI page, Ed25519 certificate
registration with the WireGuard key derived from it, the logical server list
with its location filters, and the official client version picker. Ships the
LuCI plugin for luci-app-burrow (sign-in form, labels, settings); it is unused
without LuCI.
Unofficial; not affiliated with Proton AG.
endef

# The provider's modules are loaded into rpcd too (burrow/Makefile postinst):
# it is refreshed so the new code is what answers, once for the whole
# transaction, after it (the core's rpcd-refresh; rpcd is reloaded here only
# without it, unless a refresh is already pending). The burrow service loads them as
# well, and this package has no init script of its own for OpenWrt to restart:
# a running service is restarted here. A stopped one stays stopped, and one
# held for removal (/etc/burrow/uninstalling) is left alone, since starting it
# lifts the hold.
define Package/burrow-proton/postinst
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
define Package/burrow-proton/postrm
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

define Package/burrow-proton/install
	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow/provider
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/provider/proton.uc $(1)/usr/share/ucode/burrow/provider/

	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow/provider/proton
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/provider/proton/*.uc $(1)/usr/share/ucode/burrow/provider/proton/

	# The LuCI plugin: the sign-in form with its browser-side SRP and bcrypt,
	# the provider's labels and its settings. Plain files under the web root,
	# inert without LuCI: luci-app-burrow loads them when it is installed,
	# and nothing here depends on it.
	$(INSTALL_DIR) $(1)/www/luci-static/resources/burrow/provider/proton/vendor
	$(INSTALL_DATA) ./htdocs/luci-static/resources/burrow/provider/proton.js \
		$(1)/www/luci-static/resources/burrow/provider/
	$(INSTALL_DATA) ./htdocs/luci-static/resources/burrow/provider/proton/srp.js \
		$(1)/www/luci-static/resources/burrow/provider/proton/
	$(INSTALL_DATA) ./htdocs/luci-static/resources/burrow/provider/proton/vendor/bcrypt.js \
		./htdocs/luci-static/resources/burrow/provider/proton/vendor/bcrypt.LICENSE \
		$(1)/www/luci-static/resources/burrow/provider/proton/vendor/
endef

$(eval $(call BuildPackage,burrow-proton))
