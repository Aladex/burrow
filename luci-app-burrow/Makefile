# SPDX-License-Identifier: MIT
# Copyright 2026 Andrey Aleksandrov <aladex@gmail.com>

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-burrow
PKG_VERSION:=0.5.0
PKG_RELEASE:=1
PKG_MAINTAINER:=Andrey Aleksandrov <aladex@gmail.com>
PKG_LICENSE:=MIT

LUCI_TITLE:=LuCI support for burrow
LUCI_DESCRIPTION:=Web interface for burrow, the multi-provider VPN client: \
	instance management, runtime status, server selection, rotation and cache \
	management for every provider package.
LUCI_DEPENDS:=+luci-base +burrow
LUCI_PKGARCH:=all
# The page shows what the core of the same release reports. Its own value, not
# PKG_VERSION.
CORE_MIN_VERSION:=0.5.0
# No space after `(`: the apk build takes the word after the name as the whole
# constraint.
LUCI_EXTRA_DEPENDS:=burrow (>=$(CORE_MIN_VERSION))

# In place of luci.mk's own postinst, which reloads rpcd once for every LuCI
# package installed: each reload leaves rpcd with every ucode module file it
# had open (burrow/files/usr/libexec/burrow-rpcd-refresh says why). The same
# menu and module caches are cleared; rpcd is refreshed through the core's
# rpcd-refresh, once for the whole transaction and only when this package's
# access list (or burrow's code) changed, and reloaded here only without it,
# unless a refresh is already pending. Never into a staging root.
define Package/luci-app-burrow/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
rm -f /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
if [ -x /usr/libexec/burrow-rpcd-refresh ]; then
	/usr/libexec/burrow-rpcd-refresh
elif [ -x /etc/init.d/rpcd ] && { [ ! -e /var/run/burrow-rpcd.lock ] || flock -n /var/run/burrow-rpcd.lock true; }; then
	/etc/init.d/rpcd reload
fi >/dev/null 2>&1
exit 0
endef

include ../../luci.mk

# call BuildPackage - OpenWrt buildroot signature
