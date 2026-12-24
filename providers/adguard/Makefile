# SPDX-License-Identifier: MIT
# Copyright 2026 Andrey Aleksandrov <aladex@gmail.com>

include $(TOPDIR)/rules.mk

PKG_NAME:=burrow-adguard
PKG_VERSION:=0.4.1
PKG_RELEASE:=1
PKG_MAINTAINER:=Andrey Aleksandrov <aladex@gmail.com>
PKG_LICENSE:=MIT
# The first core whose TrustTunnel engine takes the TLS fingerprint
# (tls_profile): an older one refuses a tunnel that carries it, and one
# before 0.3.0 has no process engine at all. Its own value, not PKG_VERSION,
# which a patch release of the older line may share. The release checks the
# core it ships against it (build.yml).
CORE_MIN_VERSION:=0.3.2

include $(INCLUDE_DIR)/package.mk

define Package/burrow-adguard
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=AdGuard VPN provider for burrow (unofficial)
  URL:=https://github.com/Aladex/burrow
  PKGARCH:=all
# The provider itself runs no command: it talks to the service through the
# core's ctx.http. Its tunnels are process tunnels, and the core leaves the
# packages only they need to the provider that has them
# (tests/test_target_commands.uc checks each):
#   trusttunnel-client  the engine (/opt/trusttunnel_client), from the
#                       TrustTunnelOpenWrt feed;
#   kmod-tun            the TUN it runs on;
#   ip-full             `ip tuntap ... user`, the TUN owned by the engine
#                       user (ip-tiny has no tuntap);
#   nftables            `nft`, the guards' table (the virtual that both
#                       firewall4 builds of nftables provide).
  DEPENDS:=+burrow +trusttunnel-client +kmod-tun +ip-full +nftables
# The core in its first version with process tunnels or later. No space
# after `(`: the apk build takes the word after the name as the whole
# constraint.
# The feed's own trusttunnel package runs the same client with its own
# routing and init script: the two conflict. CONFLICTS reaches an opkg
# control file only; an apk is given its depends alone, so there the
# conflict is the depends item `!trusttunnel>=0` (every version), which only
# EXTRA_DEPENDS can carry and which must have a version.
  EXTRA_DEPENDS:=burrow (>=$(CORE_MIN_VERSION))$(if $(CONFIG_USE_APK),$(comma) !trusttunnel (>=0))
  CONFLICTS:=trusttunnel
endef

define Package/burrow-adguard/description
The AdGuard VPN provider for burrow, the multi-provider VPN client for
OpenWrt: sign-in with a code confirmed in a browser, the service's
locations, and the account's proxy credentials for the open TrustTunnel
client, which burrow runs on a TUN of its own with its routing, kill switch
and DNS.
Unofficial; not affiliated with AdGuard Software Ltd.
endef

# The provider's modules are loaded into rpcd too (burrow/Makefile postinst):
# it is refreshed so the new code is what answers, once for the whole
# transaction, after it (the core's rpcd-refresh; rpcd is reloaded here only
# without it, unless a refresh is already pending). The burrow service loads them as
# well, and this package has no init script of its own for OpenWrt to restart:
# a running service is restarted here. A stopped one stays stopped, and one
# held for removal (/etc/burrow/uninstalling) is left alone, since starting it
# lifts the hold.
define Package/burrow-adguard/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
# The feed's own trusttunnel package already installed (opkg checks only the
# Conflicts of the package it installs, so it may have come after an earlier
# version of this one): said here, and the core does not start the engine
# while it is installed. Installed is what opkg or apk records, or its init
# script.
for f in /usr/lib/opkg/info/trusttunnel.control /lib/apk/packages/trusttunnel.list /etc/init.d/trusttunnel; do
	if [ -e "$$f" ] || [ -L "$$f" ]; then
		msg="burrow-adguard: the trusttunnel package is installed and conflicts with it: the instances of this provider do not start until it is removed (opkg remove trusttunnel, or apk del trusttunnel)"
		echo "$$msg" >&2
		logger -t burrow-adguard "$$msg" 2>/dev/null
		break
	fi
done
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
define Package/burrow-adguard/postrm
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

define Package/burrow-adguard/install
	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow/provider
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/provider/adguard.uc $(1)/usr/share/ucode/burrow/provider/

	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow/provider/adguard
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/provider/adguard/*.uc $(1)/usr/share/ucode/burrow/provider/adguard/

	# The LuCI plugin: the sign-in with a code, the account line, the
	# provider's labels and an instance's connection settings. A plain file
	# under the web root, inert without LuCI: luci-app-burrow loads it when
	# it is installed, and nothing here depends on it.
	$(INSTALL_DIR) $(1)/www/luci-static/resources/burrow/provider
	$(INSTALL_DATA) ./htdocs/luci-static/resources/burrow/provider/adguard.js \
		$(1)/www/luci-static/resources/burrow/provider/
endef

$(eval $(call BuildPackage,burrow-adguard))
