# SPDX-License-Identifier: MIT
# Copyright 2026 Andrey Aleksandrov <aladex@gmail.com>

include $(TOPDIR)/rules.mk

PKG_NAME:=burrow
PKG_VERSION:=0.2.2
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
# Every external command this package runs has to come from somewhere the
# router is guaranteed to have; tests/test_target_commands.uc checks that list
# against this one. `+ip` is here for a measured reason rather than a guess:
# OpenWrt disables busybox's ip applet by default (netifd uses libnl instead),
# and on the router this was found on, busybox indeed has no ip applet while
# /usr/bin/ip comes from iproute2 installed for unrelated reasons. Without the
# declaration the package installs happily onto a build that has neither, and
# then five call sites fail silently — including the one that puts the WAN
# default route back. `ip` is the virtual that ip-tiny and ip-full provide, so
# an image carrying either satisfies it and nothing is pulled in twice.
  DEPENDS:= \
	+ca-bundle \
	+curl \
	+ip \
	+kmod-wireguard \
	+openssl-util \
	+rpcd \
	+rpcd-mod-ucode \
	+ucode \
	+ucode-mod-fs \
	+ucode-mod-math \
	+ucode-mod-ubus \
	+ucode-mod-uci \
	+ucode-mod-uloop \
	+wireguard-tools
endef

define Package/burrow/description
The provider-independent core of burrow, a multi-provider WireGuard client
for OpenWrt: instances, interface generation, routing, kill switch, IPv6,
server rotation and the server cache. Provider support arrives in separate
packages on a fixed contract.
endef

define Package/burrow/conffiles
/etc/config/burrow
endef

# Removal takes back everything the package wrote into the router's
# configuration (burrow.apply uninstall, through burrow-uplink --uninstall):
# the firewall zone, forwardings and rules (kill switch, IPv6 block, neighbour
# discovery), the steering rules, bypass routes and endpoint guards, the
# WireGuard interfaces with their peers and private keys, the DNS override, the
# tunlinks, the rt_tables lines and the IPv6 addressing claimed on the user's
# networks — found by the package's stamps only, so nothing made by hand goes.
# Left behind, a whole-LAN kill switch with no tunnel to go on blocking it
# cuts the LAN off from the WAN, and a key on the interface outlives the
# package like /etc/burrow would. Then the firewall and netifd are reloaded
# once each. In the prerm, while the ucode modules are still installed, and
# with the service stopped first so its next tick cannot put anything back.
# Never on upgrade — the new version keeps every object — and never into a
# staging root. default_prerm hands this script its own path first, so the
# upgrade word is looked for in every argument. If netifd or the firewall does
# not accept the reload, or a configuration file cannot be saved, the removal
# fails (opkg: "prerm script failed") and can be retried: the modules are
# still there, what was saved is still owed, the service stays stopped and
# the hotplug hook inert meanwhile. What the cleanup then has to say — why it
# could not even start (the hold unwritable, a change through the page still
# running), which file it could not save, which daemon did not accept the
# reload — is logged on stderr, which is all this script keeps and passes on;
# nothing is printed when it succeeds.
define Package/burrow/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
[ "$${PKG_UPGRADE}" = "1" ] && exit 0
for a in "$$@"; do
	[ "$$a" = upgrade ] && exit 0
done
/etc/init.d/burrow stop >/dev/null 2>&1
out=$$(/usr/bin/burrow-uplink --uninstall 2>&1 >/dev/null) || { echo "$$out" >&2; exit 1; }
exit 0
endef

# /etc/burrow holds runtime state that is not a conffile and cannot be
# regenerated locally: each provider's secret store (<id>.json: sessions,
# tokens, per-instance key material such as an Ed25519 seed) and the core's
# registrations.json. Losing them forces a new sign-in and new registrations,
# so they must survive a firmware upgrade — but they must not linger on disk
# once the package is gone.
define Package/burrow/postrm
#!/bin/sh
# Only clean the live system, never a staging root, and never on upgrade
# (opkg passes "upgrade <ver>" as $$1; apk exports PKG_UPGRADE and runs
# pre-/post-upgrade instead of post-deinstall).
[ -n "$${IPKG_INSTROOT}" ] && exit 0
[ "$${PKG_UPGRADE}" = "1" ] && exit 0
case "$$1" in
	upgrade) exit 0 ;;
esac
rm -rf /etc/burrow
# rpcd keeps the burrow object it loaded: reloaded now that its files are gone,
# so the page is no longer answered by the removed package. A reload rpcd
# refuses does not fail the removal.
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload >/dev/null 2>&1
exit 0
endef

# On an upgrade, first: no process of the old version may go on running next
# to the new one. Their locks are not the same (0.1.x held a lock by a file
# of its name, this version by a flock on another file), so an old process
# and a new one could both hold what is one lock to each. The service is
# stopped, and then every process left that executes burrow's code is waited
# for, up to wait_s seconds; what is still there then gets SIGTERM, and what
# is there grace_s seconds later SIGKILL. Executing burrow's code means: the
# program is one of burrow's, or it is ucode or a shell whose script is one
# of burrow's programs or modules (a shell's -c command starting with one),
# or ucode running code (-e, -p) that requires burrow's modules. That covers
# a detached apply, rotation or list refresh, the shell that started it, the
# hotplug pass and the daemon with its job children; a process that only
# names such a file (tail, grep, an editor) is not one. This script and the
# processes it runs from are never touched. The waits are polling budgets:
# the whole takes them plus the time the scans take, and a task stuck in the
# kernel may outlive even SIGKILL. Until this has run, from the moment the
# package manager replaced the files, an old process already running and a
# new one can still overlap.
#
# rpcd loads the burrow object, the core modules and every provider module it
# uses once and keeps them, so after an install or an upgrade it would go on
# answering with the code it loaded before. Reloaded here, on opkg (install
# and upgrade) and on apk (post-install and post-upgrade run this same
# script); never into a staging root, where no rpcd runs. A reload rpcd
# refuses does not fail the install.
#
# After an upgrade the service is started again here, when it is enabled.
# OpenWrt's default_postinst starts it too, but on apk it runs before this
# script (which then stopped it again), on opkg after it (a second start of
# a running service changes nothing). An upgrade is told by PKG_UPGRADE=1,
# which opkg and apk both export (opkg passes "configure" as the argument),
# or by an "upgrade" argument, as the prerm tells it.
define Package/burrow/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
upgrade=0
[ "$${PKG_UPGRADE}" = "1" ] && upgrade=1
for a in "$$@"; do
	[ "$$a" = upgrade ] && upgrade=1
done
if [ "$$upgrade" = 1 ]; then
	bin=/usr/bin/burrow-
	mods=/usr/share/ucode/burrow/
	mod=burrow.
	wait_s=30
	grace_s=5
	keep=' '
	p=$$$$
	while [ -n "$$p" ] && [ "$$p" -gt 1 ] 2>/dev/null; do
		keep="$$keep$$p "
		p=$$(sed -n 's/^PPid:[[:space:]]*//p' "/proc/$$p/status" 2>/dev/null)
	done
	runs_burrow() {
		n=0
		kind=''
		next=''
		while IFS= read -r a; do
			n=$$((n + 1))
			if [ "$$n" = 1 ]; then
				case "$$a" in "$$bin"*) return 0 ;; esac
				case "$${a##*/}" in
				ucode) kind=uc ;;
				sh|ash|bash|dash) kind=sh ;;
				*) return 1 ;;
				esac
				continue
			fi
			case "$$next" in
			code)
				case "$$a" in *require*"$$mod"*) return 0 ;; esac
				return 1 ;;
			cmd)
				case "$$a" in "$$bin"*|"exec $$bin"*) return 0 ;; esac
				return 1 ;;
			value)
				next=''
				continue ;;
			esac
			case "$$kind:$$a" in
			uc:-e|uc:-p) next=code ;;
			uc:-g|uc:-D|uc:-F|uc:-U|uc:-l|uc:-L|uc:-o|sh:-o|sh:+o) next=value ;;
			sh:-c) next=cmd ;;
			*:-*|*:+*) ;;
			*)
				case "$$a" in "$$bin"*|"$$mods"*) return 0 ;; esac
				return 1 ;;
			esac
		done
		return 1
	}
	burrow_pids() {
		for d in /proc/[0-9]*; do
			p=$${d#/proc/}
			case "$$keep" in *" $$p "*) continue ;; esac
			[ -r "$$d/cmdline" ] || continue
			tr '\000' '\n' 2>/dev/null < "$$d/cmdline" | runs_burrow && echo "$$p"
		done
	}
	up() { cut -d. -f1 /proc/uptime; }
	drain() {
		end=$$(( $$(up) + $$1 ))
		while [ -n "$$(burrow_pids)" ] && [ "$$(up)" -lt "$$end" ]; do
			sleep 1
		done
	}
	/etc/init.d/burrow stop >/dev/null 2>&1
	drain "$$wait_s"
	pids=$$(burrow_pids)
	if [ -n "$$pids" ]; then
		kill -TERM $$pids 2>/dev/null
		drain "$$grace_s"
		pids=$$(burrow_pids)
		[ -n "$$pids" ] && kill -KILL $$pids 2>/dev/null
		drain 2
	fi
fi
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload >/dev/null 2>&1
if [ "$$upgrade" = 1 ] && [ -x /etc/init.d/burrow ] && /etc/init.d/burrow enabled; then
	/etc/init.d/burrow start >/dev/null 2>&1
fi
exit 0
endef

# Script-only package: nothing to compile.
define Build/Configure
endef

define Build/Compile
endef

define Package/burrow/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/burrow $(1)/etc/config/burrow

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/burrow $(1)/etc/init.d/burrow
	# The guards of process tunnels at boot (START=19); a no-op without them.
	$(INSTALL_BIN) ./files/etc/init.d/burrow-tunnel $(1)/etc/init.d/burrow-tunnel

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/etc/uci-defaults/90-burrow-migrate $(1)/etc/uci-defaults/90-burrow-migrate

	# Interface events into the endpoint-underlay reconcile; hotplug-call
	# sources it, so data rather than an executable, like the stock hooks.
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/95-burrow $(1)/etc/hotplug.d/iface/95-burrow

	# Keep the runtime secret store (session + WireGuard certificates) across
	# sysupgrade; without this the user has to re-run the SRP login by hand.
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	echo "/etc/burrow/" > $(1)/lib/upgrade/keep.d/burrow

	# The netifd protocol of a process tunnel's interface (proto burrowtun);
	# inert until an interface uses it.
	$(INSTALL_DIR) $(1)/lib/netifd/proto
	$(INSTALL_BIN) ./files/lib/netifd/proto/burrowtun.sh $(1)/lib/netifd/proto/burrowtun.sh

	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/*.uc $(1)/usr/share/ucode/burrow/
	$(INSTALL_DIR) $(1)/usr/share/ucode/burrow/engine
	$(INSTALL_DATA) ./files/usr/share/ucode/burrow/engine/*.uc $(1)/usr/share/ucode/burrow/engine/
	$(SED) "s|^const VERSION = .*|const VERSION = '$(PKG_VERSION)-r$(PKG_RELEASE)';|" \
		$(1)/usr/share/ucode/burrow/common.uc

	$(INSTALL_DIR) $(1)/usr/share/rpcd/ucode
	$(INSTALL_DATA) ./files/usr/share/rpcd/ucode/burrow.uc $(1)/usr/share/rpcd/ucode/burrow.uc

	# The only loader of the guard table (burrow.publish).
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) ./files/usr/libexec/burrow-publish $(1)/usr/libexec/burrow-publish

	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./files/usr/bin/burrow-apply $(1)/usr/bin/burrow-apply
	$(INSTALL_BIN) ./files/usr/bin/burrow-cache-update $(1)/usr/bin/burrow-cache-update
	$(INSTALL_BIN) ./files/usr/bin/burrow-instance-owners $(1)/usr/bin/burrow-instance-owners
	$(INSTALL_BIN) ./files/usr/bin/burrow-rotate $(1)/usr/bin/burrow-rotate
	$(INSTALL_BIN) ./files/usr/bin/burrow-service $(1)/usr/bin/burrow-service
	$(INSTALL_BIN) ./files/usr/bin/burrow-uplink $(1)/usr/bin/burrow-uplink
endef

$(eval $(call BuildPackage,burrow))
