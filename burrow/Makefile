# SPDX-License-Identifier: MIT
# Copyright 2026 Andrey Aleksandrov <aladex@gmail.com>

include $(TOPDIR)/rules.mk

PKG_NAME:=burrow
PKG_VERSION:=0.5.0
PKG_RELEASE:=1
PKG_MAINTAINER:=Andrey Aleksandrov <aladex@gmail.com>
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/burrow
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=burrow multi-provider VPN client (core)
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
# The engine user of process tunnels: the package manager adds the user and
# its group, dynamic ids (a name without `=<id>`; the SDK refuses `name=`),
# before the postinst runs (opkg: default_postinst;
# apk: the post-install), and keeps one that is already there as it is. It
# exists on every router with this package, process tunnels or not, so that
# the runtime is in one package; the postrm takes it back. The guards' init
# script adds it again at boot when it has gone missing.
  USERID:=burrowtun:burrowtun
endef

define Package/burrow/description
The provider-independent core of burrow, a multi-provider VPN client for
OpenWrt that keeps routing, the kill switch and DNS under the router's
control: instances and their tunnels (WireGuard interfaces, or a provider's
userspace engine on a guarded TUN device), routing, kill switch, IPv6, DNS,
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
# WireGuard interfaces with their peers and private keys, the process
# tunnels' interfaces, engines and guard table (inet burrow), the DNS
# override, the tunlinks, the rt_tables lines and the IPv6 addressing claimed on the user's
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
# still there, what was saved is still owed, and the service stays stopped
# meanwhile, at boot too. The guards stay: the hotplug hook's and the boot's
# publications keep the configured networks guarded, their DNS refused at
# the router, and start no engine (one still running is stopped at the next
# interface event), so a network of a process tunnel stays cut off until the
# removal is retried or the service is started to keep the package. What the
# cleanup then has to say — why it
# could not even start (the hold unwritable, a change through the page still
# running), which file it could not save, which daemon did not accept the
# reload — is logged on stderr, which is all this script keeps and passes on;
# nothing is printed when it succeeds. A forced reinstall of opkg's is no
# removal: kept as an upgrade (installing, below), and said. Once the
# cleanup has succeeded, rpcd is asked to be refreshed after the transaction
# (rpcd-refresh, see the postinst), while this package's copy of the script
# is still there.
define Package/burrow/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
[ "$${PKG_UPGRADE}" = "1" ] && exit 0
for a in "$$@"; do
	[ "$$a" = upgrade ] && exit 0
done
# An install in progress. opkg's `install --force-reinstall` first removes the
# package as `opkg remove` does (the prerm and the postrm get "remove",
# PKG_UPGRADE=0), then installs it again, so the removal is told apart only
# by the opkg above this script: the nearest ancestor whose program, or whose
# shell's script, is opkg, and its action, the first word that is neither an
# option nor the value of one (the names below are those that take one; getopt
# accepts them shortened, with one dash, and run together with -A, -i and -n).
# An action opkg removes nothing in was read wrongly (an empty value, say):
# an install then, unless `remove` is among the words. Where /proc cannot be
# read, it is a removal.
# Neither the option nor this package is looked for there: the option may be
# set in opkg.conf, a package file may have any name, and with --autoremove
# it is another package that is named. An opkg that installs removes this one
# otherwise only for a package that replaces it or, when it came as a
# dependency, once nothing needs it any more. What it wrote is then left as
# well: that can be taken back later, lost keys cannot. apk has no such
# removal: `apk fix --reinstall` runs the upgrade scripts.
installing() {
	nl='
'
	p=$$$$
	n=0
	set -f
	while [ "$$n" -lt 32 ]; do
		n=$$((n + 1))
		st=$$(cat "/proc/$$p/stat" 2>/dev/null) || break
		set -- $${st##*) }
		p=$$2
		case "$$p" in ''|0|1|*[!0-9]*) break ;; esac
		cmd=$$(tr '\0' '\n' < "/proc/$$p/cmdline" 2>/dev/null) || continue
		at=program act='' rm=''
		oifs=$$IFS
		IFS=$$nl
		for w in $$cmd; do
			[ "$$w" = remove ] && rm=1
			case "$$at:$$w" in
			program:opkg|program:*/opkg|script:opkg|script:*/opkg) at=words ;;
			program:*sh) at=script ;;
			program:*|script:-c|script:[!-]*) break ;;
			value:*) at=words ;;
			words:--) ;;
			words:-*)
				w=$${w#-}
				while case "$$w" in [Ain][Aindfoplt]*) ;; *) false ;; esac; do w=$${w#?}; done
				w=$${w#-}
				for o in f p cache conf-file dest offline-root add-arch add-dest tmp-dir tmp_dir lists-dir lists_dir verify-program verify_program; do
					case "$$o" in "$$w"*) at=value ;; esac
				done ;;
			words:*) at=action act=$$w ;;
			esac
		done
		IFS=$$oifs
		case "$$at:$$act" in
		program:*|script:*) continue ;;
		*:install) rm='' ;;
		*:remove|*:upgrade) rm=1 ;;
		esac
		set +f
		[ -z "$$rm" ]
		return
	done
	set +f
	return 1
}
# Then it is an upgrade: nothing is taken back, the install that follows
# keeps every object. Said, since opkg called it a removal.
if installing; then
	echo "burrow: opkg removes burrow in the course of an install: its configuration, keys and state are kept, as on an upgrade" >&2
	exit 0
fi
/etc/init.d/burrow stop >/dev/null 2>&1
out=$$(/usr/bin/burrow-uplink --uninstall 2>&1 >/dev/null) || { echo "$$out" >&2; exit 1; }
if [ -x /usr/libexec/burrow-rpcd-refresh ]; then
	/usr/libexec/burrow-rpcd-refresh
elif [ -x /etc/init.d/rpcd ] && { [ ! -e /var/run/burrow-rpcd.lock ] || flock -n /var/run/burrow-rpcd.lock true; }; then
	/etc/init.d/rpcd reload
fi >/dev/null 2>&1
exit 0
endef

# /etc/burrow holds runtime state that is not a conffile and cannot be
# regenerated locally: each provider's secret store (<id>.json: sessions,
# tokens, per-instance key material such as an Ed25519 seed) and the core's
# registrations.json and process tunnels' records. Losing them forces a new
# sign-in and new registrations, so they must survive a firmware upgrade —
# but they must not linger on disk once the package is gone. Neither may the
# run directories and the engine user. All of it goes only once the prerm's
# removal went through: a prerm that fails stops the package manager before
# this script.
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
# An install in progress. opkg's `install --force-reinstall` first removes the
# package as `opkg remove` does (the prerm and the postrm get "remove",
# PKG_UPGRADE=0), then installs it again, so the removal is told apart only
# by the opkg above this script: the nearest ancestor whose program, or whose
# shell's script, is opkg, and its action, the first word that is neither an
# option nor the value of one (the names below are those that take one; getopt
# accepts them shortened, with one dash, and run together with -A, -i and -n).
# An action opkg removes nothing in was read wrongly (an empty value, say):
# an install then, unless `remove` is among the words. Where /proc cannot be
# read, it is a removal.
# Neither the option nor this package is looked for there: the option may be
# set in opkg.conf, a package file may have any name, and with --autoremove
# it is another package that is named. An opkg that installs removes this one
# otherwise only for a package that replaces it or, when it came as a
# dependency, once nothing needs it any more. What it wrote is then left as
# well: that can be taken back later, lost keys cannot. apk has no such
# removal: `apk fix --reinstall` runs the upgrade scripts.
installing() {
	nl='
'
	p=$$$$
	n=0
	set -f
	while [ "$$n" -lt 32 ]; do
		n=$$((n + 1))
		st=$$(cat "/proc/$$p/stat" 2>/dev/null) || break
		set -- $${st##*) }
		p=$$2
		case "$$p" in ''|0|1|*[!0-9]*) break ;; esac
		cmd=$$(tr '\0' '\n' < "/proc/$$p/cmdline" 2>/dev/null) || continue
		at=program act='' rm=''
		oifs=$$IFS
		IFS=$$nl
		for w in $$cmd; do
			[ "$$w" = remove ] && rm=1
			case "$$at:$$w" in
			program:opkg|program:*/opkg|script:opkg|script:*/opkg) at=words ;;
			program:*sh) at=script ;;
			program:*|script:-c|script:[!-]*) break ;;
			value:*) at=words ;;
			words:--) ;;
			words:-*)
				w=$${w#-}
				while case "$$w" in [Ain][Aindfoplt]*) ;; *) false ;; esac; do w=$${w#?}; done
				w=$${w#-}
				for o in f p cache conf-file dest offline-root add-arch add-dest tmp-dir tmp_dir lists-dir lists_dir verify-program verify_program; do
					case "$$o" in "$$w"*) at=value ;; esac
				done ;;
			words:*) at=action act=$$w ;;
			esac
		done
		IFS=$$oifs
		case "$$at:$$act" in
		program:*|script:*) continue ;;
		*:install) rm='' ;;
		*:remove|*:upgrade) rm=1 ;;
		esac
		set +f
		[ -z "$$rm" ]
		return
	done
	set +f
	return 1
}
installing && exit 0
rm -rf /etc/burrow
# The guards' run directory and the package's private directory in the run
# directory: what the process tunnels left there (their state, the engines'
# configuration) once the prerm's removal stopped every engine.
rm -rf /tmp/burrow-tunnel /tmp/burrow
# The engine user and its group (USERID): OpenWrt adds them for the package
# and never takes them back. They are taken out of passwd, shadow and group
# holding both locks OpenWrt's user helpers take (/var/lock/passwd for a user
# or a group's member, /var/lock/group for a group), in that order, and only
# once both are held; a lock is released only if this script took it, on a
# signal too. The group stays while another account still uses it, as its
# primary group or as a member. What cannot be done (a lock, a file that
# cannot be read or edited) is said, and the script fails, so the package
# manager reports it; everything else is still done.
rc=0
held=''
release() {
	for l in $$held; do /bin/lock -u "$$l"; done
	held=''
}
trap 'release; exit 1' HUP INT TERM
take() {
	if /bin/lock "$$1" 2>/dev/null; then
		held="$$1 $$held"
		return 0
	fi
	echo "burrow: the engine user is left in the user database: the lock $$1 could not be taken" >&2
	return 1
}
# The engine user's line out of file $$1. A file that is not there has none;
# one that cannot be read is not taken for one without it.
drop() {
	[ -e "$$1" ] || return 0
	grep -q '^burrowtun:' "$$1"
	case $$? in
	0) sed -i '/^burrowtun:/d' "$$1" && return 0
	   echo "burrow: the engine user could not be taken out of $$1" >&2 ;;
	1) return 0 ;;
	*) echo "burrow: $$1 cannot be read, so the engine user may be left in it" >&2 ;;
	esac
	return 1
}
# The group, unless an account other than the engine user has it as its
# primary group or is one of its members.
drop_group() {
	[ -e /etc/group ] || return 0
	grep -q '^burrowtun:' /etc/group
	case $$? in
	0) ;;
	1) return 0 ;;
	*) echo "burrow: /etc/group cannot be read, so the engine user's group may be left in it" >&2
	   return 1 ;;
	esac
	if ! pw=$$(cat /etc/passwd) || ! gl=$$(grep '^burrowtun:' /etc/group); then
		echo "burrow: the user database cannot be read, so the engine user's group is left in /etc/group" >&2
		return 1
	fi
	gl=$$(echo "$$gl" | sed -n 1p)
	gid=$$(echo "$$gl" | cut -d: -f3)
	users=$$(echo "$$pw" | cut -d: -f1,4 | grep -x "[^:]*:$$gid" | cut -d: -f1 | grep -v -x burrowtun)
	members=$$(echo "$$gl" | cut -d: -f4 | tr ',' '\n' | grep -v -x -e burrowtun -e '')
	if [ -n "$$users$$members" ]; then
		echo "burrow: the group burrowtun is kept: "$$(echo $$users $$members)" still use it" >&2
		return 0
	fi
	drop /etc/group
}
# A user left in passwd keeps its shadow line and its group, so that its
# group's id is not handed out while the user still names it.
if take /var/lock/passwd && take /var/lock/group; then
	if drop /etc/passwd; then
		drop /etc/shadow || rc=1
		drop_group || rc=1
	else
		rc=1
	fi
else
	rc=1
fi
release
trap - HUP INT TERM
# rpcd keeps the burrow object it loaded: refreshed once its files are gone,
# so the page is no longer answered by the removed package. The prerm has
# asked for that (rpcd-refresh, which waits for the end of the transaction);
# this package's copy of it is gone now, so only when nothing is pending is
# rpcd reloaded here. A reload rpcd refuses does not fail the removal.
if [ -x /usr/libexec/burrow-rpcd-refresh ]; then
	/usr/libexec/burrow-rpcd-refresh
elif [ -x /etc/init.d/rpcd ] && { [ ! -e /var/run/burrow-rpcd.lock ] || flock -n /var/run/burrow-rpcd.lock true; }; then
	/etc/init.d/rpcd reload
fi >/dev/null 2>&1
exit "$$rc"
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
# answering with the code it loaded before. Refreshed through rpcd-refresh,
# on opkg (install and upgrade) and on apk (post-install and post-upgrade run
# this same script); never into a staging root, where no rpcd runs. That
# script reloads rpcd once for the whole transaction, after the package
# manager has exited, and restarts it instead when earlier reloads have left
# it with half its open files in use (/usr/libexec/burrow-rpcd-refresh says
# why). Without it (never the case for this package), rpcd is reloaded here,
# unless a refresh is already pending. A reload rpcd refuses does not fail
# the install.
#
# The guards' init script (burrow-tunnel) is not optional: it is what
# protects a process tunnel's networks from boot on. A fresh install has it
# enabled by default_postinst, but no package manager enables an init script
# on an upgrade, and apk on snapshot does not even start one that is not
# enabled: an upgrade from a version without it (0.2.x) would leave it off
# for good. So an upgrade enables it here when it is not, and starts it,
# before the service: as at boot (START=19 before START=99). On a router
# without process tunnels its start publishes nothing.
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
	[ -x "$${bin}uplink" ] && "$${bin}uplink" >/dev/null 2>&1
fi
if [ -x /usr/libexec/burrow-rpcd-refresh ]; then
	/usr/libexec/burrow-rpcd-refresh
elif [ -x /etc/init.d/rpcd ] && { [ ! -e /var/run/burrow-rpcd.lock ] || flock -n /var/run/burrow-rpcd.lock true; }; then
	/etc/init.d/rpcd reload
fi >/dev/null 2>&1
if [ "$$upgrade" = 1 ] && [ -x /etc/init.d/burrow-tunnel ] && ! /etc/init.d/burrow-tunnel enabled; then
	/etc/init.d/burrow-tunnel enable
	/etc/init.d/burrow-tunnel start >/dev/null 2>&1
fi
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

	# Keep the runtime secret store (sessions, tokens, key registrations and
	# credentials) across sysupgrade; without this every account has to sign
	# in again.
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	echo "/etc/burrow/" > $(1)/lib/upgrade/keep.d/burrow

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
	$(INSTALL_BIN) ./files/usr/libexec/burrow-tun $(1)/usr/libexec/burrow-tun
	$(INSTALL_BIN) ./files/usr/libexec/burrow-source $(1)/usr/libexec/burrow-source
	$(INSTALL_BIN) ./files/usr/libexec/burrow-rpcd-refresh $(1)/usr/libexec/burrow-rpcd-refresh

	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./files/usr/bin/burrow-apply $(1)/usr/bin/burrow-apply
	$(INSTALL_BIN) ./files/usr/bin/burrow-cache-update $(1)/usr/bin/burrow-cache-update
	$(INSTALL_BIN) ./files/usr/bin/burrow-instance-owners $(1)/usr/bin/burrow-instance-owners
	$(INSTALL_BIN) ./files/usr/bin/burrow-rotate $(1)/usr/bin/burrow-rotate
	$(INSTALL_BIN) ./files/usr/bin/burrow-service $(1)/usr/bin/burrow-service
	$(INSTALL_BIN) ./files/usr/bin/burrow-uplink $(1)/usr/bin/burrow-uplink
endef

$(eval $(call BuildPackage,burrow))
