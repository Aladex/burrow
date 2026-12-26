# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright 2026 Andrey Aleksandrov <aladex@gmail.com>
#
# burrow-relay is a Go program that needs a newer Go than the SDK carries, so it
# is built outside it (build.sh) and this package only ships the result:
#
#   make package/burrow-relay/compile RELAY_BIN_DIR=<dir> [RELAY_ARCH=<arch>]
#
# <dir> holds <build>/burrow-relay, as scripts/relay-binaries.sh writes it, the
# builds being those of the table in ./architectures. RELAY_ARCH is the package
# architecture to make, by default the SDK's own. Nothing is compiled, so any
# SDK packages any architecture; scripts/relay-packages.sh makes them all.

include $(TOPDIR)/rules.mk

PKG_NAME:=burrow-relay
PKG_VERSION:=0.5.1
PKG_RELEASE:=1
PKG_MAINTAINER:=Andrey Aleksandrov <aladex@gmail.com>
PKG_LICENSE:=GPL-3.0-or-later
PKG_LICENSE_FILES:=LICENSE
# The first core that starts a relay and hands it its server. Its own value,
# not PKG_VERSION.
CORE_MIN_VERSION:=0.5.0

RELAY_ARCH?=$(ARCH_PACKAGES)
RELAY_BIN_DIR?=$(CURDIR)/bin
RELAY_BUILD:=$(shell awk -v a='$(RELAY_ARCH)' '$$1 == a && $$2 != "none" { print $$2 }' $(CURDIR)/architectures)
RELAY_BIN:=$(RELAY_BIN_DIR)/$(RELAY_BUILD)/burrow-relay

# A changed binary is packaged anew.
PKG_FILE_DEPENDS:=$(RELAY_BIN)

include $(INCLUDE_DIR)/package.mk

# The binary is shipped exactly as it was built and tested: build.sh has
# stripped it, and the SDK's own strip must not rewrite it.
RSTRIP:=:
STRIP:=:

define Package/burrow-relay
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=Relay for WireGuard over TCP and TLS, for burrow
  URL:=https://github.com/Aladex/burrow
  PKGARCH:=$(RELAY_ARCH)
  DEPENDS:=+burrow
# No space after `(`: the apk build takes the word after the name as the whole
# constraint.
  EXTRA_DEPENDS:=burrow (>=$(CORE_MIN_VERSION))
  USERID:=burrowrelay:burrowrelay
endef

define Package/burrow-relay/description
Carries the packets of a WireGuard interface over TCP or TLS, for networks
that block WireGuard's UDP. burrow starts it for the instances that ask for
such a transport; it has no configuration or service of its own.
endef

define Build/Configure
endef

define Build/Compile
	@[ -n "$(RELAY_BUILD)" ] || { echo "burrow-relay: no build for $(RELAY_ARCH), see relay/architectures" >&2; exit 1; }
	@[ -f "$(RELAY_BIN)" ] || { echo "burrow-relay: no binary at $(RELAY_BIN); scripts/relay-binaries.sh builds it" >&2; exit 1; }
endef

define Package/burrow-relay/install
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) $(RELAY_BIN) $(1)/usr/libexec/burrow-relay
endef

$(eval $(call BuildPackage,burrow-relay))
