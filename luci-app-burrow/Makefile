# SPDX-License-Identifier: MIT
# Copyright 2026 Andrey Aleksandrov <aladex@gmail.com>

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-burrow
PKG_VERSION:=0.2.0
PKG_RELEASE:=1
PKG_MAINTAINER:=Andrey Aleksandrov <aladex@gmail.com>
PKG_LICENSE:=MIT

LUCI_TITLE:=LuCI support for burrow
LUCI_DESCRIPTION:=Web interface for burrow, the multi-provider WireGuard client: \
	instance management, runtime status, server selection, rotation and cache \
	management for every provider package.
LUCI_DEPENDS:=+luci-base +burrow
LUCI_PKGARCH:=all

include ../../luci.mk

# call BuildPackage - OpenWrt buildroot signature
