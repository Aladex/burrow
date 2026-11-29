# Installation

burrow is a set of OpenWrt packages:

- `burrow`, the core;
- one provider package per VPN service you use: `burrow-proton`,
  `burrow-nord`, or `burrow-wireguard` for WireGuard configuration files
  from any other service or your own server;
- `luci-app-burrow`, the web interface (optional).

Install `burrow`, the provider packages you need and, for the web interface,
`luci-app-burrow`, with `opkg install` or `apk add`. Then open
VPN → burrow in LuCI, sign in to the provider (or import a WireGuard
configuration file) and set up an instance.

## Coming from protonvpn-wireguard or nordvpn-wireguard

If you used `protonvpn-wireguard` / `luci-app-protonvpn` or
`nordvpn-wireguard` / `luci-app-nordvpn`, remove them first:

```sh
opkg remove luci-app-protonvpn protonvpn-wireguard
opkg remove luci-app-nordvpn nordvpn-wireguard
```

(`apk del` with the same names on releases that use apk.)

burrow does not import their settings: sign in again and set up your
instances.
