# burrow: one WireGuard client for several VPN services

<p align="center"><img src="docs/mascot.png" alt="burrow mascot" width="240"></p>

**English** · [Русский](README.ru.md) · [Deutsch](README.de.md)

**Supported: Proton VPN, NordVPN, Mullvad VPN and any WireGuard `.conf`. More
providers are planned.**

burrow is a WireGuard client for OpenWrt that talks to several VPN services
through one core and one LuCI page. The core is provider-independent: it owns
the instances (each with its own WireGuard interface and key), the routing
(all LAN traffic, selected networks, or a table of your own), the kill
switch, IPv6 handling, server rotation, the watchdog, handshake verification
and the server cache. A provider package adds one service: `burrow-proton`,
`burrow-nord`, `burrow-mullvad` or `burrow-wireguard` for any WireGuard
`.conf`. Instances of different providers run side by side.

> **Unofficial.** burrow is not affiliated with, endorsed by or supported by
> Proton AG, Nord Security or Mullvad VPN AB. "Proton", "ProtonVPN",
> "NordVPN", "NordLynx" and "Mullvad VPN" are trademarks of their respective
> owners, named here only to say what is supported. Use your own account with
> each service.

![The LuCI page](docs/screenshots/overview.png)

## Supported releases

OpenWrt 24.10 (opkg) and OpenWrt snapshots (apk). The packages contain
scripts and data only, so one build serves every target. OpenWrt 25.x (apk)
is expected to work as well but is not tested.

## Quick start

CI builds signed packages for every release and publishes them to
<https://aladex.github.io/burrow/>.

**OpenWrt 24.10 (opkg):**

```sh
# the feed's usign key, also in keys/ of this repository
wget -O /etc/opkg/keys/9e948a869cc83e31 https://aladex.github.io/burrow/keys/9e948a869cc83e31
echo 'src/gz burrow https://aladex.github.io/burrow/packages/opkg' \
  >> /etc/opkg/customfeeds.conf
opkg update
opkg install luci-app-burrow burrow-proton      # and any other provider package
```

**OpenWrt snapshots (apk):**

```sh
wget -O /etc/apk/keys/burrow-apk.pem \
  https://aladex.github.io/burrow/keys/burrow-apk.pem
echo 'https://aladex.github.io/burrow/packages/apk/packages.adb' \
  >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add luci-app-burrow burrow-proton
```

Log out of LuCI and back in after installing, then open **VPN → burrow**.
Under **Providers** press **+ Add account**, choose the provider and a name
for the account, and sign in as it asks (for WireGuard, import a `.conf` from
the new account's row). On **Instances** press **Add instance**, name it and
pick that account, and choose its locations. Then choose what goes through it
under **Traffic routing**: tick **Route all LAN traffic through the VPN**, or
the networks under **Steered networks**. Nothing is routed until you do, and
the status card says so. Press **Save and reconnect**.
Without LuCI, install `burrow` and the provider package alone and work through
[Configuration](docs/configuration.md) and the
[Command line](docs/cli.md).
`opkg install --force-reinstall burrow` keeps the configuration, keys and
state, as an upgrade does; see [Upgrading and removing](docs/installation.md#upgrading-and-removing).

For a build of your own, see [Installation](docs/installation.md).

## Provider packages

| Package | Sign-in | Connection kinds | IPv6 in the tunnel |
|---|---|---|---|
| `burrow-proton` | Proton username and password, turned into a proof in the browser; a two-factor code when the account uses one | Standard, Secure Core, Tor | on the servers that forward it |
| `burrow-nord` | an access token from the Nord Account dashboard | Standard, Double VPN, Onion over VPN | none |
| `burrow-mullvad` | the account number | Standard, Multihop | on every server |
| `burrow-wireguard` | none; a WireGuard `.conf` is imported | Standard (each imported peer is a server) | what the file carries |

Every instance has its own key registration with its provider and keeps its
key across servers; rotation only changes the peer. With NordVPN and
WireGuard it is the same key for every instance of an account. You add the
accounts you use on the Providers tab, several of one service if you need
them (up to eight on a router); every instance uses one of them, and the
instances of one account share its sign-in and server list.

## Coming from protonvpn-wireguard or nordvpn-wireguard

Remove the old packages first, then install burrow:

```sh
opkg remove luci-app-protonvpn protonvpn-wireguard      # OpenWrt 24.10
opkg remove luci-app-nordvpn nordvpn-wireguard
```

```sh
apk del luci-app-protonvpn protonvpn-wireguard          # snapshots (apk)
apk del luci-app-nordvpn nordvpn-wireguard
```

Run the pair for whichever of the two you have installed. Their feeds can go
from `/etc/opkg/customfeeds.conf` or `/etc/apk/repositories.d/customfeeds.list`
as well.

burrow does not import their settings. It does not read `/etc/config/protonvpn`
or `/etc/config/nordvpn`, and nothing of the old installation is reused: sign
in again, add an instance for every tunnel you had, and set its locations and
routing afresh. You can delete those two files.

## Not supported

- OpenVPN and IKEv2: burrow speaks WireGuard only.
- Proton Stealth, NordVPN's obfuscated servers.
- Mullvad DAITA, quantum-resistant tunnels and obfuscation (Shadowsocks,
  QUIC, LWO): these need Mullvad's own client.
- Mullvad device-key rotation: burrow keeps a device's key and does not
  rotate it.

## Documentation

- [Installation](docs/installation.md) — the signed package feed, or a build from source
- [Usage](docs/usage.md) — signing in, instances, locations, rotation
- [Traffic routing](docs/routing.md) — routing modes, the kill switch, the IPv6 modes
- [Configuration](docs/configuration.md) — every `/etc/config/burrow` option
- [Command line](docs/cli.md) — the ubus API, the programs, services and logs
- [How it works](docs/architecture.md) — the packages, keys, security
- [Provider contract](docs/provider-contract.md) — what a provider package must do
- [Development](docs/development.md) — tests and CI

## Related projects

- [protonvpn-wg-luci](https://github.com/Aladex/protonvpn-wg-luci) and
  [nordvpn-luci](https://github.com/Aladex/nordvpn-luci): the two
  single-service packages burrow grew out of.

## Support

<p align="center"><a href="https://ko-fi.com/burrowwrt"><img src="docs/donate.png" alt="Support burrow on Ko-fi" width="200"></a></p>

burrow is built in spare time. If it is useful to you, you can support its
development on [Ko-fi](https://ko-fi.com/burrowwrt).

## License

[MIT](LICENSE) — do whatever you want with it, just keep the copyright notice.
