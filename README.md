# burrow: one VPN client for several VPN services

<p align="center"><img src="docs/mascot.png" alt="burrow mascot" width="240"></p>

**English** · [Русский](README.ru.md) · [Deutsch](README.de.md)

**Supported: Proton VPN, NordVPN, Mullvad VPN, AirVPN, AdGuard VPN and any
WireGuard `.conf`. More providers are planned.**

burrow is a multi-provider VPN client for OpenWrt that keeps routing, the
kill switch and DNS under the router's control. Several VPN services work
through one core and one LuCI page. The core is provider-independent: it owns
the instances (each with a tunnel of its own), the routing (all LAN traffic,
selected networks, or a table of your own), the kill switch, IPv6 handling,
the VPN DNS, server rotation, the watchdog, the check that a new tunnel really
carries traffic, and the server cache. A provider package adds one service and
brings the tunnel that service speaks: `burrow-proton`, `burrow-nord`,
`burrow-mullvad`, `burrow-airvpn` and `burrow-wireguard` (any WireGuard
`.conf`) run WireGuard in the kernel; `burrow-adguard` speaks AdGuard VPN's TrustTunnel protocol
through the open TrustTunnel client, which burrow starts and confines itself. Instances of
different providers run side by side.

> **Unofficial.** burrow is not affiliated with, endorsed by or supported by
> Proton AG, Nord Security, Mullvad VPN AB, AdGuard Software Ltd. or AirVPN.
> "Proton", "ProtonVPN", "NordVPN", "NordLynx", "Mullvad VPN", "AirVPN",
> "AdGuard" and "AdGuard VPN" are trademarks of their respective owners, named
> here only to say what is supported. Use your own account with each service.

![The LuCI page](docs/screenshots/overview.png)

## Supported releases

OpenWrt 24.10 (opkg), and OpenWrt 25.12 and snapshots (apk; built against
25.12). The packages contain scripts and data only, so one build serves every
target, except the optional relay `burrow-relay`, a compiled program built per
[architecture](docs/installation.md#the-relay-for-tcp-and-tls-burrow-relay). So
far only 24.10 has run on a real router.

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

**OpenWrt 25.12 and snapshots (apk):**

```sh
wget -O /etc/apk/keys/burrow-apk.pem \
  https://aladex.github.io/burrow/keys/burrow-apk.pem
echo 'https://aladex.github.io/burrow/packages/apk/packages.adb' \
  >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add luci-app-burrow burrow-proton
```

`burrow-adguard` needs one more feed first, the one that carries the
TrustTunnel client: see [AdGuard VPN](docs/installation.md#adguard-vpn-the-trusttunnel-client-feed)
in Installation. AdGuard VPN has run on a router with OpenWrt 24.10 (opkg)
so far; on 25.12 and snapshots (apk) it is built but not yet tested live.
`burrow-airvpn` needs `burrow` 0.4.0 or newer; it has run against AirVPN's
service on a router with OpenWrt 24.10 (opkg).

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

| Package | Protocol | Sign-in | Connection kinds | IPv6 in the tunnel |
|---|---|---|---|---|
| `burrow-proton` | WireGuard | Proton username and password, turned into a proof in the browser; a two-factor code when the account uses one | Standard, Secure Core, Tor | on the servers that forward it |
| `burrow-nord` | WireGuard (NordLynx) | an access token from the Nord Account dashboard | Standard, Double VPN, Onion over VPN | none |
| `burrow-mullvad` | WireGuard | the account number | Standard, Multihop | on every server |
| `burrow-airvpn` | WireGuard | an API key from the AirVPN Client Area | Standard | on every server, as burrow declares it (checked through the tunnel on two servers so far) |
| `burrow-wireguard` | WireGuard | none; a WireGuard `.conf` is imported | Standard (each imported peer is a server) | what the file carries |
| `burrow-adguard` | TrustTunnel (HTTP/2 or HTTP/3 over TLS), through the open TrustTunnel client | a code confirmed on AdGuard's sign-in page | Standard; a location is a city | none: IPv6 is blocked |

Proton VPN and Mullvad VPN instances can also send WireGuard over TCP
(Proton also inside TLS, *Stealth*), for networks that block it: slower than
UDP, no promise to pass every block, and it needs the optional package
`burrow-relay`. See [Transport](docs/usage.md#transport-wireguard-over-tcp-or-tls).

A WireGuard instance has its own key registration with its provider and keeps
its key across servers; rotation only changes the peer. With NordVPN and
WireGuard it is the same key for every instance of an account. An AirVPN
instance uses one device of the account, the one you choose or create for it,
and no other instance may use that device at the same time; AirVPN makes the
device's key. burrow removes a device only when you ask: with **Remove
device** in the account's device list, or with the box in the dialog that
deletes or moves an instance. An AdGuard VPN
instance has no key: it connects with the account's short-lived credentials,
which burrow renews, and its networks are guarded by the router's firewall
before the tunnel starts. You add the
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

- OpenVPN and IKEv2: no provider package offers them.
- NordVPN's obfuscated servers, and AmneziaWG.
- Mullvad DAITA, quantum-resistant tunnels and its other obfuscation
  (Shadowsocks, QUIC, LWO): these need Mullvad's own client. Mullvad Multihop
  over TCP.
- Mullvad device-key rotation: burrow keeps a device's key and does not
  rotate it.
- AirVPN: port forwarding, obfuscation, and rotation of a device's key
  (burrow uses the key AirVPN made for the device). One AirVPN account is
  added to burrow once: two accounts on the page with the same API key do not
  see which devices the other's instances use.
- AdGuard VPN: IPv6 through the tunnel, automatic routing of the whole LAN
  (an AdGuard VPN instance steers the networks you tick), the router's own
  local names (`*.lan`) for the steered networks while their DNS goes to
  AdGuard with no DNS redirect of yours, and a specific server inside a
  city. [How it works](docs/architecture.md#limits) lists the rest.

## Documentation

- [Installation](docs/installation.md) — the signed package feed, or a build from source
- [Usage](docs/usage.md) — signing in, instances, locations, rotation
- [Traffic routing](docs/routing.md) — routing modes, the kill switch, the IPv6 modes
- [Configuration](docs/configuration.md) — every `/etc/config/burrow` option
- [Command line](docs/cli.md) — the ubus API, the programs, services and logs
- [How it works](docs/architecture.md) — the packages, the two kinds of tunnel, keys and credentials, security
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
The one exception is [`relay/`](relay/) (the `burrow-relay` package), which is
[GPL-3.0-or-later](relay/LICENSE).
