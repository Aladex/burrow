# Installation

**English** · [Русский](installation.ru.md) · [Deutsch](installation.de.md) · [← README](../README.md)

## From the signed package feed (recommended)

CI builds signed packages for every release and publishes them to
<https://aladex.github.io/burrow/>. All of them are architecture-independent
but one, the optional [`burrow-relay`](#the-relay-for-tcp-and-tls-burrow-relay),
which is a compiled program.

**OpenWrt 24.10 (opkg):**

```sh
# the feed's usign key, also in keys/ of the repository
wget -O /etc/opkg/keys/9e948a869cc83e31 https://aladex.github.io/burrow/keys/9e948a869cc83e31
echo 'src/gz burrow https://aladex.github.io/burrow/packages/opkg' \
  >> /etc/opkg/customfeeds.conf
opkg update
opkg install luci-app-burrow burrow-proton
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

Add the provider packages you have accounts with: `burrow-nord`,
`burrow-mullvad`, `burrow-airvpn`, `burrow-wireguard`, `burrow-adguard`. `luci-app-burrow`
pulls in `burrow`, and every provider package pulls in `burrow` too, so
`opkg install burrow-nord` (or `apk add burrow-nord`) alone is a complete
headless install. The rest of what burrow needs (WireGuard, `wg`, `ip`,
`curl`, `openssl`, the CA bundle, rpcd with its ucode module, ucode with its
`fs`, `math`, `ubus`, `uci` and `uloop` modules) comes in as dependencies.
`burrow-adguard` also pulls in the TrustTunnel client and what it runs with
(`kmod-tun`, `ip-full`, `nftables`); the client comes from a feed of its own,
added first ([below](#adguard-vpn-the-trusttunnel-client-feed)).
`burrow-airvpn` needs `burrow` 0.4.0 or newer, and nothing besides it.
`burrow-proton`, `burrow-mullvad` and `burrow-relay` need `burrow` 0.5.0 or
newer, `luci-app-burrow` 0.5.1 needs `burrow` 0.5.1 or newer; upgrading or
installing one of them upgrades `burrow` with it.

Networks that run over Wi-Fi need `ucode-mod-nl80211`, which burrow uses to
ask the kernel whether a Wi-Fi interface is an access point. OpenWrt's images
for Wi-Fi devices include it. Without it, an AdGuard VPN instance does not
take a network that runs over Wi-Fi and says why
(`… is a Wi-Fi device whose mode cannot be read: the ucode nl80211 module
(ucode-mod-nl80211) is not installed`); `opkg install ucode-mod-nl80211`
(or `apk add ucode-mod-nl80211`) fixes that.

Log out of LuCI and back in after installing, then open **VPN → burrow**.

An AdGuard VPN instance can connect right after the install, with no network
restart and no reboot: burrow makes the tunnel's device itself and puts its
address and routes on it. Upgrading from an earlier build, whose AdGuard VPN
interfaces used a protocol of their own (`proto burrowtun`), converts those
interfaces and reloads the network configuration (`network reload`, not a
restart).

## AdGuard VPN: the TrustTunnel client feed

`burrow-adguard` runs AdGuard VPN through the open TrustTunnel client, the
package `trusttunnel-client`. It is not in OpenWrt's feeds or in burrow's;
it comes from the TrustTunnel project's own signed feed at
<https://trusttunnel.github.io/TrustTunnelOpenWrt/>, built for `x86_64`,
`aarch64`, `arm` (v7/v8), `mips` and `mipsel`. Add that feed before
installing `burrow-adguard`. The commands below are what the project's
`install.sh` does to the package manager, without installing anything else.
AdGuard VPN has run on a router with OpenWrt 24.10 (opkg) so far; on 25.12
and snapshots (apk) it is built but not yet tested live.

**OpenWrt 24.10 (opkg).** The opkg packages are built against 22.03.7 and
run on 24.10; the directory is your package architecture (`DISTRIB_ARCH` in
`/etc/openwrt_release`, for example `aarch64_cortex-a53`):

```sh
. /etc/openwrt_release
TT=https://trusttunnel.github.io/TrustTunnelOpenWrt/releases/22.03.7/packages/$DISTRIB_ARCH/trusttunnel
echo "src/gz trusttunnel $TT" >> /etc/opkg/customfeeds.conf
# opkg finds a feed key by its usign fingerprint
wget -O /tmp/trusttunnel.pub "$TT/opkg-key.pub"
cp /tmp/trusttunnel.pub "/etc/opkg/keys/$(usign -F -p /tmp/trusttunnel.pub)"
opkg update
opkg install burrow-adguard luci-app-burrow
```

**OpenWrt 25.12 and snapshots (apk).** The apk packages are built against
25.12.5; the directory is the architecture in `/etc/apk/arch`:

```sh
TT=https://trusttunnel.github.io/TrustTunnelOpenWrt/releases/25.12.5/packages/$(cat /etc/apk/arch)/trusttunnel
wget -O /etc/apk/keys/trusttunnel.pub "$TT/key-build.pub"
echo "$TT/packages.adb" > /etc/apk/repositories.d/trusttunnel.list
apk update
apk add burrow-adguard luci-app-burrow
```

The same feed also carries `trusttunnel` and `luci-app-trusttunnel`, the
project's own service for the client. **Do not install them next to burrow:**
that service brings its own routing, firewall zone and restarts of its own,
which fight burrow's. `burrow-adguard` declares the conflict, and when
`trusttunnel` is installed anyway burrow does not start an AdGuard VPN tunnel
and says why on the status card:
`the trusttunnel package is installed (…); it runs the same client with
routing and a firewall of its own, which conflict with burrow's: remove it
(opkg remove trusttunnel, or apk del trusttunnel)`. Remove it (and
`luci-app-trusttunnel`), and burrow starts the tunnel at its next pass.

## The relay for TCP and TLS: burrow-relay

`burrow-relay` carries an instance's WireGuard over TCP or TLS
([Transport](usage.md#transport-wireguard-over-tcp-or-tls)). Only an instance with a
transport other than UDP needs it, and no package depends on it, so you install
it by hand. It is a compiled program: the package is 2.3 to 2.6 MB and takes
5.5 to 6.8 MB of flash once installed, too much for a router with very little.
It is licensed GPL-3.0-or-later; the rest of burrow is MIT.

Add burrow's key and feed as above first.

**OpenWrt 24.10 (opkg).** The relay has a feed of its own for each
architecture:

```sh
. /etc/openwrt_release
url=https://aladex.github.io/burrow/packages/opkg-relay/$DISTRIB_ARCH
grep -q '^src/gz burrow_relay ' /etc/opkg/customfeeds.conf ||
	{ wget -q -O /dev/null "$url/Packages.gz" && printf '\nsrc/gz burrow_relay %s\n' "$url" >> /etc/opkg/customfeeds.conf; }
opkg update
opkg install burrow-relay
```

On an architecture without a build the line is not added, and `opkg install`
ends with `Unknown package 'burrow-relay'`. Do not add the line by hand there:
every `opkg update` would then fail.

**OpenWrt 25.12 and snapshots (apk).** The relay is in burrow's own feed:

```sh
url=https://aladex.github.io/burrow/packages/apk/packages.adb
grep -qxF "$url" /etc/apk/repositories.d/customfeeds.list || printf '\n%s\n' "$url" >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add burrow-relay
```

There is no build for `arm_fa526`, `armeb_xscale`, `powerpc_464fp`,
`powerpc_8548` and `powerpc64_e5500`
(`. /etc/openwrt_release; echo $DISTRIB_ARCH` shows yours). The LoongArch build
needs an LA364 processor or newer by Go's documentation; older LA264 ones have
not been tried.

## What lands on the router

- `/etc/config/burrow` — the settings, one `config instance` section per
  tunnel ([Configuration](configuration.md)). It is a conffile: an upgrade
  keeps it, editing it is yours.
- `/usr/bin/burrow-service` — the daemon, run by procd as the `burrow` service;
  the one-shot workers `burrow-apply`, `burrow-rotate`, `burrow-cache-update`,
  `burrow-uplink` ([Command line](cli.md)); and `burrow-instance-owners`,
  which the config migration script runs to learn which interfaces the
  instances own.
- `/usr/share/rpcd/ucode/burrow.uc` — the `burrow` ubus object the page and
  scripts talk to.
- `/etc/burrow/` — runtime secrets, root-only: each provider's session and
  tokens, the key registrations. Created on first use, kept across a sysupgrade
  (`/lib/upgrade/keep.d/burrow`), removed with the package.
- For process tunnels (AdGuard VPN), in the core: the user and group
  `burrowtun` the engines run as (added by the package manager, on every
  router with burrow, whether it runs such a tunnel or not);
  `/usr/libexec/burrow-publish`, which loads their guards and tells procd
  which engines to run; `/etc/init.d/burrow-tunnel`, which loads the
  guards at boot before the network comes up and then makes the tunnels'
  devices; and `/usr/libexec/burrow-tun`, which makes a tunnel's device and
  puts its address and routes on it (netifd only brings the interface up on
  it, as `proto none`). On a router without process tunnels they do
  nothing: no firewall table, no device, no process.
- `burrow-relay`, when installed — `/usr/libexec/burrow-relay`, and the user
  and group `burrowrelay` it runs as. It has no configuration and no init
  script of its own: burrow runs it under procd as the service
  `burrow-relays`, one process for each instance that needs it.
- `luci-app-burrow` — the page under **VPN → burrow**, its menu entry and its
  access control.
- Each provider package — its module under
  `/usr/share/ucode/burrow/provider/<id>.uc` and its LuCI plugin under
  `/www/luci-static/resources/burrow/provider/`.

## From source

The packages are plain OpenWrt packages: `burrow`, one `burrow-<id>` per directory
under `providers/`, and `luci-app-burrow`; `burrow-relay` (`relay/`) is different, its
program being built with Go outside the SDK and only carried by the package
(`relay/Makefile`, `scripts/relay-binaries.sh`). Build them from the root of a
checkout, with the OpenWrt SDK for 24.10 or 25.12, the way CI does (the feed
commands run in a subshell so that the copies below, which are relative to the
checkout, still find the sources):

```sh
SDK=/path/to/openwrt-sdk-...
(cd "$SDK" && ./scripts/feeds update -a)
cp -r burrow "$SDK/package/burrow"
cp -r providers/proton "$SDK/package/burrow-proton"
cp -r providers/nord "$SDK/package/burrow-nord"
cp -r providers/mullvad "$SDK/package/burrow-mullvad"
cp -r providers/airvpn "$SDK/package/burrow-airvpn"
cp -r providers/wireguard "$SDK/package/burrow-wireguard"
cp -r providers/adguard "$SDK/package/burrow-adguard"
# Stamps the current Proton client version into the copy being packaged
providers/proton/stamp-appversion.sh \
  "$SDK/package/burrow-proton/files/usr/share/ucode/burrow/provider/proton/api.uc"
cp -r luci-app-burrow "$SDK/feeds/luci/applications/luci-app-burrow"
# Only now does defconfig see the packages; one copied after it is not built
(cd "$SDK" && ./scripts/feeds update -i luci && ./scripts/feeds install -a)
# burrow-adguard depends on trusttunnel-client from the TrustTunnel feed,
# pinned to the commit CI builds with; only that package of it is installed
echo 'src-git trusttunnel https://github.com/TrustTunnel/TrustTunnelOpenWrt.git^947aace7677924b30269c19c56f7ad4b8ccff0df' \
  >> "$SDK/feeds.conf.default"
(cd "$SDK" && ./scripts/feeds update trusttunnel && ./scripts/feeds install trusttunnel-client && make defconfig)
# An apk build signs every package with private-key.pem in the SDK root
openssl ecparam -name prime256v1 -genkey -noout -out "$SDK/private-key.pem"
openssl ec -in "$SDK/private-key.pem" -pubout -out "$SDK/public-key.pem"
# jsmin, which luci.mk minifies the page with
make -C "$SDK" package/feeds/luci/luci-base/host/compile NO_DEPS=1
make -C "$SDK" package/burrow/compile package/burrow-proton/compile \
  package/burrow-nord/compile package/burrow-mullvad/compile \
  package/burrow-airvpn/compile package/burrow-wireguard/compile \
  package/burrow-adguard/compile package/luci-app-burrow/compile NO_DEPS=1 V=s
```

[Development](development.md) has the full recipe, including why the build
runs with `NO_DEPS` and the package check CI makes afterwards. `NO_DEPS`
also means `trusttunnel-client` is not built: on the router it comes from the
TrustTunnel feed ([above](#adguard-vpn-the-trusttunnel-client-feed)). Install
the result on the router:

```sh
opkg install ./burrow_*.ipk ./burrow-proton_*.ipk ./luci-app-burrow_*.ipk   # 24.10
apk add --allow-untrusted ./burrow-*.apk ./burrow-proton-*.apk ./luci-app-burrow-*.apk   # snapshots (apk)
```

A package built this way is signed with the throwaway key made above, which
the router does not know; `--allow-untrusted` tells apk to accept that.

## Upgrading and removing

An upgrade keeps `/etc/config/burrow`, `/etc/burrow` and everything the
package wrote into `/etc/config/network`, `/etc/config/firewall` and
`/etc/config/dhcp`. burrow runs its own config migrations when the package is
upgraded (after a firmware upgrade, on the first boot), before the service
starts.

Removing `burrow` leaves the router as it was before it: everything the
package created and stamped as its own goes with it — the firewall zone with
its forwardings and rules (the kill switch and the IPv6 block included), the
steering rules and routes, the WireGuard interfaces and their peers, and the
DNS override; for AdGuard VPN instances also their engines, their TUN devices,
burrow's own firewall table `inet burrow` and the engine user `burrowtun` —
and firewall and network are reloaded once. Objects you made
yourself are never touched, and a `tunlink` you set yourself stays.
`/etc/config/burrow` stays as well (it is a conffile; delete it by hand for a
clean slate), while `/etc/burrow` goes with the package, so a reinstall means
signing in again.

Reinstalling the same version is not a removal. `opkg install
--force-reinstall burrow` runs the package's removal scripts before it installs
the package again; burrow recognises that and treats it as an upgrade, so
nothing is taken back and nothing is lost, whatever the package file is called
and also when the option is set in `opkg.conf`. If the installation then fails,
burrow's programs are gone but its data and the configured tunnels, firewall
rules and routes stay: install the package again to go on, and then remove it
if you want them gone. Versions up to 0.5.0 recognise a forced reinstall only
by the package's own name (`burrow` or `burrow_*.ipk`) and by the option on the
command line, and remove everything otherwise. apk's `apk fix --reinstall
burrow` runs the upgrade scripts and keeps everything as well.

If the removal fails, it says why — which file could not be saved, which
daemon did not accept the reload — and it can be run again while the package
is still there. A failure does not undo what the removal already saved or
loaded; the retry does what is left. What a failure means depends on where
it happened.

A configuration file that could not be saved (`/etc/config/firewall`,
`network` or `dhcp`) stops the removal right there. Nothing after it is saved
and nothing is reloaded, so the running router is exactly as before: the
tunnels and the kill switch stay up together. If the router restarts before
the retry and the firewall was saved but the network was not, LAN may have no
internet until the removal is run again — or, with an instance that routes
all LAN traffic, may reach the internet through the WAN rather than the
tunnel, since it is the kill switch that was already removed. The router
itself stays reachable from the LAN.

A daemon that did not accept the reload (the firewall, netifd or odhcpd) is
the other case. By then every file was saved, so the cleanup is on disk and
the other daemons may already have loaded their part of it: the running
router is already partly cleaned up, not as before, and LAN may lose its
internet until the removal is run again and the refused reload goes through.
An `rt_tables` entry that could not be removed fails the removal the same
way: everything else was saved and reloaded, and the retry takes the entry
out.

Until the removal is retried, burrow itself stays stopped, after a restart of
the router too. The networks an AdGuard VPN instance protects stay cut off
meanwhile: its engine does not run (one still running stops at the next
network event), nothing of those networks is forwarded, and the router
refuses their DNS queries. Starting the service (`/etc/init.d/burrow start`)
is the decision to keep the package: the tunnels come back by themselves.

## A root filesystem not owned by root

burrow keeps the AdGuard VPN engine's files and its own private state in
directories that only root may change, and checks each one, `/` included,
before it relies on it. Community images and restored backups often leave the
root filesystem (on OpenWrt the upper directory of the overlay mounted at `/`)
owned by the uid of whoever built them. burrow accepts that when no account,
subordinate uid range or running process of the router has that uid: nobody
on the router can act as it. When one does, burrow does not start an engine
(the package's removal is refused the same way) and names the
fix, for example `/ is not owned by root but by uid 1000, which the account …
has, and whoever acts as it can replace what is under it: give it to root:
chown 0:0 / (/ is an overlay: that changes the owner of its upper directory
/overlay/upper)`. Run what it names:

```sh
chown 0:0 /
```

Give `/` itself to root, not the overlay's upper directory: changed under
the mounted overlay, the upper directory reads as root's at once while the
old owner can still change `/` once more.

## Coming from protonvpn-wireguard or nordvpn-wireguard

Remove the old packages first:

```sh
opkg remove luci-app-protonvpn protonvpn-wireguard      # OpenWrt 24.10
opkg remove luci-app-nordvpn nordvpn-wireguard
apk del luci-app-protonvpn protonvpn-wireguard          # snapshots (apk)
apk del luci-app-nordvpn nordvpn-wireguard
```

burrow does not import their settings: sign in again and set up your
instances.
