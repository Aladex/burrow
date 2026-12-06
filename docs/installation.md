# Installation

**English** · [Русский](installation.ru.md) · [Deutsch](installation.de.md) · [← README](../README.md)

## From the signed package feed (recommended)

CI builds signed, architecture-independent packages for every release and
publishes them to <https://aladex.github.io/burrow/>.

**OpenWrt 24.10 (opkg):**

```sh
# the feed's usign key, also in keys/ of the repository
wget -O /etc/opkg/keys/9e948a869cc83e31 https://aladex.github.io/burrow/keys/9e948a869cc83e31
echo 'src/gz burrow https://aladex.github.io/burrow/packages/opkg' \
  >> /etc/opkg/customfeeds.conf
opkg update
opkg install luci-app-burrow burrow-proton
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

Add the provider packages you have accounts with: `burrow-nord`,
`burrow-mullvad`, `burrow-wireguard`. `luci-app-burrow` pulls in `burrow`, and
every provider package pulls in `burrow` too, so `opkg install burrow-nord`
(or `apk add burrow-nord`) alone is a complete headless install. The rest of
what burrow needs (WireGuard, `wg`, `ip`, `curl`, `openssl`, the CA bundle,
rpcd with its ucode module, ucode with its `fs`, `math`, `ubus`, `uci` and
`uloop` modules) comes in as dependencies.

Log out of LuCI and back in after installing, then open **VPN → burrow**.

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
- `luci-app-burrow` — the page under **VPN → burrow**, its menu entry and its
  access control.
- Each provider package — its module under
  `/usr/share/ucode/burrow/provider/<id>.uc` and its LuCI plugin under
  `/www/luci-static/resources/burrow/provider/`.

## From source

The packages are plain OpenWrt packages: `burrow`, one `burrow-<id>` per
directory under `providers/`, and `luci-app-burrow`. Build them from the root
of a checkout, with the OpenWrt SDK for 24.10 or snapshots, the way CI does
(the feed commands run in a subshell so that the copies below, which are
relative to the checkout, still find the sources):

```sh
SDK=/path/to/openwrt-sdk-...
(cd "$SDK" && ./scripts/feeds update -a)
cp -r burrow "$SDK/package/burrow"
cp -r providers/proton "$SDK/package/burrow-proton"
cp -r providers/nord "$SDK/package/burrow-nord"
cp -r providers/mullvad "$SDK/package/burrow-mullvad"
cp -r providers/wireguard "$SDK/package/burrow-wireguard"
# Stamps the current Proton client version into the copy being packaged
providers/proton/stamp-appversion.sh \
  "$SDK/package/burrow-proton/files/usr/share/ucode/burrow/provider/proton/api.uc"
cp -r luci-app-burrow "$SDK/feeds/luci/applications/luci-app-burrow"
# Only now does defconfig see the packages; one copied after it is not built
(cd "$SDK" && ./scripts/feeds update -i luci && ./scripts/feeds install -a && make defconfig)
# An apk build signs every package with private-key.pem in the SDK root
openssl ecparam -name prime256v1 -genkey -noout -out "$SDK/private-key.pem"
openssl ec -in "$SDK/private-key.pem" -pubout -out "$SDK/public-key.pem"
# jsmin, which luci.mk minifies the page with
make -C "$SDK" package/feeds/luci/luci-base/host/compile NO_DEPS=1
make -C "$SDK" package/burrow/compile package/burrow-proton/compile \
  package/burrow-nord/compile package/burrow-mullvad/compile \
  package/burrow-wireguard/compile package/luci-app-burrow/compile NO_DEPS=1 V=s
```

[Development](development.md) has the full recipe, including why the build
runs with `NO_DEPS` and the package check CI makes afterwards. Install the
result on the router:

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
DNS override — and firewall and network are reloaded once. Objects you made
yourself are never touched, and a `tunlink` you set yourself stays.
`/etc/config/burrow` stays as well (it is a conffile; delete it by hand for a
clean slate), while `/etc/burrow` goes with the package, so a reinstall means
signing in again.

Reinstalling the same version is not a removal. `opkg install
--force-reinstall burrow` runs the package's removal scripts before it installs
the package again; burrow recognises that and treats it as an upgrade, so
nothing is taken back and nothing is lost. It recognises the option only on
the command line, not when it is set in `opkg.conf` (`option force_reinstall`):
there it would be a full removal. apk's `apk fix --reinstall burrow` runs the
upgrade scripts and keeps everything as well.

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
