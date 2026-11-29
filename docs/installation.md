# Installation

**English** · [Русский](installation.ru.md) · [Deutsch](installation.de.md) · [← README](../README.md)

## From the signed package feed (recommended)

CI builds signed, architecture-independent packages for every release and
publishes them to <https://aladex.github.io/burrow/>. The feed goes live with
the first release.

**OpenWrt 24.10 (opkg):**

```sh
# <id> is the usign key file under keys/ in the repository, named by its
# 16 lowercase hex characters
wget -O /etc/opkg/keys/<id> https://aladex.github.io/burrow/keys/<id>
echo 'src/gz burrow https://aladex.github.io/burrow/packages/opkg' \
  >> /etc/opkg/customfeeds.conf
opkg update
opkg install luci-app-burrow burrow-proton
```

**OpenWrt snapshots / 25.x (apk):**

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
what burrow needs (WireGuard, `wg`, `curl`, the CA bundle, rpcd with its ucode
module, ucode with its `fs`, `math`, `ubus`, `uci` and `uloop` modules) comes
in as dependencies.

Log out of LuCI and back in after installing, then open **VPN → burrow**.

## What lands on the router

- `/etc/config/burrow` — the settings, one `config instance` section per
  tunnel ([Configuration](configuration.md)). It is a conffile: an upgrade
  keeps it, editing it is yours.
- `/usr/bin/burrow-service` — the daemon, run by procd as the `burrow` service;
  and the one-shot workers `burrow-apply`, `burrow-rotate`,
  `burrow-cache-update`, `burrow-uplink`
  ([Command line](cli.md)).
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
directory under `providers/`, and `luci-app-burrow`. Build them with the
OpenWrt SDK for 24.10 or snapshots, the way CI does:

```sh
SDK=/path/to/openwrt-sdk-...
cd "$SDK" && ./scripts/feeds update -a && ./scripts/feeds install -a && make defconfig
cp -r burrow "$SDK/package/burrow"
cp -r providers/proton "$SDK/package/burrow-proton"
cp -r providers/nord "$SDK/package/burrow-nord"
cp -r luci-app-burrow "$SDK/feeds/luci/applications/luci-app-burrow"
cd "$SDK" && ./scripts/feeds update -i luci && ./scripts/feeds install -a
# An apk build signs every package with private-key.pem in the SDK root
openssl ecparam -name prime256v1 -genkey -noout -out "$SDK/private-key.pem"
openssl ec -in "$SDK/private-key.pem" -pubout -out "$SDK/public-key.pem"
# jsmin, which luci.mk minifies the page with
make -C "$SDK" package/feeds/luci/luci-base/host/compile NO_DEPS=1
make -C "$SDK" package/burrow/compile package/burrow-proton/compile \
  package/burrow-nord/compile package/luci-app-burrow/compile NO_DEPS=1 V=s
```

[Development](development.md) has the full recipe, including why the build
runs with `NO_DEPS` and the package check CI makes afterwards. Install the
result on the router:

```sh
opkg install ./burrow_*.ipk ./burrow-proton_*.ipk ./luci-app-burrow_*.ipk   # 24.10
apk add --allow-untrusted ./burrow-*.apk ./burrow-proton-*.apk ./luci-app-burrow-*.apk   # snapshots / 25.x
```

A package built this way is signed with the throwaway key made above, which
the router does not know; `--allow-untrusted` tells apk to accept that.

## Upgrading and removing

An upgrade keeps `/etc/config/burrow`, `/etc/burrow` and everything the
package wrote into `/etc/config/network`, `/etc/config/firewall` and
`/etc/config/dhcp`. burrow runs its own config migrations on the first boot
after the upgrade, before the service starts.

Removing `burrow` takes back what it wrote into `/etc/config/network` for the
tunnels' own path — the endpoint guards and the `tunlink` values it set, the
no-uplink placeholder included — and `/etc/burrow` goes with it, so a reinstall
means signing in again. A `tunlink` you set yourself stays. If netifd does not
accept the reload, the removal fails with the service stopped and can simply be
run again while the package is still there. The instances' interfaces and peers
stay in `/etc/config/network`; delete them there if you no longer want them.

## Coming from protonvpn-wireguard or nordvpn-wireguard

Remove the old packages first:

```sh
opkg remove luci-app-protonvpn protonvpn-wireguard      # OpenWrt 24.10
opkg remove luci-app-nordvpn nordvpn-wireguard
apk del luci-app-protonvpn protonvpn-wireguard          # snapshots / 25.x
apk del luci-app-nordvpn nordvpn-wireguard
```

burrow does not import their settings: sign in again and set up your
instances.
