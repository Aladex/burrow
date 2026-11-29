# Installation

[English](installation.md) · [Русский](installation.ru.md) · **Deutsch** · [← README](../README.de.md)

## Aus dem signierten Paket-Feed (empfohlen)

Die CI baut für jeden Release signierte, architekturunabhängige Pakete und
veröffentlicht sie unter <https://aladex.github.io/burrow/>. Der Feed geht mit
dem ersten Release live.

**OpenWrt 24.10 (opkg):**

```sh
# <id> ist die usign-Schlüsseldatei unter keys/ im Repository, benannt nach
# 16 Hexadezimalzeichen in Kleinbuchstaben
wget -O /etc/opkg/keys/<id> https://aladex.github.io/burrow/keys/<id>
echo 'src/gz burrow https://aladex.github.io/burrow/packages/opkg' \
  >> /etc/opkg/customfeeds.conf
opkg update
opkg install luci-app-burrow burrow-proton
```

**OpenWrt Snapshots / 25.x (apk):**

```sh
wget -O /etc/apk/keys/burrow-apk.pem \
  https://aladex.github.io/burrow/keys/burrow-apk.pem
echo 'https://aladex.github.io/burrow/packages/apk/packages.adb' \
  >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add luci-app-burrow burrow-proton
```

Füge die Anbieterpakete hinzu, bei denen du ein Konto hast: `burrow-nord`,
`burrow-mullvad`, `burrow-wireguard`. `luci-app-burrow` zieht `burrow` nach, und
jedes Anbieterpaket hängt ebenfalls an `burrow`, sodass `opkg install burrow-nord`
(oder `apk add burrow-nord`) allein eine vollständige Installation ohne LuCI
ist. Alles weitere, was burrow braucht (WireGuard, `wg`, `curl`, das
CA-Bündel, rpcd mit dem ucode-Modul, ucode mit den Modulen `fs`, `math`,
`ubus`, `uci` und `uloop`), kommt als Abhängigkeit mit.

Melde dich nach der Installation bei LuCI ab und wieder an, dann öffne
**VPN → burrow**.

## Was auf dem Router landet

- `/etc/config/burrow` — die Einstellungen, ein `config instance`-Abschnitt je
  Tunnel ([Konfiguration](configuration.de.md)). Eine Conffile: ein Upgrade
  behält sie, ihre Bearbeitung ist deine Sache.
- `/usr/bin/burrow-service` — der Daemon, den procd als Dienst `burrow` führt;
  dazu die Einmal-Werker `burrow-apply`, `burrow-rotate`,
  `burrow-cache-update`, `burrow-uplink`
  ([Befehlszeile](cli.de.md)).
- `/usr/share/rpcd/ucode/burrow.uc` — das ubus-Objekt `burrow`, mit dem die
  Seite und Skripte sprechen.
- `/etc/burrow/` — Laufzeitgeheimnisse, nur für root: Sitzung und Token jedes
  Anbieters, die Schlüsselregistrierungen. Wird bei der ersten Benutzung
  angelegt, überlebt ein Sysupgrade (`/lib/upgrade/keep.d/burrow`) und geht mit
  dem Paket.
- `luci-app-burrow` — die Seite unter **VPN → burrow**, ihr Menüeintrag und
  ihre Zugriffskontrolle.
- Jedes Anbieterpaket — sein Modul unter
  `/usr/share/ucode/burrow/provider/<id>.uc` und sein LuCI-Plugin unter
  `/www/luci-static/resources/burrow/provider/`.

## Aus den Quellen

Die Pakete sind ganz normale OpenWrt-Pakete: `burrow`, je ein `burrow-<id>`
pro Verzeichnis unter `providers/`, und `luci-app-burrow`. Baue sie mit dem
OpenWrt-SDK für 24.10 oder Snapshots, so wie die CI es tut:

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

Das vollständige Rezept, samt dem Warum hinter `NO_DEPS` und der Paketprüfung,
die die CI danach fährt, steht in [Entwicklung](development.de.md). Installiere
das Ergebnis auf dem Router:

```sh
opkg install ./burrow_*.ipk ./burrow-proton_*.ipk ./luci-app-burrow_*.ipk   # 24.10
apk add --allow-untrusted ./burrow-*.apk ./burrow-proton-*.apk ./luci-app-burrow-*.apk   # Snapshots / 25.x
```

Ein so gebautes Paket ist mit dem Wegwerfschlüssel von oben signiert, den der
Router nicht kennt; `--allow-untrusted` heißt apk, das zu akzeptieren.

## Upgrade und Entfernen

Ein Upgrade behält `/etc/config/burrow`, `/etc/burrow` und alles, was das
Paket nach `/etc/config/network`, `/etc/config/firewall` und `/etc/config/dhcp`
geschrieben hat. Die eigenen Konfigurationsmigrationen von burrow laufen beim
ersten Boot nach dem Upgrade, bevor der Dienst startet.

Das Entfernen von `burrow` nimmt zurück, was es für den Weg der Tunnel selbst
nach `/etc/config/network` geschrieben hat: die Endpoint-Wächter und die
gesetzten `tunlink`-Werte, den Kein-Uplink-Platzhalter eingeschlossen, und
`/etc/burrow` geht mit dem Paket, sodass eine Neuinstallation eine neue
Anmeldung bedeutet. Ein selbst gesetzter `tunlink` bleibt. Nimmt netifd das
Reload nicht an, schlägt das Entfernen fehl, mit gestopptem Dienst, und lässt
sich einfach wiederholen, solange das Paket noch da ist. Die Schnittstellen
und Peers der Instanzen bleiben in `/etc/config/network`; lösche sie dort,
wenn du sie nicht mehr willst.

## Umstieg von protonvpn-wireguard oder nordvpn-wireguard

Entfernen Sie zuerst die alten Pakete:

```sh
opkg remove luci-app-protonvpn protonvpn-wireguard      # OpenWrt 24.10
opkg remove luci-app-nordvpn nordvpn-wireguard
apk del luci-app-protonvpn protonvpn-wireguard          # Snapshots / 25.x
apk del luci-app-nordvpn nordvpn-wireguard
```

burrow übernimmt deren Einstellungen nicht: Melden Sie sich erneut an und
richten Sie Ihre Instanzen neu ein.
