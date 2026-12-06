# Installation

[English](installation.md) · [Русский](installation.ru.md) · **Deutsch** · [← README](../README.de.md)

## Aus dem signierten Paket-Feed (empfohlen)

Die CI baut für jeden Release signierte, architekturunabhängige Pakete und
veröffentlicht sie unter <https://aladex.github.io/burrow/>.

**OpenWrt 24.10 (opkg):**

```sh
# der usign-Schlüssel des Feeds, auch unter keys/ im Repository
wget -O /etc/opkg/keys/9e948a869cc83e31 https://aladex.github.io/burrow/keys/9e948a869cc83e31
echo 'src/gz burrow https://aladex.github.io/burrow/packages/opkg' \
  >> /etc/opkg/customfeeds.conf
opkg update
opkg install luci-app-burrow burrow-proton
```

**OpenWrt Snapshots (apk):**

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
ist. Alles weitere, was burrow braucht (WireGuard, `wg`, `ip`, `curl`,
`openssl`, das CA-Bündel, rpcd mit dem ucode-Modul, ucode mit den Modulen `fs`,
`math`, `ubus`, `uci` und `uloop`), kommt als Abhängigkeit mit.

Melde dich nach der Installation bei LuCI ab und wieder an, dann öffne
**VPN → burrow**.

## Was auf dem Router landet

- `/etc/config/burrow` — die Einstellungen, ein `config instance`-Abschnitt je
  Tunnel ([Konfiguration](configuration.de.md)). Eine Conffile: ein Upgrade
  behält sie, ihre Bearbeitung ist deine Sache.
- `/usr/bin/burrow-service` — der Daemon, den procd als Dienst `burrow` führt;
  dazu die Einmal-Werker `burrow-apply`, `burrow-rotate`,
  `burrow-cache-update`, `burrow-uplink`
  ([Befehlszeile](cli.de.md)); und `burrow-instance-owners`, den das Skript
  der Konfigurationsmigration aufruft, um zu erfahren, welche Interfaces den
  Instanzen gehören.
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
pro Verzeichnis unter `providers/`, und `luci-app-burrow`. Baue sie vom Stamm
eines Checkouts aus mit dem OpenWrt-SDK für 24.10 oder Snapshots, so wie die CI
es tut (die Feed-Befehle laufen in einer Subshell, damit die Kopien darunter,
die relativ zum Checkout sind, die Quellen noch finden):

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

Das vollständige Rezept, samt dem Warum hinter `NO_DEPS` und der Paketprüfung,
die die CI danach fährt, steht in [Entwicklung](development.de.md). Installiere
das Ergebnis auf dem Router:

```sh
opkg install ./burrow_*.ipk ./burrow-proton_*.ipk ./luci-app-burrow_*.ipk   # 24.10
apk add --allow-untrusted ./burrow-*.apk ./burrow-proton-*.apk ./luci-app-burrow-*.apk   # Snapshots (apk)
```

Ein so gebautes Paket ist mit dem Wegwerfschlüssel von oben signiert, den der
Router nicht kennt; `--allow-untrusted` heißt apk, das zu akzeptieren.

## Upgrade und Entfernen

Ein Upgrade behält `/etc/config/burrow`, `/etc/burrow` und alles, was das
Paket nach `/etc/config/network`, `/etc/config/firewall` und `/etc/config/dhcp`
geschrieben hat. Die eigenen Konfigurationsmigrationen von burrow laufen beim
Upgrade des Pakets (nach einem Firmware-Upgrade beim ersten Boot), bevor der
Dienst startet.

Das Entfernen von `burrow` lässt den Router zurück, wie er vorher war: Alles,
was das Paket erzeugt und als das seine gestempelt hat, geht mit — die
Firewall-Zone mit ihren Forwardings und Regeln (Kill Switch und IPv6-Block
eingeschlossen), die Regeln und Routen des gelenkten Routings, die
WireGuard-Schnittstellen mit ihren Peers und der DNS-Override —, danach werden
Firewall und Netzwerk einmal neu geladen. Selbst erzeugte Objekte werden nie
berührt, und ein selbst gesetzter `tunlink` bleibt. `/etc/config/burrow` bleibt
ebenfalls (eine Conffile; von Hand löschen, wenn du mit einem leeren Blatt
anfangen willst), während `/etc/burrow` mit dem Paket geht, sodass eine
Neuinstallation eine neue Anmeldung bedeutet.

Dieselbe Version neu zu installieren ist kein Entfernen. `opkg install
--force-reinstall burrow` führt erst die Entfernungsskripte des Pakets aus und
installiert es dann neu; burrow erkennt das und verhält sich wie bei einem
Upgrade, sodass nichts zurückgenommen wird und nichts verloren geht. Erkannt
wird nur die Option auf der Befehlszeile, nicht eine in `opkg.conf` gesetzte
(`option force_reinstall`): dann wäre es ein vollständiges Entfernen. `apk fix
--reinstall burrow` führt bei apk die Upgrade-Skripte aus und behält ebenso
alles.

Schlägt das Entfernen fehl, sagt es warum — welche Datei sich nicht speichern
ließ, welcher Daemon das Reload nicht angenommen hat —, und es lässt sich
wiederholen, solange das Paket noch da ist. Ein Fehlschlag macht nicht
rückgängig, was das Entfernen bereits gespeichert oder geladen hat; das
Wiederholen erledigt den Rest. Was ein Fehlschlag bedeutet, hängt davon ab,
wo er passiert ist.

Eine Konfigurationsdatei, die sich nicht speichern ließ
(`/etc/config/firewall`, `network` oder `dhcp`), hält das Entfernen dort an:
Nach ihr wird nichts gespeichert und nichts neu geladen, der laufende Router
ist also genau wie zuvor — die Tunnel bleiben mit ihrem Kill Switch bestehen.
Startet der Router vor dem Wiederholen neu, und wurde die Firewall
gespeichert, das Netzwerk aber nicht, hat das LAN vielleicht kein Internet,
bis das Entfernen erneut ausgeführt wird — oder, bei einer Instanz, die den
ganzen LAN-Verkehr leitet, geht das Internet vielleicht über den WAN statt
durch den Tunnel, denn der Kill Switch ist mit der Firewall entfernt worden.
Der Router selbst bleibt aus dem LAN erreichbar.

Ein Daemon, der das Reload nicht angenommen hat (Firewall, netifd oder
odhcpd), ist der andere Fall. Zu dem Zeitpunkt waren bereits alle Dateien
gespeichert, das Aufräumen liegt also auf dem Datenträger, und die anderen
Daemons haben ihren Teil davon vielleicht schon geladen: Der laufende Router
ist dann bereits teilweise aufgeräumt und nicht mehr wie zuvor, und das LAN
kann den Internetzugriff verlieren, bis das Entfernen erneut ausgeführt wird
und das verweigerte Reload durchgeht. Ein Eintrag in `rt_tables`, der sich
nicht entfernen ließ, lässt das Entfernen genauso fehlschlagen: Alles andere
wurde gespeichert und neu geladen, und das Wiederholen nimmt auch ihn
heraus.

## Umstieg von protonvpn-wireguard oder nordvpn-wireguard

Entfernen Sie zuerst die alten Pakete:

```sh
opkg remove luci-app-protonvpn protonvpn-wireguard      # OpenWrt 24.10
opkg remove luci-app-nordvpn nordvpn-wireguard
apk del luci-app-protonvpn protonvpn-wireguard          # Snapshots (apk)
apk del luci-app-nordvpn nordvpn-wireguard
```

burrow übernimmt deren Einstellungen nicht: Melden Sie sich erneut an und
richten Sie Ihre Instanzen neu ein.
