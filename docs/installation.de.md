# Installation

[English](installation.md) · [Русский](installation.ru.md) · **Deutsch** · [← README](../README.de.md)

## Aus dem signierten Paket-Feed (empfohlen)

Die CI baut für jeden Release signierte Pakete und veröffentlicht sie unter
<https://aladex.github.io/burrow/>. Alle sind architekturunabhängig bis auf
eines, das optionale [`burrow-relay`](#das-relay-für-tcp-und-tls-burrow-relay): ein
kompiliertes Programm.

**OpenWrt 24.10 (opkg):**

```sh
# der usign-Schlüssel des Feeds, auch unter keys/ im Repository
wget -O /etc/opkg/keys/9e948a869cc83e31 https://aladex.github.io/burrow/keys/9e948a869cc83e31
echo 'src/gz burrow https://aladex.github.io/burrow/packages/opkg' \
  >> /etc/opkg/customfeeds.conf
opkg update
opkg install luci-app-burrow burrow-proton
```

**OpenWrt 25.12 und Snapshots (apk):**

```sh
wget -O /etc/apk/keys/burrow-apk.pem \
  https://aladex.github.io/burrow/keys/burrow-apk.pem
echo 'https://aladex.github.io/burrow/packages/apk/packages.adb' \
  >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add luci-app-burrow burrow-proton
```

Füge die Anbieterpakete hinzu, bei denen du ein Konto hast: `burrow-nord`,
`burrow-mullvad`, `burrow-airvpn`, `burrow-wireguard`, `burrow-adguard`. `luci-app-burrow`
zieht `burrow` nach, und jedes Anbieterpaket hängt ebenfalls an `burrow`,
sodass `opkg install burrow-nord` (oder `apk add burrow-nord`) allein eine
vollständige Installation ohne LuCI ist. Alles weitere, was burrow braucht
(WireGuard, `wg`, `ip`, `curl`, `openssl`, das CA-Bündel, rpcd mit dem
ucode-Modul, ucode mit den Modulen `fs`, `math`, `ubus`, `uci` und `uloop`),
kommt als Abhängigkeit mit. `burrow-adguard` zieht außerdem den
TrustTunnel-Client nach und was er zum Laufen braucht (`kmod-tun`, `ip-full`,
`nftables`); der Client kommt aus einem eigenen Feed, den du vorher hinzufügst
([unten](#adguard-vpn-der-feed-für-den-trusttunnel-client)).
`burrow-airvpn` braucht `burrow` 0.4.0 oder neuer und sonst nichts.
`burrow-proton`, `burrow-mullvad` und `burrow-relay` brauchen `burrow` 0.5.0
oder neuer, `luci-app-burrow` 0.5.1 braucht `burrow` 0.5.1 oder neuer; wird
eines davon aktualisiert oder installiert, wird `burrow` mit aktualisiert.

Netze, die über WLAN laufen, brauchen `ucode-mod-nl80211`: Damit fragt burrow
den Kernel, ob ein WLAN-Interface ein Access Point ist. Die OpenWrt-Images für
Geräte mit WLAN enthalten es. Ohne das Modul nimmt eine AdGuard-VPN-Instanz
kein Netz an, das über WLAN läuft, und sagt warum
(`… is a Wi-Fi device whose mode cannot be read: the ucode nl80211 module
(ucode-mod-nl80211) is not installed`); `opkg install ucode-mod-nl80211`
(oder `apk add ucode-mod-nl80211`) behebt das.

Melde dich nach der Installation bei LuCI ab und wieder an, dann öffne
**VPN → burrow**.

Eine AdGuard-VPN-Instanz kann gleich nach der Installation verbinden, ohne
Neustart des Netzwerks und ohne Neustart des Routers: burrow legt das Gerät
des Tunnels selbst an und setzt seine Adresse und Routen darauf. Ein Upgrade
von einem früheren Build, dessen AdGuard-VPN-Interfaces ein eigenes Protokoll
verwendeten (`proto burrowtun`), wandelt diese Interfaces um und lädt die
Netzwerkkonfiguration neu (`network reload`, kein Neustart).

## AdGuard VPN: der Feed für den TrustTunnel-Client

`burrow-adguard` betreibt AdGuard VPN über den offenen TrustTunnel-Client,
das Paket `trusttunnel-client`. Es steht weder in den Feeds von OpenWrt noch
in dem von burrow; es kommt aus dem eigenen signierten Feed des
TrustTunnel-Projekts unter <https://trusttunnel.github.io/TrustTunnelOpenWrt/>,
gebaut für `x86_64`, `aarch64`, `arm` (v7/v8), `mips` und `mipsel`. Füge
diesen Feed hinzu, bevor du `burrow-adguard` installierst. Die Befehle unten
tun mit dem Paketmanager dasselbe wie das `install.sh` des Projekts, ohne
sonst etwas zu installieren. AdGuard VPN lief bisher auf einem Router mit OpenWrt 24.10 (opkg); auf 25.12
und Snapshots (apk) ist es gebaut, aber noch nicht live getestet.

**OpenWrt 24.10 (opkg).** Die opkg-Pakete sind gegen 22.03.7 gebaut und
laufen auf 24.10; das Verzeichnis ist deine Paketarchitektur (`DISTRIB_ARCH`
in `/etc/openwrt_release`, zum Beispiel `aarch64_cortex-a53`):

```sh
. /etc/openwrt_release
TT=https://trusttunnel.github.io/TrustTunnelOpenWrt/releases/22.03.7/packages/$DISTRIB_ARCH/trusttunnel
echo "src/gz trusttunnel $TT" >> /etc/opkg/customfeeds.conf
# opkg findet den Schlüssel eines Feeds über seinen usign-Fingerabdruck
wget -O /tmp/trusttunnel.pub "$TT/opkg-key.pub"
cp /tmp/trusttunnel.pub "/etc/opkg/keys/$(usign -F -p /tmp/trusttunnel.pub)"
opkg update
opkg install burrow-adguard luci-app-burrow
```

**OpenWrt 25.12 und Snapshots (apk).** Die apk-Pakete sind gegen 25.12.5
gebaut; das Verzeichnis ist die Architektur aus `/etc/apk/arch`:

```sh
TT=https://trusttunnel.github.io/TrustTunnelOpenWrt/releases/25.12.5/packages/$(cat /etc/apk/arch)/trusttunnel
wget -O /etc/apk/keys/trusttunnel.pub "$TT/key-build.pub"
echo "$TT/packages.adb" > /etc/apk/repositories.d/trusttunnel.list
apk update
apk add burrow-adguard luci-app-burrow
```

Derselbe Feed enthält auch `trusttunnel` und `luci-app-trusttunnel`, den
eigenen Dienst des Projekts für den Client. **Installiere sie nicht neben
burrow:** Dieser Dienst bringt eigenes Routing, eine eigene Firewall-Zone und
eigene Neustarts mit, die sich mit denen von burrow beißen. `burrow-adguard`
erklärt den Konflikt, und ist `trusttunnel` trotzdem installiert, startet
burrow keinen AdGuard-VPN-Tunnel und sagt auf der Statuskarte warum:
`the trusttunnel package is installed (…); it runs the same client with
routing and a firewall of its own, which conflict with burrow's: remove it
(opkg remove trusttunnel, or apk del trusttunnel)`. Entferne es (und
`luci-app-trusttunnel`), dann startet burrow den Tunnel bei seinem nächsten
Durchlauf.

## Das Relay für TCP und TLS: burrow-relay

`burrow-relay` überträgt das WireGuard einer Instanz über TCP oder TLS
([Transport](usage.de.md#transport-wireguard-über-tcp-oder-tls)). Nur eine Instanz mit einem
anderen Transport als UDP braucht es, und kein Paket hängt von ihm ab, deshalb
installierst du es von Hand. Es ist ein kompiliertes Programm: Das Paket ist
2,3 bis 2,6 MB groß und belegt installiert 5,5 bis 6,8 MB Flash, zu viel für
einen Router mit sehr wenig davon. Es steht unter GPL-3.0-or-later; der Rest
von burrow unter MIT.

Füge zuerst Schlüssel und Feed von burrow wie oben hinzu.

**OpenWrt 24.10 (opkg).** Das Relay hat für jede Architektur einen eigenen
Feed:

```sh
. /etc/openwrt_release
url=https://aladex.github.io/burrow/packages/opkg-relay/$DISTRIB_ARCH
grep -q '^src/gz burrow_relay ' /etc/opkg/customfeeds.conf ||
	{ wget -q -O /dev/null "$url/Packages.gz" && printf '\nsrc/gz burrow_relay %s\n' "$url" >> /etc/opkg/customfeeds.conf; }
opkg update
opkg install burrow-relay
```

Auf einer Architektur ohne Build wird die Zeile nicht hinzugefügt, und
`opkg install` endet mit `Unknown package 'burrow-relay'`. Trage die Zeile dort
nicht von Hand ein: Danach schlägt jedes `opkg update` fehl.

**OpenWrt 25.12 und Snapshots (apk).** Das Relay liegt im Feed von burrow
selbst:

```sh
url=https://aladex.github.io/burrow/packages/apk/packages.adb
grep -qxF "$url" /etc/apk/repositories.d/customfeeds.list || printf '\n%s\n' "$url" >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add burrow-relay
```

Keinen Build gibt es für `arm_fa526`, `armeb_xscale`, `powerpc_464fp`,
`powerpc_8548` und `powerpc64_e5500`
(`. /etc/openwrt_release; echo $DISTRIB_ARCH` zeigt deine). Der Build für
LoongArch braucht laut Gos Dokumentation einen LA364 oder neueren Prozessor;
ältere LA264 sind nicht erprobt.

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
- Für Prozesstunnel (AdGuard VPN), im Kern: Benutzer und Gruppe `burrowtun`,
  unter denen die Engines laufen (vom Paketmanager angelegt, auf jedem Router
  mit burrow, ob er einen solchen Tunnel betreibt oder nicht);
  `/usr/libexec/burrow-publish`, das ihre Schutzregeln lädt und procd sagt,
  welche Engines laufen sollen; `/etc/init.d/burrow-tunnel`, das die
  Schutzregeln beim Booten lädt, bevor das Netzwerk hochkommt, und danach
  die Geräte der Tunnel anlegt; und `/usr/libexec/burrow-tun`, das das Gerät
  eines Tunnels anlegt und Adresse und Routen darauf setzt (netifd bringt
  darauf nur das Interface hoch, als `proto none`). Auf einem Router ohne
  Prozesstunnel tun sie nichts: keine Firewall-Tabelle, kein Gerät, kein
  Prozess.
- `luci-app-burrow` — die Seite unter **VPN → burrow**, ihr Menüeintrag und
  ihre Zugriffskontrolle.
- `burrow-relay`, wenn installiert — `/usr/libexec/burrow-relay` sowie
  Benutzer und Gruppe `burrowrelay`, unter denen es läuft. Es hat weder eine
  eigene Konfiguration noch ein Init-Skript: burrow lässt es unter procd als
  Dienst `burrow-relays` laufen, ein Prozess je Instanz, die ihn braucht.
- Jedes Anbieterpaket — sein Modul unter
  `/usr/share/ucode/burrow/provider/<id>.uc` und sein LuCI-Plugin unter
  `/www/luci-static/resources/burrow/provider/`.

## Aus den Quellen

Die Pakete sind ganz normale OpenWrt-Pakete: `burrow`, je ein `burrow-<id>` pro
Verzeichnis unter `providers/`, und `luci-app-burrow`; `burrow-relay` (`relay/`) ist
anders: Sein Programm wird mit Go außerhalb des SDK gebaut, und das Paket
liefert es nur aus (`relay/Makefile`, `scripts/relay-binaries.sh`). Baue sie vom
Stamm eines Checkouts aus mit dem OpenWrt-SDK für 24.10 oder 25.12, so wie die
CI es tut (die Feed-Befehle laufen in einer Subshell, damit die Kopien
darunter, die relativ zum Checkout sind, die Quellen noch finden):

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

Das vollständige Rezept, samt dem Warum hinter `NO_DEPS` und der Paketprüfung,
die die CI danach fährt, steht in [Entwicklung](development.de.md). `NO_DEPS`
heißt auch, dass `trusttunnel-client` nicht gebaut wird: Auf dem Router kommt
er aus dem TrustTunnel-Feed ([oben](#adguard-vpn-der-feed-für-den-trusttunnel-client)).
Installiere das Ergebnis auf dem Router:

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
WireGuard-Schnittstellen mit ihren Peers und der DNS-Override; bei
AdGuard-VPN-Instanzen außerdem ihre Engines, ihre TUN-Geräte, burrows eigene
Firewall-Tabelle `inet burrow` und der Engine-Benutzer `burrowtun` —, danach
werden Firewall und Netzwerk einmal neu geladen. Selbst erzeugte Objekte
werden nie berührt, und ein selbst gesetzter `tunlink` bleibt.
`/etc/config/burrow` bleibt ebenfalls (eine Conffile; von Hand löschen, wenn
du mit einem leeren Blatt anfangen willst), während `/etc/burrow` mit dem
Paket geht, sodass eine Neuinstallation eine neue Anmeldung bedeutet.

Dieselbe Version neu zu installieren ist kein Entfernen. `opkg install
--force-reinstall burrow` führt erst die Entfernungsskripte des Pakets aus und
installiert es dann neu; burrow erkennt das und verhält sich wie bei einem
Upgrade, sodass nichts zurückgenommen wird und nichts verloren geht, egal wie
die Paketdatei heißt und auch dann, wenn die Option in `opkg.conf` gesetzt ist.
Schlägt die Installation danach fehl, sind burrows Programme weg, seine Daten
und die eingerichteten Tunnel, Firewall-Regeln und Routen aber noch da:
installiere das Paket erneut, um weiterzumachen, und entferne es dann, wenn sie
weg sollen. Versionen bis 0.5.0 erkennen eine erzwungene Neuinstallation nur am
eigenen Namen des Pakets (`burrow` oder `burrow_*.ipk`) und an der Option auf
der Befehlszeile und entfernen sonst alles. `apk fix --reinstall burrow` führt
bei apk die Upgrade-Skripte aus und behält ebenso alles.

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

Bis das Entfernen wiederholt wird, bleibt burrow selbst angehalten, auch nach
einem Neustart des Routers. Die Netze, die eine AdGuard-VPN-Instanz schützt,
bleiben so lange abgeschnitten: Ihre Engine läuft nicht (eine noch laufende
hält beim nächsten Netzwerkereignis an), aus diesen Netzen wird nichts
weitergeleitet, und der Router beantwortet ihre DNS-Anfragen nicht. Den Dienst
zu starten (`/etc/init.d/burrow start`) ist die Entscheidung, das Paket zu
behalten: Die Tunnel kommen von selbst zurück.

## Ein Root-Dateisystem, das nicht root gehört

burrow legt die Dateien der AdGuard-VPN-Engine und seinen eigenen privaten
Zustand in Verzeichnissen ab, die nur root ändern darf, und prüft jedes davon,
`/` eingeschlossen, bevor es sich darauf verlässt. Community-Images und
zurückgespielte Backups hinterlassen das Root-Dateisystem (unter OpenWrt das
obere Verzeichnis des Overlays, das auf `/` eingehängt ist) oft im Besitz der
UID dessen, der sie gebaut hat. burrow akzeptiert das, wenn kein Konto, kein
untergeordneter UID-Bereich und kein laufender Prozess des Routers diese UID
hat: Dann kann niemand auf dem Router als sie auftreten. Hat sie doch jemand,
startet burrow keine Engine (das Entfernen des Pakets wird ebenso abgelehnt)
und nennt die Abhilfe, zum Beispiel
`/ is not owned by root but by uid 1000, which the account …
has, and whoever acts as it can replace what is under it: give it to root:
chown 0:0 / (/ is an overlay: that changes the owner of its upper directory
/overlay/upper)`. Führe aus, was dort steht:

```sh
chown 0:0 /
```

Gib `/` selbst root, nicht das obere Verzeichnis des Overlays: Unter dem
eingehängten Overlay geändert, gehört das obere Verzeichnis sofort root,
während der alte Eigentümer `/` noch ein Mal ändern kann.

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
