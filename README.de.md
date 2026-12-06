# burrow: ein WireGuard-Client für mehrere VPN-Dienste

<p align="center"><img src="docs/mascot.png" alt="burrow-Maskottchen" width="240"></p>

[English](README.md) · [Русский](README.ru.md) · **Deutsch**

**Unterstützt: Proton VPN, NordVPN, Mullvad VPN und jede WireGuard-`.conf`.
Weitere Anbieter sind geplant.**

burrow ist ein WireGuard-Client für OpenWrt, der über einen Kern und eine
LuCI-Seite mit mehreren VPN-Diensten spricht. Der Kern ist unabhängig vom
Anbieter: er verwaltet die Instanzen (jede mit eigener WireGuard-Schnittstelle
und eigenem Schlüssel), das Routing (gesamter LAN-Verkehr, ausgewählte Netze
oder eine eigene Tabelle), den Kill Switch, die IPv6-Behandlung, die
Serverrotation, den Watchdog, die Handshake-Prüfung und den Server-Cache. Ein
Anbieterpaket fügt einen Dienst hinzu: `burrow-proton`, `burrow-nord`,
`burrow-mullvad` oder `burrow-wireguard` für jede WireGuard-`.conf`. Instanzen
verschiedener Anbieter laufen nebeneinander.

> **Inoffiziell.** burrow ist weder mit Proton AG noch mit Nord Security oder
> Mullvad VPN AB verbunden, wird von ihnen weder unterstützt noch befürwortet.
> „Proton“, „ProtonVPN“, „NordVPN“, „NordLynx“ und „Mullvad VPN“ sind Marken
> ihrer jeweiligen Inhaber und werden hier nur genannt, um zu sagen, was
> unterstützt wird. Verwende bei jedem Dienst dein eigenes Konto.

![Die LuCI-Seite](docs/screenshots/overview.png)

## Unterstützte Releases

OpenWrt 24.10 (opkg) und OpenWrt Snapshots (apk). Die Pakete enthalten
nur Skripte und Daten, ein Build dient also jeder Zielplattform. OpenWrt 25.x
(apk) dürfte ebenfalls funktionieren, ist aber nicht getestet.

## Schnellstart

Die CI baut für jeden Release signierte Pakete und veröffentlicht sie unter
<https://aladex.github.io/burrow/>.

**OpenWrt 24.10 (opkg):**

```sh
# der usign-Schlüssel des Feeds, auch unter keys/ in diesem Repository
wget -O /etc/opkg/keys/9e948a869cc83e31 https://aladex.github.io/burrow/keys/9e948a869cc83e31
echo 'src/gz burrow https://aladex.github.io/burrow/packages/opkg' \
  >> /etc/opkg/customfeeds.conf
opkg update
opkg install luci-app-burrow burrow-proton      # und jedes weitere Anbieterpaket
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

Melde dich nach der Installation bei LuCI ab und wieder an, dann öffne
**VPN → burrow**. Drücke unter **Providers** auf **+ Add account**, wähle den
Anbieter und einen Namen für das Konto und melde dich an, wie es verlangt wird
(bei WireGuard importierst du eine `.conf` in der Zeile des neuen Kontos).
Drücke unter **Instances** auf **Add instance**, gib ihr einen Namen und
wähle dieses Konto, dann ihre Standorte. Wähle danach unter **Traffic
routing**, was durch sie geht: Hake **Route all LAN traffic through the VPN**
an oder die Netze unter **Steered networks**. Bis dahin geht nichts durch die
Instanz, und die Statuskarte sagt das. Drücke **Save and reconnect**.
Ohne LuCI installiere nur `burrow` und das
Anbieterpaket und arbeite über die [Konfiguration](docs/configuration.de.md)
und die [Befehlszeile](docs/cli.de.md).
`opkg install --force-reinstall burrow` behält Konfiguration, Schlüssel und
Zustand wie ein Upgrade; siehe [Upgrade und Entfernen](docs/installation.de.md#upgrade-und-entfernen).

Für einen eigenen Build siehe [Installation](docs/installation.de.md).

## Anbieterpakete

| Paket | Anmeldung | Verbindungsarten | IPv6 im Tunnel |
|---|---|---|---|
| `burrow-proton` | Proton-Benutzername und Passwort, im Browser in einen Beweis verwandelt; ein Zwei-Faktor-Code, wenn das Konto einen verwendet | Standard, Secure Core, Tor | auf den Servern, die es weiterleiten |
| `burrow-nord` | ein Access-Token aus dem Nord-Account-Dashboard | Standard, Double VPN, Onion over VPN | keines |
| `burrow-mullvad` | die Kontonummer | Standard, Multihop | auf jedem Server |
| `burrow-wireguard` | keine; eine WireGuard-`.conf` wird importiert | Standard (jeder importierte Peer ist ein Server) | wie in der Datei |

Jede Instanz hat ihre eigene Schlüsselregistrierung bei ihrem Anbieter und
behält ihren Schlüssel über alle Server; die Rotation wechselt nur den Peer.
Bei NordVPN und WireGuard ist es derselbe Schlüssel für jede Instanz eines
Kontos. Die Konten, die du nutzt, fügst du im Reiter Providers hinzu, bei
Bedarf mehrere eines Dienstes (bis zu acht auf einem Router); jede Instanz
nutzt eines davon, und die Instanzen eines Kontos teilen dessen Anmeldung und
Serverliste.

## Umstieg von protonvpn-wireguard oder nordvpn-wireguard

Entferne zuerst die alten Pakete, dann installiere burrow:

```sh
opkg remove luci-app-protonvpn protonvpn-wireguard      # OpenWrt 24.10
opkg remove luci-app-nordvpn nordvpn-wireguard
```

```sh
apk del luci-app-protonvpn protonvpn-wireguard          # Snapshots (apk)
apk del luci-app-nordvpn nordvpn-wireguard
```

Führe das Paar aus, das zu dem gehört, was du installiert hast. Ihre
Feed-Zeilen können ebenso aus `/etc/opkg/customfeeds.conf` oder
`/etc/apk/repositories.d/customfeeds.list` verschwinden.

burrow importiert deren Einstellungen nicht. Es liest weder
`/etc/config/protonvpn` noch `/etc/config/nordvpn`, und nichts der alten
Installation wird weiterverwendet: melde dich neu an, lege für jeden Tunnel,
den du hattest, eine Instanz an und stelle ihre Standorte und das Routing neu
ein. Diese beiden Dateien darfst du löschen.

## Nicht unterstützt

- OpenVPN und IKEv2: burrow spricht nur WireGuard.
- Proton Stealth, die obfuszierten Server von NordVPN.
- Mullvad DAITA, quantenresistente Tunnel und Verschleierung (Shadowsocks,
  QUIC, LWO): dafür braucht es Mullvads eigenen Client.
- Rotation der Mullvad-Geräteschlüssel: burrow behält den Schlüssel eines
  Geräts und rotiert ihn nicht.

## Dokumentation

- [Installation](docs/installation.de.md) — der signierte Paket-Feed oder ein Build aus den Quellen
- [Verwendung](docs/usage.de.md) — Anmeldung, Instanzen, Standorte, Rotation
- [Traffic-Routing](docs/routing.de.md) — Routing-Modi, Kill Switch, die IPv6-Modi
- [Konfiguration](docs/configuration.de.md) — jede Option in `/etc/config/burrow`
- [Befehlszeile](docs/cli.de.md) — die ubus-API, die Programme, Dienste und Logs
- [Wie es funktioniert](docs/architecture.de.md) — die Pakete, Schlüssel, Sicherheit
- [Anbietervertrag](docs/provider-contract.md) — was ein Anbieterpaket leisten muss
- [Entwicklung](docs/development.de.md) — Tests und CI

## Verwandte Projekte

- [protonvpn-wg-luci](https://github.com/Aladex/protonvpn-wg-luci) und
  [nordvpn-luci](https://github.com/Aladex/nordvpn-luci): die beiden
  Ein-Dienst-Pakete, aus denen burrow entstanden ist.

## Unterstützen

<p align="center"><a href="https://ko-fi.com/burrowwrt"><img src="docs/donate.png" alt="burrow auf Ko-fi unterstützen" width="200"></a></p>

burrow entsteht in der Freizeit. Wenn es dir nützt, kannst du die Entwicklung
auf [Ko-fi](https://ko-fi.com/burrowwrt) unterstützen.

## Lizenz

[MIT](LICENSE) — mach damit, was du willst, behalte nur den Copyright-Hinweis.
