# burrow: ein VPN-Client für mehrere VPN-Dienste

<p align="center"><img src="docs/mascot.png" alt="burrow-Maskottchen" width="240"></p>

[English](README.md) · [Русский](README.ru.md) · **Deutsch**

**Unterstützt: Proton VPN, NordVPN, Mullvad VPN, AirVPN, AdGuard VPN und
jede WireGuard-`.conf`. Weitere Anbieter sind geplant.**

burrow ist ein VPN-Client für OpenWrt, der mehrere Anbieter bedient und dabei
Routing, Kill Switch und DNS in der Hand des Routers lässt. Mehrere
VPN-Dienste laufen über einen Kern und eine LuCI-Seite. Der Kern ist
unabhängig vom Anbieter: er verwaltet die Instanzen (jede mit eigenem Tunnel),
das Routing (gesamter LAN-Verkehr, ausgewählte Netze oder eine eigene
Tabelle), den Kill Switch, die IPv6-Behandlung, das VPN-DNS, die
Serverrotation, den Watchdog, die Prüfung, ob ein neuer Tunnel wirklich
Verkehr trägt, und den Server-Cache. Ein Anbieterpaket fügt einen Dienst hinzu
und bringt den Tunnel mit, den dieser Dienst spricht: `burrow-proton`,
`burrow-nord`, `burrow-mullvad`, `burrow-airvpn` und `burrow-wireguard` (jede
WireGuard-`.conf`) nutzen WireGuard im Kernel; `burrow-adguard` spricht das TrustTunnel-Protokoll
von AdGuard VPN über den offenen TrustTunnel-Client, den burrow selbst startet
und einsperrt. Instanzen verschiedener Anbieter laufen nebeneinander.

> **Inoffiziell.** burrow ist weder mit Proton AG noch mit Nord Security,
> Mullvad VPN AB, AdGuard Software Ltd. oder AirVPN verbunden, wird von ihnen
> weder unterstützt noch befürwortet. „Proton“, „ProtonVPN“, „NordVPN“,
> „NordLynx“, „Mullvad VPN“, „AirVPN“, „AdGuard“ und „AdGuard VPN“ sind Marken
> ihrer jeweiligen Inhaber und werden hier nur genannt, um zu sagen, was
> unterstützt wird. Verwende bei jedem Dienst dein eigenes Konto.

![Die LuCI-Seite](docs/screenshots/overview.png)

## Unterstützte Releases

OpenWrt 24.10 (opkg) sowie OpenWrt 25.12 und Snapshots (apk; gegen 25.12
gebaut). Die Pakete enthalten nur Skripte und Daten, ein Build dient also jeder
Zielplattform — außer beim optionalen Relay `burrow-relay`, einem
kompilierten Programm, das je
[Architektur](docs/installation.de.md#das-relay-für-tcp-und-tls-burrow-relay) gebaut wird.
Auf einem echten Router lief bisher nur 24.10.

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

**OpenWrt 25.12 und Snapshots (apk):**

```sh
wget -O /etc/apk/keys/burrow-apk.pem \
  https://aladex.github.io/burrow/keys/burrow-apk.pem
echo 'https://aladex.github.io/burrow/packages/apk/packages.adb' \
  >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add luci-app-burrow burrow-proton
```

`burrow-adguard` braucht vorher noch einen Feed, den mit dem
TrustTunnel-Client: siehe [AdGuard VPN](docs/installation.de.md#adguard-vpn-der-feed-für-den-trusttunnel-client)
in der Installation. AdGuard VPN lief bisher auf einem Router mit OpenWrt 24.10 (opkg); auf 25.12
und Snapshots (apk) ist es gebaut, aber noch nicht live getestet.
`burrow-airvpn` braucht `burrow` 0.4.0 oder neuer; mit dem Dienst von AirVPN
lief es auf einem Router mit OpenWrt 24.10 (opkg).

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

| Paket | Protokoll | Anmeldung | Verbindungsarten | IPv6 im Tunnel |
|---|---|---|---|---|
| `burrow-proton` | WireGuard | Proton-Benutzername und Passwort, im Browser in einen Beweis verwandelt; ein Zwei-Faktor-Code, wenn das Konto einen verwendet | Standard, Secure Core, Tor | auf den Servern, die es weiterleiten |
| `burrow-nord` | WireGuard (NordLynx) | ein Access-Token aus dem Nord-Account-Dashboard | Standard, Double VPN, Onion over VPN | keines |
| `burrow-mullvad` | WireGuard | die Kontonummer | Standard, Multihop | auf jedem Server |
| `burrow-airvpn` | WireGuard | ein API-Schlüssel aus der Client Area von AirVPN | Standard | auf jedem Server, so erklärt es burrow (durch den Tunnel bisher auf zwei Servern geprüft) |
| `burrow-wireguard` | WireGuard | keine; eine WireGuard-`.conf` wird importiert | Standard (jeder importierte Peer ist ein Server) | wie in der Datei |
| `burrow-adguard` | TrustTunnel (HTTP/2 oder HTTP/3 über TLS), über den offenen TrustTunnel-Client | ein Code, den du auf der Anmeldeseite von AdGuard bestätigst | Standard; ein Standort ist eine Stadt | keines: IPv6 wird blockiert |

Instanzen von Proton VPN und Mullvad VPN können WireGuard auch über TCP
übertragen (Proton außerdem in TLS, *Stealth*), für Netze, die es blockieren:
langsamer als UDP, ohne Versprechen, jede Sperre zu überwinden, und mit dem
optionalen Paket `burrow-relay`. Siehe
[Transport](docs/usage.de.md#transport-wireguard-über-tcp-oder-tls).

Eine WireGuard-Instanz hat ihre eigene Schlüsselregistrierung bei ihrem
Anbieter und behält ihren Schlüssel über alle Server; die Rotation wechselt
nur den Peer. Bei NordVPN und WireGuard ist es derselbe Schlüssel für jede
Instanz eines Kontos. Eine AirVPN-Instanz nutzt ein Gerät des Kontos, das
du für sie auswählst oder anlegst, und keine andere Instanz darf dieses Gerät
gleichzeitig nutzen; den Schlüssel des Geräts erzeugt AirVPN. burrow
entfernt ein Gerät nur, wenn du es verlangst: mit **Remove device** in der
Geräteliste des Kontos oder mit dem Kästchen im Dialog, der eine Instanz
löscht oder verschiebt. Eine AdGuard-VPN-Instanz hat keinen Schlüssel: sie
verbindet sich mit den kurzlebigen Zugangsdaten des Kontos, die burrow
erneuert, und ihre Netze werden von der Firewall des Routers abgesichert,
bevor der Tunnel startet. Die Konten, die du nutzt, fügst du im Reiter
Providers hinzu, bei Bedarf mehrere eines Dienstes (bis zu acht auf einem
Router); jede Instanz nutzt eines davon, und die Instanzen eines Kontos teilen
dessen Anmeldung und Serverliste.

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

- OpenVPN und IKEv2: kein Anbieterpaket bietet sie an.
- Die obfuszierten Server von NordVPN und AmneziaWG.
- Mullvad DAITA, quantenresistente Tunnel und seine anderen Arten der
  Verschleierung (Shadowsocks, QUIC, LWO): dafür braucht es Mullvads eigenen
  Client. Mullvad Multihop über TCP.
- Rotation der Mullvad-Geräteschlüssel: burrow behält den Schlüssel eines
  Geräts und rotiert ihn nicht.
- AirVPN: Portweiterleitung, Verschleierung und die Rotation des
  Geräteschlüssels (burrow nutzt den Schlüssel, den AirVPN für das Gerät
  erzeugt hat). Ein AirVPN-Konto wird in burrow nur einmal hinzugefügt: Zwei
  Konten auf der Seite mit demselben API-Schlüssel sehen nicht, welche Geräte
  die Instanzen des anderen nutzen.
- AdGuard VPN: IPv6 durch den Tunnel, automatisches Routing des ganzen LANs
  (eine AdGuard-VPN-Instanz lenkt die Netze, die du anhakst), die lokalen
  Namen des Routers (`*.lan`) für die gelenkten Netze, solange ihr DNS ohne
  eine DNS-Umleitung von dir zu AdGuard geht, und ein bestimmter Server
  innerhalb einer Stadt. [Wie es funktioniert](docs/architecture.de.md#grenzen)
  nennt den Rest.

## Dokumentation

- [Installation](docs/installation.de.md) — der signierte Paket-Feed oder ein Build aus den Quellen
- [Verwendung](docs/usage.de.md) — Anmeldung, Instanzen, Standorte, Rotation
- [Traffic-Routing](docs/routing.de.md) — Routing-Modi, Kill Switch, die IPv6-Modi
- [Konfiguration](docs/configuration.de.md) — jede Option in `/etc/config/burrow`
- [Befehlszeile](docs/cli.de.md) — die ubus-API, die Programme, Dienste und Logs
- [Wie es funktioniert](docs/architecture.de.md) — die Pakete, die zwei Arten von Tunneln, Schlüssel und Zugangsdaten, Sicherheit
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
Die eine Ausnahme ist [`relay/`](relay/) (das Paket `burrow-relay`): Es steht
unter [GPL-3.0-or-later](relay/LICENSE).
