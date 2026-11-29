# Konfiguration (`/etc/config/burrow`)

[English](configuration.md) · [Русский](configuration.ru.md) · **Deutsch** · [← README](../README.de.md)

Alles Folgende ist über die Seite erreichbar, das meiste unter *Advanced
settings* (Erweiterte Einstellungen):

![Erweiterte Einstellungen](screenshots/advanced.png)

Ein `config instance`-Abschnitt pro Tunnel; `main` ist der Standard und der,
den eine frische Installation mitbringt. Geheimnisse werden hier nie
gespeichert: Sitzung und Token eines Anbieters liegen in einer nur für root
lesbaren Datei unter `/etc/burrow`, die Schlüsselregistrierungen in einer
zweiten daneben, und der private WireGuard-Schlüssel am verwalteten
Netzwerk-Interface in `/etc/config/network`.

```sh
config instance 'main'
	option provider 'proton'            # kein Standard: nicht lauffähig, bis gesetzt
	option enabled '0'
	option interface 'burrow'
	option hop_mode 'standard'
	list locations 'ch'
	list locations 'nl-amsterdam'
	option rotation_enabled '0'
	option rotation_interval '360'
	option auto_routing '1'
	option ipv6_mode 'block'
	option vpn_dns 'off'

config globals 'globals'
	option cache_dir ''
	option cache_refresh_interval '21600'
	option proton_app_version ''      # eine Anbieteroption: <provider>_<option>
```

## Instanzoptionen

| Option | Standard | Bedeutung |
|---|---|---|
| `provider` | — | Der VPN-Dienst dieser Instanz: die ID eines installierten Anbieterpakets (`proton`, `nord`, `mullvad`, `wireguard`). Es gibt keinen Standard; bis sie gesetzt ist, ist die Instanz nicht lauffähig, und burrow sagt das, statt einen Dienst zu raten |
| `enabled` | `0` | Hauptschalter; eine frische Installation wird deaktiviert ausgeliefert. Verbinden schaltet sie ein, **Disable** aus |
| `interface` | `burrow` | Verwaltetes WireGuard-Interface, 1 bis 15 Zeichen; eine hinzugefügte Instanz bekommt `pv_<name>` |
| `routing_table` | — | Eigene Routing-Tabelle (`ip4table`/`ip6table` am Interface); leer heißt die Haupttabelle. Gelenktes Routing braucht eine: Die Seite trägt den Namen des Interfaces ein, wenn du gelenkte Netze ankreuzt, während sie leer ist. Eine eigene Tabelle mit eigenen Routen oder Regeln wird als manuelles Routing erkannt und nicht angefasst ([Traffic-Routing](routing.de.md)) |
| `mtu` | — | Interface-MTU, 1280 bis 1500; leer ist der netifd-Standard (1420). Die Seite empfiehlt WAN-MTU − 80 |
| `hop_mode` | der erste des Anbieters | Eine der Verbindungsarten des Anbieters: Proton `standard`, `secure_core`, `tor`; NordVPN `single`, `multihop`, `onion`; Mullvad `standard`, `multihop`; WireGuard `standard`. Ein Modus, den der Anbieter nicht anbietet, macht die Instanz nicht lauffähig; auf einen anderen fällt sie nie zurück |
| `locations` (Liste) | — | Länder (`ch`) und/oder Städte (`nl-amsterdam`) zum Verbinden und Rotieren. Leer: Das Paar `country_code`/`city_code` unten wird benutzt |
| `entry_locations` (Liste) | — | Für einen Hop-Modus, dessen Eintritt burrow wählt (Mullvad Multihop): Wo der Tunnel eintreten darf, in denselben Codes. Leer: Jeder Server, der den Modus trägt |
| `country_code`, `city_code` | — | Die Ein-Land-Auswahl der frühesten Versionen; wird nur gelesen, wenn `locations` leer ist |
| `fixed_server` | — | Einen Server namentlich anpinnen (Proton `NL#85`, NordVPN und Mullvad: der Hostname; WireGuard: `<name>.<n>`, der Name des Imports und die Nummer des Peers, `home.1`). Deaktiviert Rotation und Watchdog |
| `rotation_enabled` | `0` | Automatische Rotation |
| `rotation_mode` | `interval` | `interval` oder `time` |
| `rotation_interval` | `360` | Minuten zwischen zwei Rotationen, 5 bis 44640 |
| `rotation_time` | `04:30` | Tageszeit für den Modus `time`, lokale Zeit des Routers |
| `watchdog` | `0` | Automatisch neu verbinden, wenn der Tunnel 60 s lang connecting, degraded oder disconnected bleibt; die Pause zwischen fehlgeschlagenen Versuchen verdoppelt sich von 2 bis 15 Minuten. Nur über den Handshake; ignoriert, solange ein Server angepinnt ist |
| `verify_timeout` | `8` | Sekunden, die auf einen WireGuard-Handshake gewartet wird, bevor ein Server aufgegeben wird, 2 bis 30 |
| `max_retries` | `10` | Kandidaten-Server, die eine Rotation probieren darf, 1 bis 50 (eine ganze Rotation ist ohnehin auf 300 s begrenzt) |
| `auto_routing` | `0` | Firewall-Zone anlegen und den gesamten LAN-Traffic durch den Tunnel leiten. Das mitgelieferte `main` setzt sie auf `1`; eine über **Add instance** hinzugefügte Instanz beginnt damit ausgeschaltet. Wird ignoriert, und nichts wird berührt, wenn manuelles Routing erkannt wird |
| `source_network` (Liste) | — | Nur diese Netze (logische Netzwerknamen aus `/etc/config/network`) durch die Instanz leiten, in ihre `routing_table`. Wird nur bei ausgeschaltetem `auto_routing` benutzt; Sind beide gesetzt, gewinnt `auto_routing` |
| `killswitch` | `0` | Den geleiteten Netzen das WAN sperren, solange der Tunnel unten ist |
| `ipv6_mode` | `block` | `block` (IPv6 verbieten), `auto` (durch den Tunnel auf Servern, die es weiterleiten, auf den übrigen verboten) oder `off` (IPv6 nicht anfassen). `auto` hängt an den netzspezifischen Regeln des gelenkten Routings und wirkt darum bei `auto_routing`, ohne `source_network` oder ohne `routing_table` wie `block`; was ein Anbieter anbietet, hängt von seinen Servern ab ([Traffic-Routing](routing.de.md)) |
| `require_ipv6` | `0` | Nur Server berücksichtigen, die IPv6 weiterleiten, beim Verbinden, bei der Rotation und beim Watchdog gleichermaßen. Gilt nur mit `ipv6_mode` `auto`, einem Hop-Modus, der IPv6 tragen kann, und gelenktem Routing; anderswo bleibt der Wert gespeichert, ist aber wirkungslos. Enthält die gewählten Standorte keinen solchen Server, verbindet die Instanz nicht |
| `vpn_dns` | `off` | Resolver, solange der Tunnel oben ist: `off` (der System-Resolver) oder eine Variante, die der Anbieter erklärt. Proton: `standard`. NordVPN: `standard`, `threat`. Mullvad: `standard`, `block_ads`, `block_trackers`, `block_malware`, `block_ads_trackers`, `block_ads_trackers_malware`, `block_adult`, `block_gambling`, `block_social`, `block_all`. WireGuard: `config`, die Resolver der importierten Datei. Die Seite listet sie mit ihren Adressen; eine Variante, die der Anbieter nicht kennt, gilt als `off` |
| `config_version` | gestempelt | Intern: Die Schemaversion, an der burrows eigene Migrationen hängen. Nicht bearbeiten |

Ein Wert außerhalb seines Bereichs oder nicht von seiner Art fällt auf den
Standard zurück; ein Interface-Name, der kein gültiger Interface-Name ist, auf
`burrow`.

## Gemeinsame Optionen

Gelesen aus dem Abschnitt `config globals 'globals'`, wenn es ihn gibt, sonst
aus `main`. Gemeinsam für jede Instanz jedes Anbieters.

| Option | Standard | Bedeutung |
|---|---|---|
| `cache_dir` | `/tmp` | Verzeichnis der Serverlisten, eine Datei je Anbieter (`burrow_servers_<id>.json`) |
| `cache_refresh_interval` | `21600` | Sekunden zwischen Hintergrundaktualisierungen, 60 bis 604800, gezählt seit dem letzten Laden der Liste. Der Daemon startet bei jeder Konfigurationsänderung neu; beim Start aktualisiert er nur eine Liste, die fehlt, nicht lesbar oder älter als dieser Wert ist, und lässt eine jüngere in Ruhe, bis das Intervall abgelaufen ist |

Anbieteroptionen mit dem Geltungsbereich `globals` leben im selben Abschnitt.

## Optionen der Anbieter

Ein Anbieterpaket erklärt seine eigenen Optionen; in UCI werden sie als
`<provider>_<option>` geschrieben. Die Seite zeigt die mit dem Geltungsbereich
`globals` in den Details der Zeile des Anbieters unter dem Reiter
**Providers**, wo sie für sich gespeichert werden, und die mit `instance` im
Formular der Instanz, mit dem sie gespeichert werden.
Der Kern prüft jeden Wert gegen die Erklärung (Art, Bereich, Muster) und fällt
bei Nichtpassung auf den erklärten Standard zurück, mit einer Logzeile.

| Option | Geltungsbereich | Standard | Bedeutung |
|---|---|---|---|
| `proton_app_version` | globals | leer | Die Client-Version, die burrow Proton als `x-pm-appversion` sendet. Leer heißt die im Paket eingebaute Version. Muss aussehen wie `linux-vpn-gtk@4.19.1` (die Zeichenkette des offiziellen Linux-Clients). Wirkt sofort. Ändere sie nur, wenn Proton Anmeldungen mit Code 5003 ablehnt, „diese Version der App wird nicht mehr unterstützt“, und noch kein Paket-Update verfügbar ist; **Fetch versions** in den Details der Proton-Zeile listet, was der offizielle Client veröffentlicht hat, und nichts ändert sich, bis du eine wählst und speicherst |
| `mullvad_port` | instance | `51820` | Der Port einer Standardverbindung (einzelner Hop): 51820 oder einer aus 53, 123, 4000–33433, 33565–51820, 52001–60000 |

## Was anderswo liegt

Von burrow geschrieben, nicht von dir:

- Am Interface der Instanz in `/etc/config/network`: `proto 'wireguard'`,
  `vpn_type 'burrow'`, `private_key`, `addresses`, `ip4table`/`ip6table`,
  `mtu`, `dns` und die Stempel `burrow_gateway` (die Server-ID), `burrow_entry`,
  `burrow_country_code`, `burrow_city_code`, `burrow_ipv6`, `burrow_ipv6_unmet`,
  `burrow_last_applied`, `burrow_registration`, `burrow_managed_routing`,
  `burrow_managed_dns`; und der Weg des Tunnels selbst: `tunlink` mit
  `burrow_tunlink`, das festhält, dass burrow ihn geschrieben hat
  ([Traffic-Routing](routing.de.md#der-weg-des-tunnels-selbst)). `nohostroute '1'`
  ist deins: Es nimmt das Interface aus dieser Bindung. Ein `tunlink` ohne
  passendes `burrow_tunlink` gilt als deins und wird nie geändert, aber nicht
  benutzt, wenn er einen Tunnel oder ein Interface nennt, das den Server nicht
  erreicht.
- Der Peer, ein `wireguard_<interface>`-Abschnitt je Instanz: `public_key`,
  `endpoint_host`, `endpoint_port`, `allowed_ips`, `persistent_keepalive`,
  `preshared_key` (ein importierter WireGuard-Peer, der einen trägt),
  `route_allowed_ips`.
- In `/etc/config/firewall` und `/etc/config/dhcp`: Zone, Forwardings und Regeln
  des verwalteten Routings und die `dhcp`-Optionen von IPv6 `auto`, jeweils
  gestempelt mit `burrow_managed '1'`, einer `burrow_role` und dem `burrow_iface`,
  zu dem es gehört. Geändert und entfernt werden nur gestempelte Objekte; bei
  den `dhcp`-Optionen werden die bisherigen Werte neben dem Stempel vermerkt und
  zurückgeschrieben.
