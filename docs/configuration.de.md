# Konfiguration (`/etc/config/burrow`)

[English](configuration.md) · [Русский](configuration.ru.md) · **Deutsch** · [← README](../README.de.md)

Alles Folgende ist über die Seite erreichbar, das meiste unter *Advanced
settings* (Erweiterte Einstellungen):

![Erweiterte Einstellungen](screenshots/advanced.png)

Ein `config account`-Abschnitt pro Dienstkonto, mit dem du dich anmeldest,
ein `config instance`-Abschnitt pro Tunnel und ein Abschnitt
`config globals 'globals'` mit den Optionen, die sich alle Instanzen teilen.
Eine frische Installation bringt nur `globals` mit: Jede Instanz fügst du selbst
hinzu, mit **Add instance** auf der Seite oder `create_instance`
([Befehlszeile](cli.de.md)), und kein Instanzname ist besonders. Geheimnisse
werden hier nie gespeichert: Sitzung und Token eines Kontos liegen in einer nur für root
lesbaren Datei unter `/etc/burrow/accounts`, die Schlüsselregistrierungen in
einer weiteren unter `/etc/burrow`, und der private Schlüssel einer
WireGuard-Instanz an ihrem Netzwerk-Interface in `/etc/config/network`. Der
Preshared-Schlüssel einer AirVPN-Instanz liegt in der Datei ihres Kontos unter
`/etc/burrow/accounts` und wird in den Peer der Instanz geschrieben. Eine
AdGuard-VPN-Instanz hat keinen Schlüssel; die Zugangsdaten ihres Kontos
bleiben unter `/etc/burrow/accounts`.

```sh
config account 'proton1'
	option provider 'proton'
	option label 'Home'
	option n '1'
	option proton_app_version ''      # eine Anbieteroption: <provider>_<option>

config instance 'home'
	option account 'proton1'            # kein Standard: nicht lauffähig, bis gesetzt
	option enabled '1'
	option interface 'pv_home'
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
	option config_version '4'
```

## Konten

Ein Konto wird auf der Seite oder mit `ubus call burrow create_account`
([Befehlszeile](cli.de.md)) hinzugefügt, das seine ID wählt: die ID des
Anbieters und die nächste Nummer, `proton1`, `proton2`, nie eine, die schon
einmal vergeben war. Mehrere Konten eines Anbieters melden sich getrennt an,
und jedes hat seine eigene Sitzung, eigene Einstellungen und eigene Instanzen.
Ein Router hält höchstens acht Konten.

| Option | Bedeutung |
|---|---|
| `provider` | Die ID eines installierten Anbieterpakets (`proton`, `nord`, `mullvad`, `airvpn`, `wireguard`, `adguard`) |
| `label` | Der Name, den die Seite zeigt. Zuerst wird an den Rändern beschnitten; dann 1 bis 32 Zeichen, gezählt, wie ein Mensch sie liest, in einer Zeile, ohne Steuerzeichen. Keine zwei Konten dürfen nach dem Beschneiden genau denselben Namen haben. Die Groß- und Kleinschreibung bleibt, `Home` und `home` sind also zwei Namen |
| `n` | Die Nummer in der ID; von burrow geschrieben |

Anbieteroptionen mit dem Geltungsbereich `account` leben im Abschnitt des
Kontos.

Neben den Konten selbst hält burrow einen Abschnitt `config accounts 'accounts'`
mit einer einzigen Option, `seq`: die höchste bisher vergebene Kontonummer, auf
dem ganzen Router gezählt und nicht je Anbieter, damit ein neues Konto nie eine
bereits vergebene Nummer bekommt, auch nicht, nachdem das Konto, das sie
brauchte, gelöscht wurde. burrow schreibt sie bei jedem `create_account`. Sie
ist keine Kontooption, und dort ist nichts zu bearbeiten; ein `seq`, das keine
Zahl ist, wird ignoriert und aus den Nummern in Gebrauch neu aufgebaut, mit
einer Zeile im Log.

## Instanzoptionen

| Option | Standard | Bedeutung |
|---|---|---|
| `account` | — | Das Konto dieser Instanz: die ID eines `config account`-Abschnitts. Es gibt keinen Standard; bis sie gesetzt ist, ist die Instanz nicht lauffähig, und burrow sagt das, statt ein Konto zu raten. Ein `option provider` aus einer früheren Version wird ignoriert, und der Status verlangt ein Konto |
| `account_pending` | — | Intern: das Ziel eines Kontowechsels, der nicht abgeschlossen wurde (`set_instance_account`), die ID des neuen Kontos. Solange es gesetzt ist, startet burrow für die Instanz nichts, und Kill Switch und IPv6-Sperre bleiben bestehen; burrow entfernt es, wenn der Wechsel abgeschlossen ist ([Befehlszeile](cli.de.md)). Nicht bearbeiten |
| `enabled` | `0` | Hauptschalter. Eine Instanz, die mit einem WireGuard-Konto hinzugefügt wird, beginnt eingeschaltet; eine mit einem AdGuard-VPN-Konto oder ohne Konto ausgeschaltet, und ihr erstes Verbinden schaltet sie ein. Verbinden schaltet sie ein, **Disable** aus |
| `tunnel` | — | Intern: `process` an einer Instanz, deren Tunnel ein Prozess ist (AdGuard VPN); burrow schreibt es, wenn die Instanz auf einem solchen Konto angelegt oder dorthin verschoben wird, und entfernt es beim Umzug zurück. Beim Booten erkennt burrow eine solche Instanz daran, bevor ihr Interface geschrieben ist. Nicht bearbeiten |
| `interface` | `pv_<name>` | Das verwaltete Netzwerk-Interface der Instanz, 1 bis 15 Zeichen. **Add instance** schreibt `pv_<name>`; das ist auch der Name, der einer Instanz ohne diese Option gehört |
| `routing_table` | — | Eigene Routing-Tabelle (`ip4table`/`ip6table` am Interface); leer heißt die Haupttabelle. Gelenktes Routing braucht eine: Die Seite trägt den Namen des Interfaces ein, wenn du gelenkte Netze ankreuzt, während sie leer ist. Eine eigene Tabelle mit eigenen Routen oder Regeln wird als manuelles Routing erkannt und nicht angefasst ([Traffic-Routing](routing.de.md)). Eine AdGuard-VPN-Instanz braucht eine Tabelle, die keine andere Instanz benutzt und die keine der Kernel-eigenen ist (`main`, `local`, `default`); ein Umzug zu AdGuard VPN setzt bei leerem Wert den Namen des Interfaces |
| `mtu` | — | Interface-MTU, 1280 bis 1500. Leer: bei einer WireGuard-Instanz automatisch: WAN-MTU − 80, mindestens 1280 und höchstens 1420, oder höchstens der Wert, den der Dienst des Anbieters erwartet, wenn der Anbieter ihn angibt (AirVPN: 1320). Bei mehreren Uplinks zählt die kleinste WAN-MTU. burrow schreibt den Wert bei jedem Verbinden und jedem Serverwechsel in das Interface, nicht wenn sich das WAN dazwischen ändert; diese Option bleibt leer. Solange die WAN-MTU nicht gelesen werden kann, gilt die zuletzt gelesene; gibt es keine, der Wert des Anbieters oder 1420. Bei einer AdGuard-VPN-Instanz bedeutet leer 1280 |
| `hop_mode` | der erste des Anbieters | Eine der Verbindungsarten des Anbieters: Proton `standard`, `secure_core`, `tor`; NordVPN `single`, `multihop`, `onion`; Mullvad `standard`, `multihop`; AirVPN `standard`; WireGuard `standard`; AdGuard VPN `standard`. Ein Modus, den der Anbieter nicht anbietet, macht die Instanz nicht lauffähig; auf einen anderen fällt sie nie zurück |
| `transport` | `udp` | Wie WireGuard zum Server gelangt: `udp` (dasselbe wie nicht gesetzt) oder ein Transport, den der Anbieter erklärt: Proton `tls` (Stealth) und `tcp`, Mullvad `tcp` (nur `standard`). Alles außer `udp` braucht `burrow-relay` ([Transport](usage.de.md#transport-wireguard-über-tcp-oder-tls)). Ein Transport, den der Anbieter nicht anbietet oder der die Verbindungsart nicht trägt, hält die Instanz unten; auf UDP fällt sie nie zurück. Eine Änderung wirkt beim nächsten `apply`, bis dahin bleibt der Tunnel unten |
| `locations` (Liste) | — | Länder (`ch`) und/oder Städte (`nl-amsterdam`) zum Verbinden und Rotieren. Leer: Das Paar `country_code`/`city_code` unten wird benutzt. Bei AdGuard VPN ist ein Standort eine Stadt des Dienstes: ein Gateway, hinter dem AdGuard seine Server verteilt; die Codes sind also Städte, und die Rotation wechselt zwischen ihnen. Ein Stadtcode von AirVPN endet auf einen kurzen Hash des Stadtnamens, so wie AirVPN ihn schreibt (`ch-zurich-59dab0ce`); der Code bleibt also gleich, was auch sonst in der Liste steht |
| `entry_locations` (Liste) | — | Für einen Hop-Modus, dessen Eintritt burrow wählt (Mullvad Multihop): Wo der Tunnel eintreten darf, in denselben Codes. Leer: automatisch, nahe dem Router (nach `system.@system[0].zonename`): ein Server in der Stadt, die dem Router am nächsten liegt, oder in einer anderen, die höchstens 500 km weiter vom Router entfernt ist als diese. In beiden Fällen nie im Land des Ausgangs, solange ein anderes bleibt |
| `entry_mode` | abgeleitet | Für einen Hop-Modus, dessen Eintritt burrow wählt (Mullvad Multihop): wie der Eintritt gewählt wird: `auto` (nahe dem Router), `locations` (`entry_locations`) oder `server` (`entry_fixed_server`). Nur diese Art gilt; die anderen bleiben gespeichert. `locations` ohne gewählte Standorte oder `server` ohne Festlegung wird abgelehnt, statt anderswo einzutreten; ein Umzug auf ein anderes Konto, der den nötigen Wert entfernt, setzt `auto`. Ohne die Option bedeutet eine Konfiguration, was sie vorher bedeutete: eine Festlegung ist `server`, Eintrittsstandorte sind `locations`, keins von beiden ist `auto` |
| `entry_fixed_server` | — | Für einen Hop-Modus, dessen Eintritt burrow wählt (Mullvad Multihop): den Eintrittsserver namentlich festlegen, wie `fixed_server` den Ausgang. Gilt, wenn `entry_mode` `server` ist; darf im Land des Ausgangs liegen und schaltet Rotation und Watchdog nicht ab. Eine Festlegung, die nicht in der Liste ist oder den Modus nicht trägt, lässt die Verbindung scheitern, wie ein festgelegter Ausgang. Ein Umzug auf ein anderes Konto entfernt sie; außerhalb eines solchen Modus bleibt sie gespeichert und wirkungslos |
| `country_code`, `city_code` | — | Die Ein-Land-Auswahl der frühesten Versionen; wird nur gelesen, wenn `locations` leer ist |
| `exit_mode` | abgeleitet | Wie der Ausgang (in einem Ein-Hop-Modus der Server) gewählt wird: `locations` (ein Server aus `locations`, rotierend) oder `server` (`fixed_server`; Rotation und Watchdog sind aus). Nur diese Art gilt; der Wert der anderen bleibt gespeichert. `server` ohne Festlegung wird abgelehnt, statt einen Server der Standorte zu nehmen; ein Umzug auf ein anderes Konto, der die Festlegung entfernt, setzt `locations`. Benannt und belegt wie `entry_mode`, ihr Gegenstück. Ohne die Option bedeutet eine Konfiguration, was sie vorher bedeutete: eine Festlegung ist `server`, alles andere `locations` |
| `fixed_server` | — | Einen Server namentlich anpinnen (Proton `NL#85`, NordVPN und Mullvad: der Hostname; AirVPN: der Name des Servers, `Achernar`; WireGuard: `<name>.<n>`, der Name des Imports und die Nummer des Peers, `home.1`). Für AdGuard VPN nicht angeboten, weil seine Standorte keinen einzelnen Server haben. Gilt, wenn `exit_mode` `server` ist, und deaktiviert dann Rotation und Watchdog |
| `rotation_enabled` | `0` | Automatische Rotation |
| `rotation_mode` | `interval` | `interval` oder `time` |
| `rotation_interval` | `360` | Minuten zwischen zwei Rotationen, 5 bis 44640 |
| `rotation_time` | `04:30` | Tageszeit für den Modus `time`, lokale Zeit des Routers |
| `watchdog` | `0` | Automatisch neu verbinden, wenn der Tunnel 60 s lang connecting, degraded oder disconnected bleibt; die Pause zwischen fehlgeschlagenen Versuchen verdoppelt sich von 2 bis 15 Minuten. Bei einer WireGuard-Instanz ist das der Handshake, bei einer AdGuard-VPN-Instanz burrows Probe durch den Tunnel, und ihre Wiederherstellung wechselt zu einem anderen der gewählten Standorte. Ignoriert, solange ein Server angepinnt ist. Eine AdGuard-VPN-Engine, die stoppt oder abstürzt, wird unabhängig von dieser Option wieder gestartet |
| `verify_timeout` | `8` | Sekunden, die auf einen WireGuard-Handshake gewartet wird, bevor ein Server aufgegeben wird, 2 bis 30. Eine AdGuard-VPN-Instanz wartet stattdessen auf ihre erste Probe durch den Tunnel, mindestens 10 s |
| `max_retries` | `10` | Kandidaten-Server, die eine Rotation probieren darf, 1 bis 50 (eine ganze Rotation ist ohnehin auf 300 s begrenzt) |
| `auto_routing` | `0` | Firewall-Zone anlegen und den gesamten LAN-Traffic durch den Tunnel leiten. Eine über **Add instance** hinzugefügte Instanz beginnt damit ausgeschaltet; die Routing-Wahl auf der Seite setzt sie. Wird ignoriert, und nichts wird berührt, wenn manuelles Routing erkannt wird. Für AdGuard VPN nicht verfügbar: Eine solche Instanz trägt nur ihre `source_network`s |
| `source_network` (Liste) | — | Nur diese Netze (logische Netzwerknamen aus `/etc/config/network`) durch die Instanz leiten, in ihre `routing_table`. Wird nur bei ausgeschaltetem `auto_routing` benutzt; Sind beide gesetzt, gewinnt `auto_routing` |
| `killswitch` | `0` | Den geleiteten Netzen das WAN sperren, solange der Tunnel unten ist. Bei einer AdGuard-VPN-Instanz immer an, egal was gespeichert ist; ein Umzug zu oder von AdGuard VPN speichert `1` |
| `ipv6_mode` | `block` | `block` (IPv6 verbieten), `auto` (durch den Tunnel auf Servern, die es weiterleiten, auf den übrigen verboten) oder `off` (IPv6 nicht anfassen). `auto` hängt an den netzspezifischen Regeln des gelenkten Routings und wirkt darum bei `auto_routing`, ohne `source_network` oder ohne `routing_table` wie `block`; was ein Anbieter anbietet, hängt von seinen Servern ab ([Traffic-Routing](routing.de.md)). Bei einer AdGuard-VPN-Instanz immer `block`, egal was gespeichert ist; ein Umzug zu oder von AdGuard VPN speichert `block` |
| `require_ipv6` | `0` | Nur Server berücksichtigen, die IPv6 weiterleiten, beim Verbinden, bei der Rotation und beim Watchdog gleichermaßen. Gilt nur mit `ipv6_mode` `auto`, einem Hop-Modus, der IPv6 tragen kann, und gelenktem Routing; anderswo bleibt der Wert gespeichert, ist aber wirkungslos. Enthält die gewählten Standorte keinen solchen Server, verbindet die Instanz nicht |
| `vpn_dns` | `off` | Resolver, solange der Tunnel oben ist: `off` (der System-Resolver) oder eine Variante, die der Anbieter erklärt. Proton: `standard`. NordVPN: `standard`, `threat`. Mullvad: `standard`, `block_ads`, `block_trackers`, `block_malware`, `block_ads_trackers`, `block_ads_trackers_malware`, `block_adult`, `block_gambling`, `block_social`, `block_all`. AirVPN: `standard`, die Resolver aus der Konfiguration des Geräts der Instanz, oder `fixed`, `10.4.0.1` und `fde6:7a:7d20:4::1`. WireGuard: `config`, die Resolver der importierten Datei. AdGuard VPN: `adguard` (AdGuard DNS, blockiert Werbung und Tracker) oder `adguard_unfiltered` (AdGuard DNS ohne Filter), erreicht durch den Tunnel. Die Seite listet sie mit ihren Adressen; eine Variante, die der Anbieter nicht kennt, gilt bei WireGuard als `off` und wird bei AdGuard VPN abgelehnt, dessen Tunnel dann nicht startet. Bei einer AdGuard-VPN-Instanz bedeutet `off` dasselbe wie bei WireGuard: burrow fasst das DNS ihrer Netze nicht an. Mit einer Variante geht ihr DNS zum Resolver des Anbieters durch den Tunnel, außer eine eigene DNS-Umleitung von dir (ein fw4-Redirect, Ziel DNAT, von UDP-Port 53 aus der Zone des Netzes zu deinem Resolver: dnsmasq, AdGuard Home, Pi-hole) nimmt es vorher; deine gewinnt, und der Status nennt den Weg des DNS jedes Netzes. Mit einer Variante lösen Namen, die nur der Router kennt (seine Hosts, Leases, lokalen Domains), nur über eine solche Umleitung zu einem lokalen Resolver auf |

Ein Wert außerhalb seines Bereichs oder nicht von seiner Art fällt auf den
Standard zurück; ein Interface-Name, der kein gültiger Interface-Name ist, auf
`pv_<name>`.

## Gemeinsame Optionen

Gelesen aus dem Abschnitt `config globals 'globals'` und von nirgends sonst;
ein Instanzabschnitt, der noch eine davon trägt, wird dafür nicht gelesen.
Gemeinsam für jede Instanz jedes Anbieters.

| Option | Standard | Bedeutung |
|---|---|---|
| `cache_dir` | `/tmp/burrow` | Verzeichnis der Serverlisten: eine Datei je Anbieter (`burrow_servers_<id>.json`), die sich seine Konten teilen, oder je Konto bei einem Anbieter, dessen Liste dem Konto selbst gehört (`burrow_servers_acct_<account>.json`, WireGuard). Gelesen wird dort nur eine reguläre Datei von root mit einem Link, und root muss in das Verzeichnis schreiben können: auf einem schreibgeschützten Mount gilt eine Liste als nicht vorhanden. Ein Pfad mit einer `..`-Komponente wird abgelehnt. Ein Verzeichnis, das sich zum eigenen privaten Verzeichnis des Pakets auflöst (`/tmp/burrow`, über einen Symlink darauf oder auf ein übergeordnetes Verzeichnis), wird als dieses Verzeichnis behandelt. Ein hier gesetztes Verzeichnis behält seine Listen beim Aufräumen zum Start des Dienstes, das die von einer früheren Version in `/tmp` hinterlassenen Listen nur entfernt, solange diese Option leer ist |
| `cache_refresh_interval` | `21600` | Sekunden zwischen Hintergrundaktualisierungen, 60 bis 604800, gezählt seit dem letzten Laden der Liste. Der Daemon startet bei jeder Konfigurationsänderung neu; beim Start aktualisiert er nur eine Liste, die fehlt, nicht lesbar oder älter als dieser Wert ist, und lässt eine jüngere in Ruhe, bis das Intervall abgelaufen ist |
| `config_version` | gestempelt | Intern: Die Schemaversion, an der burrows eigene Migrationen hängen. Nicht bearbeiten |

## Upgrade von einer Version mit eingebautem `main`

Frühere Versionen brachten eine Instanz `main` mit und hielten darauf den
Schemastempel und, ohne `globals`-Abschnitt, die gemeinsamen Optionen. Das
Upgrade verschiebt `config_version`, `cache_dir` und `cache_refresh_interval`
von `main` nach `globals` (ein Wert, den `globals` schon hat, gewinnt) und
dann:

- löscht es `main`, wenn es noch der Platzhalter ist, den eine frische
  Installation bekam: kein Konto, kein unvollendeter Kontowechsel, nicht
  aktiviert und nichts Eigenes außerhalb seines Abschnitts — kein
  WireGuard-Interface oder Peer, kein für sein Interface gestempeltes Routing-
  oder Firewall-Objekt, keine für es registrierte Routing-Tabelle, keine
  Schlüsselregistrierung;
- sonst behält es `main` als gewöhnliche Instanz mit dem Namen `main`, die du
  wie jede andere löschen kannst. Ein behaltenes `main` behält das Interface,
  das es hatte (`burrow`, wenn sein Abschnitt keines nannte): Sein Schlüssel
  und die für es gestempelten Objekte tragen diesen Namen.

## Optionen der Anbieter

Ein Anbieterpaket erklärt seine eigenen Optionen; in UCI werden sie als
`<provider>_<option>` geschrieben. Die mit dem Geltungsbereich `account`
gehören dem Konto, stehen in seinem Abschnitt, werden in den Details seiner
Zeile unter dem Reiter **Providers** gezeigt und dort für sich gespeichert; die
mit `instance` stehen im Formular der Instanz und werden mit ihm gespeichert.
Der Kern prüft jeden Wert gegen die Erklärung (Art, Bereich, Muster) und fällt
bei Nichtpassung auf den erklärten Standard zurück, mit einer Logzeile.

| Option | Geltungsbereich | Standard | Bedeutung |
|---|---|---|---|
| `proton_app_version` | account | leer | Die Client-Version, die burrow Proton als `x-pm-appversion` sendet. Leer heißt die im Paket eingebaute Version. Muss aussehen wie `linux-vpn-gui@6.2.0` (die Zeichenkette des offiziellen Linux-Clients: Typ `gui` und die Version seiner API-Bibliothek `python-proton-vpn-api-core`, nicht der GTK-App). Wirkt sofort. Ändere sie nur, wenn Proton Anmeldungen mit Code 5003 ablehnt, „diese Version der App wird nicht mehr unterstützt“, und noch kein Paket-Update verfügbar ist; **Fetch versions** in den Details der Proton-Zeile listet, was der offizielle Client veröffentlicht hat, und nichts ändert sich, bis du eine wählst und speicherst |
| `adguard_protocol` | instance | `http2` | Wie der Tunnel den Server erreicht: `http2` oder `http3` (QUIC, kann auf einer verlustreichen Leitung schneller sein; manche Netze blockieren es) |
| `adguard_post_quantum` | instance | `1` | Post-Quanten-Schlüsselaustausch auf der Verbindung des Tunnels |
| `adguard_tls_profile` | instance | `chrome` | Wie der TLS-Handshake der Tunnelverbindung aussieht, nach welchem Client: `chrome`, `firefox`, `safari` oder `okhttp` (Android-Apps). Bremst ein Netz die Voreinstellung aus oder trennt es sie, einen anderen versuchen; der Name des Servers bleibt für das Netz in jedem Fall sichtbar. Braucht `trusttunnel-client` 1.3.0 oder neuer; ein älterer Client übergeht die Option |
| `adguard_app_version` | account | `2.12.0.3` | Die Client-Version, die burrow AdGuard sendet, wenn es die Zugangsdaten des Kontos holt; eine bis 32 Ziffern und Punkte |
| `mullvad_port` | instance | `51820` | Der Port einer Standardverbindung (einzelner Hop): 51820 oder einer aus 53, 123, 4000–33433, 33565–51820, 52001–60000. Über TCP ohne Wirkung: Dort ist es Port 443 |
| `airvpn_device` | instance | leer | Die ID des Geräts im Konto, über das die Instanz läuft, 1 bis 64 Buchstaben, Ziffern, `_` und `-`, wie in der Geräteliste; die Seite schreibt sie, wenn du ein Gerät auswählst oder anlegst. Eine erste Registrierung nimmt sie. Eine registrierte Instanz bleibt bei dem Gerät, mit dem sie registriert wurde, bis ihre Registrierung gelöscht wird (**Change device** auf der Seite oder `clear_credentials`); ein neuer Wert gilt also ab dem ersten `apply` danach. Eine noch nicht registrierte Instanz ohne die Option verbindet sich nicht und verlangt, ein Gerät zu wählen |
| `airvpn_device_made` | instance | leer | Schreibt die Seite: die ID eines Geräts, das im Formular dieser Instanz angelegt wurde. Solange es das Gerät ist, mit dem die Instanz registriert ist, bieten die Dialoge zum Löschen und Verschieben an, dieses Gerät aus dem Konto zu entfernen, mit bereits angehaktem Kästchen. Wählst du ein anderes Gerät, verschwindet diese Option; aus dem Konto wird dabei nichts entfernt |
| `airvpn_entry` | instance | `1` | Mit welcher Eintrittsadresse des Servers sich der Tunnel verbindet: `1` oder `3`. Eintritt 3 ist eine andere Adresse desselben Servers, für Netze, die die erste sperren |
| `airvpn_port` | instance | `1637` | Der UDP-Port des Tunnels: `1637`, `47107` oder `51820`. burrow erlaubt `51820` nur mit Eintritt 3 und lehnt ihn mit Eintritt 1 ab (so nennt AirVPN die Ports; Eintritt 3 und Port 51820 an einem echten Tunnel noch nicht ausprobiert) |

## Was anderswo liegt

Von burrow geschrieben, nicht von dir. Das Interface einer Instanz hat eine
von zwei Formen, je nachdem, welche Art Tunnel ihr Anbieter betreibt.

Eine WireGuard-Instanz (Proton VPN, NordVPN, Mullvad, AirVPN, importierte Dateien):

- Am Interface der Instanz in `/etc/config/network`: `proto 'wireguard'`,
  `vpn_type 'burrow'`, `private_key`, `addresses`, `ip4table`/`ip6table`,
  `mtu`, `dns` und die Stempel `burrow_gateway` (die Server-ID),
  `burrow_wan_mtu` (die WAN-MTU, aus der die automatische `mtu` zuletzt
  berechnet wurde),
  `burrow_country_code`, `burrow_city_code`, `burrow_ipv6`, `burrow_ipv6_unmet`,
  `burrow_entry_pin_unmet` (warum der festgelegte Eintritt nicht nutzbar ist),
  `burrow_last_applied`, `burrow_registration`, `burrow_managed_routing`,
  `burrow_managed_dns`; und der Weg des Tunnels selbst: `tunlink` mit
  `burrow_tunlink`, das festhält, dass burrow ihn geschrieben hat
  ([Traffic-Routing](routing.de.md#der-weg-des-tunnels-selbst)). Ein `nohostroute '1'`,
  das du setzt, nimmt das Interface aus dieser Bindung; burrow selbst setzt es
  nur für einen anderen Transport als UDP (unten). Ein `tunlink` ohne
  passendes `burrow_tunlink` gilt als deins und wird nie geändert, aber nicht
  benutzt, wenn er einen Tunnel oder ein Interface nennt, das den Server nicht
  erreicht.
- Der Peer, ein `wireguard_<interface>`-Abschnitt je Instanz: `public_key`,
  `endpoint_host`, `endpoint_port`, `allowed_ips`, `persistent_keepalive`,
  `preshared_key` (ein importierter WireGuard-Peer, der einen trägt; bei einer
  AirVPN-Instanz immer, der ihres Geräts),
  `route_allowed_ips`; für einen Multihop-Eintritt die Stempel `burrow_entry`
  (der Eintrittsserver), `burrow_entry_country`, `burrow_entry_city`,
  `burrow_entry_basis` (`near`, `chosen`, `anywhere` oder `pinned`: wie er gewählt
  wurde) und `burrow_entry_zone` (die Zeitzone des Routers, nach der er
  gewählt wurde; fehlt, wenn sie keinen Ort nannte). Ein Rollback stellt sie
  mit dem Peer und mit `mtu`, `burrow_country_code` und `burrow_city_code` des
  Interfaces wieder her.
- Mit einem anderen Transport als UDP: Der Endpoint des Peers ist `127.0.0.1`
  mit dem Port des Relays, `persistent_keepalive` 25, wo keiner gesetzt war,
  wo er `0` war und wo er keine Zahl von 1 bis 65535 war (ein positiver Wert
  bleibt), dazu die Stempel `burrow_transport`, `burrow_relay_mode`,
  `burrow_server_host` und `burrow_server_port` (der echte Server). Das
  Interface bekommt `burrow_relay_port`; `auto '0'` (in `burrow_hold`
  festgehalten), weil burrow es selbst startet, sobald das Relay läuft; und
  `nohostroute '1'`, damit netifd keine Host-Route für das Loopback anlegt. Ein
  `nohostroute`, das burrow gesetzt hat, trägt `burrow_nohostroute`, bewahrt
  deinen früheren Wert in `burrow_nohostroute_was` auf und wird mit dem
  Transport zurückgesetzt; ein von dir selbst auf `1` gesetztes bleibt, wie es
  ist.

Eine AdGuard-VPN-Instanz:

- Das Interface, `proto none` auf dem TUN-Gerät der Instanz (`device`,
  derselbe Name), markiert mit `burrow_tunnel 'process'`, mit
  `vpn_type 'burrow'`, der Adresse, die burrow der Instanz gegeben hat, ihrer
  `ip4table`, IPv6 aus (`ipv6 '0'`) und burrows Stempeln des Servers. netifd
  setzt nichts auf das Gerät: burrow legt das TUN selbst an und setzt die
  Adresse, die Regel zur Tabelle der Instanz und die Standardroute darin.
  Die Adresse ist ein eigenes `/32` aus `172.16.219.0/24` (`.2` bis
  `.254`): die niedrigste, die keine andere Instanz hat und die keine
  Adresse, kein verbundenes Netz und keine Route des Routers abdeckt; ist
  keine mehr frei, wird das Verbinden abgelehnt. Es trägt keinen Schlüssel
  und kein `dns`: Mit einer Variante des VPN-DNS leitet burrows
  Firewall-Tabelle das DNS der gelenkten Netze um, mit `off` bleibt es
  unberührt.
- Ein Abschnitt `burrowtun_<interface>`, das Gegenstück zum WireGuard-Peer:
  der Endpoint (das Gateway der Stadt) und die Stempel des Standorts. Die
  Zugangsdaten des Kontos werden hier nie geschrieben.
- Die Schutzregeln, als netifd-Regeln und -Routen, gestempelt für das
  Interface: die Lenkungsregel, dahinter je eine `prohibit`-Regel für IPv4 und
  IPv6 und ganz unten in der Tabelle der Instanz eine Blackhole-Route, für IPv4
  und IPv6.
- burrows eigene Firewall-Tabelle `inet burrow` steht nicht in
  `/etc/config/firewall`: `burrow-publish` erzeugt sie aus dieser
  Konfiguration und lädt sie.

Für beide:
- In `/etc/config/firewall` und `/etc/config/dhcp`: Zone, Forwardings und Regeln
  des verwalteten Routings und die `dhcp`-Optionen von IPv6 `auto`, jeweils
  gestempelt mit `burrow_managed '1'`, einer `burrow_role` und dem `burrow_iface`,
  zu dem es gehört. Geändert und entfernt werden nur gestempelte Objekte; bei
  den `dhcp`-Optionen werden die bisherigen Werte neben dem Stempel vermerkt und
  zurückgeschrieben.
