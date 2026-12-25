# Wie es funktioniert

[English](architecture.md) · [Русский](architecture.ru.md) · **Deutsch** · [← README](../README.de.md)

## Pakete

burrow wird als ein Kern, je ein Paket pro Anbieter, eine LuCI-App und ein
optionales Relay ausgeliefert, damit der VPN-Dienst auch ohne Weboberfläche
nützlich ist und die Seite ein schlankes Frontend bleibt:

- **`burrow`**: der Kern. ucode + procd + ein rpcd/ubus-Objekt. Alles, was für
  jeden Dienst gleich ist: Instanzen und ihre Tunnel (die zwei Arten unten),
  Serverauswahl und Rotation, der Watchdog, die Prüfung, ob ein neuer Tunnel
  Verkehr trägt, der Cache der Serverlisten, Routing, Kill Switch,
  IPv6-Politik, das VPN-DNS, Schlüsselregistrierungen und Zugangsdaten und
  ihre Erneuerung sowie die Geheimnisspeicher. Funktioniert über die
  Befehlszeile und über ubus, auch ohne installiertes LuCI.
- **`burrow-<id>`**: je eines pro Dienst: `burrow-proton`, `burrow-nord`,
  `burrow-mullvad`, `burrow-airvpn`, `burrow-wireguard`, `burrow-adguard`.
  Ein Anbieter ist
  ein Übersetzer zwischen der API seines Dienstes und den Formen, die der Kern
  versteht: Anmeldung, Serverliste, Schlüssel oder Zugangsdaten, der Tunnel
  für einen Server. Er fasst UCI, Dateien und das Netz nur über den Kontext
  an, den der Kern ihm reicht, und bringt sein eigenes LuCI-Plugin mit
  (Anmeldeformular, Beschriftungen, Einstellungen) als einfache Dateien unter
  dem Web-Root, wirkungslos ohne LuCI.
- **`luci-app-burrow`**: die LuCI-Seite. Eine JavaScript-Ansicht, die das
  ubus-Objekt aufruft und ihr Formular aus dem baut, was die Anbieter erklären;
  sie kennt keinen Anbieter beim Namen. Das Plugin jedes Anbieters liefert, was
  nur dieser Anbieter im Browser sagen oder tun kann.
- **`burrow-relay`**: optional, ein Go-Programm, das die Pakete eines
  WireGuard-Interfaces über TCP oder TLS überträgt, für die Instanzen, die
  einen solchen [Transport](usage.de.md#transport-wireguard-über-tcp-oder-tls) verlangen. Für
  jede Architektur kompiliert und anders als der Rest unter GPL-3.0-or-later;
  burrow startet es nur und teilt keinen Code mit ihm.

Die Grenze ist als [Anbietervertrag](provider-contract.md) aufgeschrieben und
existiert auch als Code: `contract.uc` prüft jedes Anbietermodul, bevor der Kern
es lädt, und es gibt eine Testreihe, die jeder Anbieter bestehen muss.

## Zwei Arten von Tunneln

Ein Anbieter erklärt, welche Art Tunnel sein Dienst braucht, und der Kern
betreibt ihn; der Anbieter startet selbst nie einen Prozess und fasst kein
Interface an.

- **WireGuard** (Proton VPN, NordVPN, Mullvad, AirVPN, importierte
  `.conf`-Dateien):
  ein netifd-Interface `proto wireguard` mit seinem Peer. Den Verkehr trägt
  der Kernel; ob der Tunnel lebt, zeigt der WireGuard-Handshake.
- **Ein Prozesstunnel** (AdGuard VPN): eine Engine im Userspace, der offene
  TrustTunnel-Client aus dem Paket `trusttunnel-client`, auf einem
  TUN-Gerät, das burrow gehört. Der Anbieter erzeugt nichts Ausführbares: er
  liefert den Endpoint und die Zugangsdaten des Kontos, und der Engine-Treiber
  des Kerns schreibt die Konfiguration der Engine mit erzwungenen
  Sicherheitseinstellungen (der eigene Kill Switch der Engine an, keine
  Ausnahmen, kein eigenes DNS). Die Engine läuft:
  - als der unprivilegierte Benutzer `burrowtun`, ohne Capabilities, auf einem
    TUN, das diesem Benutzer gehört;
  - unter procd, als Instanz des Dienstes `burrow-engines`;
  - eingesperrt durch burrows eigene Firewall-Tabelle `inet burrow`, deren
    Ausgangsfilter Pakete dieses Benutzers nur zu seinem Endpoint hinauslässt,
    und zwar über den Uplink, auf dem die Engine gestartet wurde.

  burrow liest nie den Exit-Code der Engine oder ihren eigenen Health-Check:
  Ob der Tunnel lebt, zeigt eine Probe, die burrow selbst durch den Tunnel
  schickt.

**Das geschützte Profil.** Ein Prozesstunnel läuft nur als gelenktes Routing
mit seinen Schutzregeln, damit seine Netze nie auf anderem Weg ins Internet
gelangen, auch nicht, während die Engine startet, stoppt, sich neu verbindet
oder abstürzt:

- er trägt die Netze, die unter **Steered networks** angehakt sind, und jedes
  wird zuerst zugelassen (ein Netz auf der LAN-Seite mit eigenem Gerät, das zu
  keinem Uplink-Stack gehört: die Bridge, das VLAN-Elterngerät oder die
  WLAN-Station eines Uplinks wird abgewiesen);
- eine eigene Routing-Tabelle, Kill Switch an und IPv6 blockiert, egal was in
  den gespeicherten Optionen steht;
- die Schutzregeln (die Lenkungsregel, dahinter eine `prohibit`-Regel für IPv4
  und IPv6, ein Blackhole als Boden der Tabelle, eine Forward-Kette, die ein
  geschütztes Netz in seinen Tunnel und zu den eigenen LAN-seitigen Netzen
  des Routers weiterleiten lässt, darunter das eigene private Link-Netz eines
  Ethernet-Uplinks, aber sonst nichts über einen Uplink hinaus, und, mit
  einer DNS-Variante, sein DNS, in den Tunnel umgeleitet, außer eine
  Umleitung von dir nimmt es vorher, siehe
  [Traffic-Routing](routing.de.md#adguard-vpn-der-prozesstunnel))
  werden geladen und bestätigt, bevor sich irgendetwas verbindet, und bleiben, bis die
  Instanz deaktiviert oder gelöscht wird.

**Ein einziger Schreiber.** `burrow-publish` (`/usr/libexec/burrow-publish`)
ist das einzige Programm, das `inet burrow` lädt und procd sagt, welche
Engines laufen sollen. Jede Änderung geht in derselben Reihenfolge durch: die
Netze zulassen, die Tabelle erzeugen und als ein Batch laden, dann die
Engines. Beim Booten führt `/etc/init.d/burrow-tunnel` (START 19, vor Firewall
und Netzwerk) es einmal mit der festgeschriebenen Konfiguration aus, sodass
die Schutzregeln im Kernel sind, bevor irgendein Netz hochkommt. Auf einem
Router ohne Prozesstunnel lädt es nichts.

**Flow Offloading.** Ist Software- oder Hardware-Flow-Offloading an, behalten
Flows, die schon vor dem Schutz eines Netzes ausgelagert wurden, ihren
zwischengespeicherten Weg, bis die Flowtable neu aufgebaut wird. Deshalb
liest burrow bei der Aktivierung eines Netzes die Verbindungstabelle: Ist ein
Flow dieses Netzes ausgelagert, lädt es die Firewall einmal neu, was die
Flowtable neu aufbaut, und wartet, bis kein ausgelagerter Flow dieses Netzes
mehr übrig ist; erst dann darf es in seinen Tunnel weiterleiten. Auf einen
Flow zwischen dem Netz und einem anderen lokalen Netz, das der Schutz ihm
erlaubt (etwa ein Stream zu einem Host im LAN), wird nicht gewartet, und er
braucht kein Neuladen: burrow fragt den Kernel, wohin jede Richtung eines
solchen Flows geroutet wird, und lässt ihn nur dann in Ruhe, wenn beide in
den lokalen Netzen bleiben, so wie der Schutz sie zulässt. Ein solcher Flow
wurde ausgelagert, bevor burrows eigenes Routing des Netzes bestand, also muss
auch die Tabelle main die Seite des Netzes so routen, und keine Routing-Regel
darf ihn entschieden haben, die die Antwort des Kernels jetzt nicht zeigt:
eine hinter burrows Steering-Regel und vor main, oder eine davor, die nach
einer Markierung, die die Firewall jedem Paket setzt, oder nach dem TOS
auswählt. Gilt eines davon nicht (die Route des LAN in einer eigenen Tabelle,
eine Regel des Besitzers mit Priorität 30000), wird fw4 einmal neu geladen,
und auf den Flow, der danach über den Schutz wieder ausgelagert ist, wird
nicht mehr gewartet. Beim Booten ist
noch nichts ausgelagert, und nichts wird neu geladen. Während dieses
Neuladens, normalerweise unter zwei Sekunden, behalten Pakete von Flows, die
vorher ausgelagert wurden, ihren alten Weg: Das ist das verbleibende Fenster.
Wird das Neuladen abgelehnt oder bleibt ein ausgelagerter Flow, bleibt das
Fenster für diese Flows offen: Das Netz leitet nichts Neues weiter, der Status
sagt, dass sein Schutz nicht aktiviert ist, und das Neuladen wird wiederholt,
zuerst nach 30 Sekunden, dann seltener, höchstens einmal pro Stunde, wenn die
Ursache länger als eine Stunde anhält. Beschleuniger der Hersteller außerhalb
der nftables-Flowtables (NSS- oder SFE-Stacks außerhalb des Kernelbaums)
werden nicht erkannt und nicht abgedeckt.

## Prozesse

- **`burrow-service`**, der Daemon unter procd, tickt alle 30 Sekunden
  ([Befehlszeile](cli.de.md#dienste-und-logs)): Sitzungspflege für jedes Konto,
  das eine Instanz benutzt (und bei einem Anbieter, dessen Tarife sich
  unterscheiden, das erneute Lesen des Kontotarifs höchstens einmal pro
  `cache_refresh_interval`), alles in einem Pflege-Werker; die Aktualisierung
  der Serverlisten (jede Liste in Gebrauch, wenn seit ihrem Laden das
  Intervall abgelaufen ist; beim Start, der bei jeder Konfigurationsänderung
  erfolgt, nur eine Liste, die fehlt, nicht lesbar oder älter als das
  Intervall ist), die fälligen Listen in einem Werker; Schlüsselerneuerungen,
  die Rotationsuhr und den Watchdog je Instanz; und ein Durchlauf über den
  Weg der Tunnel selbst. Jede Aufgabe läuft in einem kurzlebigen
  Kindprozess, sodass eine langsame die Schleife nie aufhält.
- **`burrow-relay`**, je eines für jede Instanz mit einem anderen Transport als
  UDP, läuft unter procd (Dienst `burrow-relays`) als Benutzer `burrowrelay`,
  ohne Capabilities und mit `no_new_privs`. Das WireGuard des Kernels sendet an
  seinen Port auf dem Loopback; es bringt die Datagramme über eine einzige, an
  das Gerät des Uplinks gebundene Verbindung zum Server und die Antworten
  zurück. Beim Transport TLS wird das Zertifikat des Servers nicht geprüft: TLS
  dient dazu, wie HTTPS auszusehen, und WireGuard darin authentifiziert den
  Server und verschlüsselt.
- **`burrow-apply`**, **`burrow-rotate`**, **`burrow-cache-update`** sind
  Einmal-Werker, die der Daemon oder die Seite starten; die rpcd-Methode
  `apply` führt denselben Code für Skripte inline aus.
- **`burrow-uplink`** wird von `/etc/hotplug.d/iface/95-burrow` bei jedem
  Interface-Ereignis gestartet, abgekoppelt, und macht denselben Durchlauf wie
  der Daemon.
- **rpcd** beantwortet das Objekt `burrow`; die Seite fragt `status` alle fünf
  Sekunden ab. rpcd beantwortet einen Aufruf nach dem anderen, deshalb startet
  die Seite lange Verbindungen mit `apply_start` und verfolgt `apply_status`,
  statt zu warten.

Jede Operation auf einer Instanz (Verbinden, Rotation, Erneuerung, Abbau, der
Abgleich des Routings) hält die Sperre dieser Instanz von ihrem ersten bis zu
ihrem letzten Schritt, sodass sich zwei nie verzahnen; die Rotation, die
Cache-Aktualisierung und der Uplink-Durchlauf haben eigene Sperren. Eine
Aktualisierung hält zwei: die der Liste selbst für die ganze Aktualisierung
(eine zweite Aktualisierung derselben Liste wird übersprungen, nicht
angestaut) und danach den einen Aktualisierungs-Slot des Routers, auf den sie
wartet, sodass eine Liste nach der anderen geladen und gebaut wird. Die
Instanzsperre, die Rotationssperre, die Kontosperre, die rpc-Schreibsperre und
die zwei Cache-Sperren nennen den Prozess, der sie hält, und gelten nur dann
als verwaist, wenn dieser Prozess nicht mehr existiert (eine Sperrdatei, die
keinen überprüfbaren Prozess nennt, wird nach Alter beurteilt, nach 900
Sekunden); die übrigen (Uplink-Durchlauf, Verbinden, die Sperren der
Registrierungs- und Geheimnisspeicher, das eigene `ctx.lock` eines
Anbieters) werden nach Alter freigegeben, sodass ein Prozess, der ohne
Freigabe abgebrochen wurde, den nächsten nicht für immer blockiert.

## Wo der Zustand liegt

| Pfad | Was | Überlebt ein Sysupgrade |
|---|---|---|
| `/etc/config/burrow` | die Einstellungen, keine Geheimnisse | ja (Conffile) |
| `/etc/burrow/accounts/<account>.json` | die Geheimnisse eines Kontos: Sitzung, Token, Kontonummer, API-Schlüssel und je Instanz das, was zu ihrem Schlüssel gehört (Protons Ed25519-Seed, der Preshared-Schlüssel eines AirVPN-Geräts); bei einem `burrow-wireguard`-Konto die importierte `[Interface]`-Identität (privater Schlüssel, Adressen, DNS) und die Preshared-Schlüssel aller importierten Peers; Modus 0600, Verzeichnis 0700 | ja (`/lib/upgrade/keep.d/burrow`) |
| `/etc/burrow/accounts/<account>.meta` | die zuletzt gelesene Tarifstufe eines Kontos bei einem Anbieter, dessen Tarife sich unterscheiden (Proton), keine Geheimnisse | ja |
| `/etc/burrow/accounts/deleted` | die IDs gelöschter Konten, die nie wieder vergeben werden | ja |
| `/etc/burrow/registrations.json` | die Notiz des Kerns über die Schlüsselregistrierung jeder Instanz: Adressen, DNS, Seriennummer oder Geräte-ID, Ablauf, Erneuerungszeit | ja |
| `/etc/config/network` | das Interface einer WireGuard-Instanz (`private_key`, Adressen) und sein Peer (mit dem `preshared_key` eines AirVPN-Geräts); das Interface einer Prozessinstanz und ihr Abschnitt `burrowtun_<interface>` (Endpoint und Stempel, keine Geheimnisse); die Routing-Regeln, die Regeln und Blackhole-Routen der Schutzregeln, der Endpoint-Wächter, `tunlink` | mit dem Rest der Konfiguration |
| `/etc/burrow/tunnels.json` | welche Engines burrow gestartet hat und besitzt, damit keine über einen Absturz oder Neustart hinweg aus dem Blick gerät | ja |
| `/etc/burrow/nft/` | eine Kopie des letzten `inet burrow`-Batches, nur zur Diagnose; beim Booten wird aus der Konfiguration erzeugt | ja |
| `/tmp/burrow-tunnel/` | das Laufzeitverzeichnis der Prozesstunnel: was veröffentlicht wurde (`pubstate.json`), Absicht und Probe-Notiz jeder Instanz, die Konfigurationen der Engines (lesbar für `burrowtun`, schreibbar nur für root) | nein |
| nft-Tabelle `inet burrow` | die Schutzregeln der Prozesstunnel, die DNS-Umleitung und der Ausgangsfilter der Engine, geladen von `burrow-publish` | beim Booten aus der Konfiguration neu gebaut |
| `/etc/config/firewall`, `/etc/config/dhcp`, `/etc/iproute2/rt_tables` | die Objekte des verwalteten Routings und von IPv6 `auto`, gestempelt | mit dem Rest der Konfiguration |
| `/tmp/burrow/burrow_servers_<id>.json`, `/tmp/burrow/burrow_servers_acct_<account>.json` | eine Serverliste je Anbieter, geteilt von seinen Konten, oder je Konto bei einem Anbieter, dessen Liste dem Konto selbst gehört (`burrow-wireguard`); `cache_dir`, falls gesetzt | nein, wird neu gebaut |
| `/tmp/burrow/` | das eigene Verzeichnis des Pakets (gehört root, `0700`): Fortschritt des Ladens und des Verbindens, Rotations- und Watchdog-Timer, Parknotizen, noch ausstehende Neuladungen, Sperren | nein |

`/etc/burrow` geht mit dem Paket. Geheimnisse gehören nie in UCI, also bleiben
sie aus Konfigurations-Diffs und aus allen Backups außer dem von Sysupgrade
selbst.

## Anmeldung

Fünf Arten, vom Anbieter erklärt:

| Art | Anbieter | Was geschieht |
|---|---|---|
| `browser_srp` | Proton VPN | Der Browser führt SRP-6a aus (und bcrypt für die SRP-Version des Kontos) mit nativem `BigInt`, weil das ucode des Routers keine 2048-Bit-Modexp bewältigt, und der Router leitet lediglich die HTTP-Schritte weiter. Das Passwort erreicht den Router nie. Ein Zwei-Faktor-Code, wenn das Konto einen hat, ist ein zweiter Schritt. Danach hält der Router die Sitzung von selbst aufrecht (30 Tage Horizont, rotierende Refresh-Token) |
| `token` | NordVPN, AirVPN | NordVPN: Das Access-Token aus dem Dashboard wird einmal gegen den Dienst geprüft und nur für root lesbar als Sitzung aufbewahrt. Es holt für jede Instanz den Schlüssel des Kontos. AirVPN: Der API-Schlüssel aus der Client Area wird einmal geprüft, indem burrow die Kontodaten liest, und nur für root lesbar als Sitzung aufbewahrt. Mit ihm liest burrow die Geräte des Kontos und holt ihre Konfigurationen; der Daemon liest das Konto alle sechs Stunden neu, und ein abgelaufener Tarif wird als solcher gemeldet |
| `account_number` | Mullvad | Die Kontonummer wird gegen ein Access-Token getauscht, das der Daemon erneuert; die Nummer ist die Sitzung. Verbleibende bezahlte Zeit ist eine Eigenschaft des Kontos, nicht der Sitzung, und wird als solche gemeldet |
| `device_code` | AdGuard VPN | Der Router fordert bei AdGuard einen Code an; die Seite zeigt ihn mit einem Link zur Anmeldeseite von AdGuard, wo du ihn mit deinem AdGuard-Konto bestätigst. Der Router fragt nach, bis der Code bestätigt ist (die Seite oder, sobald sie geschlossen ist, der Daemon), und bewahrt das Access-Token, das AdGuard ausgibt, nur für root lesbar auf. Das Passwort wird nie auf dem Router eingegeben. Ein Refresh-Token gibt es nicht: Die Sitzung hält, solange das Token von AdGuard gilt |
| `none` | `burrow-wireguard` | Keine Anmeldung: Es gibt nichts, womit man sich anmelden könnte. Ein Konto wird trotzdem hinzugefügt, beim Anbieter `wireguard`, und die `.conf` wird über eine Schreibmethode des Anbieters in dieses importiert |

Anmeldungen gehören zu Konten: Ein Router kann mehrere Konten eines Anbieters
haben (ein kostenloses und ein bezahltes, zwei WireGuard-Dienste), jedes für
sich angemeldet, und jede Instanz benutzt eines davon. Die Konten eines
Anbieters teilen eine Serverliste, geladen mit dem höchsten Tarif unter ihnen;
jedem Konto werden nur die Server angeboten, die sein eigener Tarif umfasst.
Ein `burrow-wireguard`-Konto hat eine eigene Liste: das, was in dieses Konto
importiert wurde.

## Schlüssel und Zugangsdaten

Bei einer WireGuard-Instanz gehört der Schlüssel zur Instanz, nicht zum
Server: Er wird einmal registriert
und an Ort und Stelle erneuert, und Verbinden wie Rotation wechseln nur den
Peer, den der Anbieter für jeden Kandidaten offline baut. Wer den Schlüssel
macht, sagt der Anbieter:

- **Proton VPN**: Auf dem Router wird über die `openssl`-Aufrufe des Kerns ein
  Ed25519-Schlüssel erzeugt; seine öffentliche Hälfte wird als
  Proton-Zertifikat registriert, und der WireGuard-Schlüssel wird aus dem Seed
  abgeleitet. Der Seed liegt im Geheimnisspeicher der Instanz; ein Zertifikat
  lebt bis zu einem Jahr und wird zu Protons `RefreshTime` erneuert. Ein
  Zertifikat lässt sich mit der Sitzung eines VPN-Clients nicht widerrufen,
  deshalb wird das Zertifikat einer gelöschten Instanz statt dessen auf die
  kürzeste Lebensdauer erneuert, die die API vergibt (zehn Minuten): Eine
  Erneuerung verdrängt die vorherige Registrierung, und der Rest läuft von
  selbst ab.
- **NordVPN**: Der Dienst teilt den NordLynx-Privatschlüssel des Kontos zu,
  derselbe für jedes Gerät und jeder Server, mit der festen Adresse
  `10.5.0.2/16`. Es gibt nichts zu erneuern und nichts abzumelden.
- **Mullvad**: Der Kern erzeugt das WireGuard-Schlüsselpaar (`wg genkey`) und
  registriert die öffentliche Hälfte als Gerät des Kontos; die Antwort trägt
  die Adressen des Geräts. Ein Konto hält fünf Geräte, also belegt jede Instanz
  eines, und das Löschen einer Instanz löscht ihr Gerät.
- **WireGuard** (`burrow-wireguard`): Der Schlüssel ist der `PrivateKey` der
  importierten Datei, derselbe für jede Instanz des Kontos, mit einem
  `[Interface]` je Konto: Jedes WireGuard-Konto hält genau eine importierte
  Identität und die Liste seiner Dateien, und eine andere Identität ist ein
  anderes Konto. Bei keinem Dienst wird etwas registriert; eine Erneuerung
  gibt die Identität zurück, die zu dem Zeitpunkt importiert ist — denselben
  Schlüssel, sofern sie inzwischen nicht ersetzt wurde
  ([Verwendung](usage.de.md#wireguard-konfigurationen)), sonst gelangen bei
  dieser Erneuerung der neue Schlüssel, die Adressen und der DNS auf das
  Interface.
- **AirVPN**: Den Schlüssel erzeugt der Dienst. Jedes Gerät des Kontos hat
  seinen eigenen WireGuard-Schlüssel, seine Adressen und seinen
  Preshared-Schlüssel, und eine Instanz nutzt das eine Gerät, das du für sie
  auswählst oder anlegst. burrow fragt den Konfigurationsgenerator von AirVPN
  nach der Konfiguration dieses Geräts und behält sie nur, wenn sie wirklich
  zu ihm gehört: Öffentlicher Schlüssel und IPv4-Adresse müssen die sein,
  die die Geräteliste für das Gerät nennt, die IPv6-Adresse ebenso, wenn die
  Liste dem Gerät eine gibt, denn auf einen Namen, den er nicht kennt,
  antwortet der Generator mit der Konfiguration eines anderen Geräts. Der
  Preshared-Schlüssel kommt in den Geheimnisspeicher der Instanz, der private
  Schlüssel auf das Interface. Ein Gerät dient zu jeder Zeit einer Instanz:
  Der Kern verweigert es, ein Gerät einzutragen, das eine andere Instanz
  hält, und ein Gerät, das gerade entfernt oder noch angelegt wird, wird nicht
  benutzt. Jede Woche holt burrow die Konfiguration neu und prüft, ob der
  Preshared-Schlüssel derselbe ist; hat AirVPN ihn geändert, sagt der Status,
  dass das Gerät mit **Change device** neu einzurichten ist. Das Löschen einer
  Instanz oder ihrer Zugangsdaten lässt das Gerät im Konto; es verschwindet
  erst, wenn du es entfernst (siehe
  [Verwendung](usage.de.md#airvpn-geräte)).
- **AdGuard VPN** hat keinen Schlüssel. Ein Konto hält ein `vpn_token` und
  ein Paar Proxy-Zugangsdaten, das eine Woche gilt, je Konto geholt und von
  seinen Instanzen geteilt; burrow holt zwei Tage vor dem Ablauf ein neues
  Paar. Die Konfiguration der Engine enthält das Paar; sie wird root-eigen
  geschrieben, ist nur für den Engine-Benutzer lesbar und wird gelöscht, wenn
  ihre Engine stoppt.

Für jeden WireGuard-Anbieter ist die Reihenfolge dieselbe: erst registrieren, dann
vermerken, dann den Schlüssel auf das Interface schreiben; eine misslungene
Registrierung hinterlässt nie einen verwaisten Schlüssel. Der private Schlüssel
bleibt auf dem Interface in `/etc/config/network`, wie jeder andere
WireGuard-Schlüssel auf OpenWrt, und nirgends sonst im eigenen Zustand des
Kerns: Die Registrierungsnotiz schneidet ihn heraus. Die eine Ausnahme ist
`burrow-wireguard`, dessen Schlüssel aus der Datei des Benutzers kommt: Dieser
Anbieter hält den importierten `PrivateKey` (und die Preshared-Schlüssel der
Peers) in seiner nur für root lesbaren Zustandsdatei
`/etc/burrow/accounts/<account>.json`, weil jede Erneuerung ihn von dort liest. Wann ein
Schlüssel erneuert wird (zum `refresh_at`, den der Anbieter genannt hat, sonst
eine Frist vor dem Ablauf), entscheidet der Kern, und zeigt die Frist im Status.

## Sicherheit

- Das **Proton-Passwort erreicht den Router nie**: SRP beweist dessen Kenntnis,
  ohne es zu übertragen, und der Beweis wird im Browser berechnet.
- Wird LuCI über einfaches HTTP ausgeliefert, kommt ausgerechnet die Seite, die
  diesen Beweis berechnet, über einen nicht authentifizierten Kanal; jeder im
  LAN könnte sie austauschen. LuCI über HTTPS auszuliefern (`luci-ssl`) ist
  dringend empfohlen.
- **Token sind nur für root.** Die Geheimnisse eines Anbieters liegen in
  `/etc/burrow` mit Modus 0600, nie in UCI, nie in einer Statusantwort. Der
  Router schickt dem Browser nach der Anmeldung weder das NordVPN-Token noch
  den AirVPN-API-Schlüssel, die Kontonummer oder einen privaten Schlüssel. Der
  AirVPN-API-Schlüssel reist nur im Header `API-KEY` einer Anfrage an AirVPN,
  nie in einer URL.
- **Logs werden geschwärzt.** Jede Zeichenkette, die je in der Geheimnisdatei
  eines Anbieters stand, und jeder Wert aus den Nutzdaten einer Anmeldung wird
  aus dem gestrichen, was ein Anbieter protokolliert, für die Lebensdauer des
  Prozesses, auch nachdem ein Abmelden sie entfernt hat.
- **Ein Anbieter ist zur Laufzeit begrenzt.** Ins Netz kommt er nur über
  `ctx.http` des Kerns (TLS wird geprüft, Redirects werden nicht gefolgt, nichts
  aus einer Anfrage steht in einer Befehlszeile, Körper sind begrenzt), und
  lokale Werkzeuge führt er nur über `ctx.exec` aus, das eine feste Liste von
  `openssl`- und `wg`-Argumentlisten zulässt, jedes Wort gequotet, Geheimnisse
  nur über stdin. Eine statische Prüfung weist ein Anbietermodul zurück, das
  `fs`, `uci`, `ubus` importiert oder `system()` aufruft. Die Prüfungen schützen
  vor Fehlern in eigenem Code; ein Sandkasten für Fremdcode sind sie nicht.
- **Die LuCI-ACL hat zwei Hälften.** Lesesitzungen erreichen nur die
  Lesemethoden; die eigenen Methoden eines Anbieters sind als `provider_rpc`
  (lesen) und `provider_rpc_write` (schreiben) ausgestellt, und jede Weitergabe
  weist eine Methode der anderen Zugriffsstufe zurück.
- **Eine Engine ist eingesperrt.** Die Engine eines Prozesstunnels läuft als
  `burrowtun` ohne Capabilities, ihre Konfiguration und ihr Laufzeitverzeichnis
  gehören root, und `inet burrow` lässt die Pakete dieses Benutzers nur zum
  Endpoint hinaus. Der Kern prüft, dass kein anderes Konto des Routers als
  Besitzer eines Verzeichnisses auftreten kann, unter dem er Dateien der
  Engine ablegt (siehe
  [Installation](installation.de.md#ein-root-dateisystem-das-nicht-root-gehört)).
- **Nur gestempelte Objekte werden berührt.** Routing- und
  Firewall-Änderungen tragen `burrow_managed` und das Interface, zu dem sie
  gehören; alles Ungestempelte ist deins und bleibt.
- **Was die Seite nicht bekommt.** Die Serverzeilen einer `servers`-Antwort
  lassen Endpoint- und Schlüsselfelder und den Roheintrag des Anbieters weg,
  der `locations`-Baum enthält nur Namen und Anzahlen, und keine Status- oder
  Listenantwort gibt einen gespeicherten privaten Schlüssel zurück. Was die
  Seite durchaus sieht, ist der Endpoint des aktuellen Tunnels (in `status`,
  gezeigt auf der Statuskarte) und bei einem WireGuard-Import der
  schlüsseltragende Dateitext selbst: Der Browser liest ihn und schickt ihn
  einmal an die Methode `import`, danach leert er das Feld.

## Grenzen

- Die Protokolle sind die der Anbieter: WireGuard für Proton VPN, NordVPN,
  Mullvad, AirVPN und importierte Dateien, TrustTunnel (HTTP/2 oder HTTP/3 über TLS)
  für AdGuard VPN. Kein OpenVPN, kein IKEv2, keine obfuszierten
  Server. WireGuard läuft über UDP oder, bei Proton VPN (Stealth, TCP) und
  Mullvad (TCP, nur Standard), über einen
  [Transport](usage.de.md#transport-wireguard-über-tcp-oder-tls).
- Ein Prozesstunnel (AdGuard VPN) in dieser ersten Version:
  - nur gelenktes Routing, nie das ganze LAN (`auto_routing`), und nie ein
    Netz, das den Uplink trägt oder dessen Gerät oder Bridge mitbenutzt;
  - kein IPv6 im Tunnel: Es ist für die Netze, die er trägt, blockiert;
  - mit einer DNS-Variante und ohne eine DNS-Umleitung von dir lösen die
    lokalen Namen des Routers (`*.lan`) für die gelenkten Netze nicht auf:
    Ihr DNS geht in den Tunnel;
  - Uplinks: Ethernet (auch unter VLANs, Bridges und Bonds), PPPoE,
    LTE-Modems, DS-Lite, MAP-E und IPIP funktionieren; 6in4/6rd, 464XLAT, L2TP,
    PPTP und ein anderer Tunnel als Uplink (keine Verkettung über eine
    WireGuard-Instanz) nicht, und der Status nennt den Uplink; bei einem
    reinen IPv6-Uplink sagt der Status, dass es keine Route zum Server gibt;
  - mwan3 wird nicht erkannt und ist nicht getestet: Schickt seine Richtlinie
    die Verbindung der Engine über ein anderes WAN als das, auf dem sie
    gestartet wurde, verwirft der Egress-Filter sie, und der Tunnel verbindet
    sich nicht, ohne einen Grund, der mwan3 nennt;
  - ein Standort ist eine Stadt des Dienstes, hinter der AdGuard seine Server
    verteilt; ein bestimmter Server lässt sich nicht wählen;
  - Flow Offloading: das Fenster des einen Neuladens oben; Beschleuniger der
    Hersteller außerhalb von nftables sind nicht abgedeckt.
- Ein Hop-Modus je Instanz, jedes eine eigene Flotte; ein Tor-Ausgang oder ein
  Secure-Core-Server wird nie zufällig gewählt, und kein Modus fällt auf einen
  anderen zurück.
- Mullvads verschachtelter Multihop (zwei Peers auf einem Interface) liegt
  außerhalb des Vertrags; burrow benutzt die dokumentierte Form mit einem Peer
  (Adresse des Eintritts-Relays, `multihop_port` und Schlüssel des Austritts).
- DAITA, quantenresistente Tunnel und Mullvads andere Arten der
  Verschleierung (Shadowsocks, QUIC, LWO) brauchen den eigenen Client des
  Anbieters; AmneziaWG wird nicht unterstützt.
- AirVPN:
  - keine Portweiterleitung, und der Schlüssel des Geräts wird nicht
    rotiert;
  - die MTU ist 1320, sofern die Instanz keine eigene setzt;
  - AirVPN lässt fünf gleichzeitige Verbindungen je Konto zu; die Zeile des
    Kontos zeigt, wie viele belegt sind, und burrow prüft das vor dem
    Verbinden nicht;
  - ein Konto hält höchstens zehn Geräte, das Maximum von AirVPN; bei zehn
    ist **Add a device** deaktiviert;
  - burrow kennt die Geräte, die die Instanzen dieses Routers nutzen, und
    sonst keine: Ein Gerät, mit dem sich ein anderer Router oder eine App
    verbindet, steht in der Liste als unbenutzt, und eine Instanz darauf
    nimmt dessen Platz ein. Wähle eines, das nichts anderes nutzt;
  - ein AirVPN-Konto wird in burrow nur einmal hinzugefügt. Zwei Konten auf
    der Seite mit demselben API-Schlüssel sehen die Instanzen des anderen
    nicht, und so könnte jedes dasselbe Gerät einer Instanz geben.
