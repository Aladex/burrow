# Wie es funktioniert

[English](architecture.md) · [Русский](architecture.ru.md) · **Deutsch** · [← README](../README.de.md)

## Pakete

burrow wird als ein Kern, je ein Paket pro Anbieter und eine LuCI-App
ausgeliefert, damit der VPN-Dienst auch ohne Weboberfläche nützlich ist und die
Seite ein schlankes Frontend bleibt:

- **`burrow`**: der Kern. ucode + procd + ein rpcd/ubus-Objekt. Alles, was für
  jeden Dienst gleich ist: Instanzen, WireGuard-Interface und Peer,
  Serverauswahl und Rotation, der Watchdog, die Handshake-Prüfung, der
  Cache der Serverlisten, Routing, Kill Switch, IPv6-Politik, der DNS-Override,
  Schlüsselregistrierungen und ihre Erneuerung sowie die Geheimnisspeicher.
  Funktioniert über die Befehlszeile und über ubus, auch ohne installiertes
  LuCI.
- **`burrow-<id>`**: je eines pro Dienst: `burrow-proton`, `burrow-nord`,
  `burrow-mullvad`, `burrow-wireguard`. Ein Anbieter ist ein Übersetzer
  zwischen der API seines Dienstes und den Formen, die der Kern versteht:
  Anmeldung, Serverliste, Schlüssel, der Peer für einen Server. Er fasst UCI,
  Dateien und das Netz nur über den Kontext an, den der Kern ihm reicht, und
  bringt sein eigenes LuCI-Plugin mit (Anmeldeformular, Beschriftungen,
  Einstellungen) als einfache Dateien unter dem Web-Root, wirkungslos ohne
  LuCI.
- **`luci-app-burrow`**: die LuCI-Seite. Eine JavaScript-Ansicht, die das
  ubus-Objekt aufruft und ihr Formular aus dem baut, was die Anbieter erklären;
  sie kennt keinen Anbieter beim Namen. Das Plugin jedes Anbieters liefert, was
  nur dieser Anbieter im Browser sagen oder tun kann.

Die Grenze ist als [Anbietervertrag](provider-contract.md) aufgeschrieben und
existiert auch als Code: `contract.uc` prüft jedes Anbietermodul, bevor der Kern
es lädt, und es gibt eine Testreihe, die jeder Anbieter bestehen muss.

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
| `/etc/burrow/accounts/<account>.json` | die Geheimnisse eines Kontos: Sitzung, Token, Kontonummer und je Instanz das, was zu ihrem Schlüssel gehört (Protons Ed25519-Seed); bei einem `burrow-wireguard`-Konto die importierte `[Interface]`-Identität (privater Schlüssel, Adressen, DNS) und die Preshared-Schlüssel aller importierten Peers; Modus 0600, Verzeichnis 0700 | ja (`/lib/upgrade/keep.d/burrow`) |
| `/etc/burrow/accounts/<account>.meta` | die zuletzt gelesene Tarifstufe eines Kontos bei einem Anbieter, dessen Tarife sich unterscheiden (Proton), keine Geheimnisse | ja |
| `/etc/burrow/accounts/deleted` | die IDs gelöschter Konten, die nie wieder vergeben werden | ja |
| `/etc/burrow/registrations.json` | die Notiz des Kerns über die Schlüsselregistrierung jeder Instanz: Adressen, DNS, Seriennummer oder Geräte-ID, Ablauf, Erneuerungszeit | ja |
| `/etc/config/network` | das WireGuard-Interface (`private_key`, Adressen) und sein Peer; die Routing-Regeln, der Endpoint-Wächter, `tunlink` | mit dem Rest der Konfiguration |
| `/etc/config/firewall`, `/etc/config/dhcp`, `/etc/iproute2/rt_tables` | die Objekte des verwalteten Routings und von IPv6 `auto`, gestempelt | mit dem Rest der Konfiguration |
| `/tmp/burrow/burrow_servers_<id>.json`, `/tmp/burrow/burrow_servers_acct_<account>.json` | eine Serverliste je Anbieter, geteilt von seinen Konten, oder je Konto bei einem Anbieter, dessen Liste dem Konto selbst gehört (`burrow-wireguard`); `cache_dir`, falls gesetzt | nein, wird neu gebaut |
| `/tmp/burrow/` | das eigene Verzeichnis des Pakets (gehört root, `0700`): Fortschritt des Ladens und des Verbindens, Rotations- und Watchdog-Timer, Parknotizen, noch ausstehende Neuladungen, Sperren | nein |

`/etc/burrow` geht mit dem Paket. Geheimnisse gehören nie in UCI, also bleiben
sie aus Konfigurations-Diffs und aus allen Backups außer dem von Sysupgrade
selbst.

## Anmeldung

Vier Arten, vom Anbieter erklärt:

| Art | Anbieter | Was geschieht |
|---|---|---|
| `browser_srp` | Proton VPN | Der Browser führt SRP-6a aus (und bcrypt für die SRP-Version des Kontos) mit nativem `BigInt`, weil das ucode des Routers keine 2048-Bit-Modexp bewältigt, und der Router leitet lediglich die HTTP-Schritte weiter. Das Passwort erreicht den Router nie. Ein Zwei-Faktor-Code, wenn das Konto einen hat, ist ein zweiter Schritt. Danach hält der Router die Sitzung von selbst aufrecht (30 Tage Horizont, rotierende Refresh-Token) |
| `token` | NordVPN | Das Access-Token aus dem Dashboard wird einmal gegen den Dienst geprüft und nur für root lesbar als Sitzung aufbewahrt. Es holt für jede Instanz den Schlüssel des Kontos |
| `account_number` | Mullvad | Die Kontonummer wird gegen ein Access-Token getauscht, das der Daemon erneuert; die Nummer ist die Sitzung. Verbleibende bezahlte Zeit ist eine Eigenschaft des Kontos, nicht der Sitzung, und wird als solche gemeldet |
| `none` | `burrow-wireguard` | Keine Anmeldung: Es gibt nichts, womit man sich anmelden könnte. Ein Konto wird trotzdem hinzugefügt, beim Anbieter `wireguard`, und die `.conf` wird über eine Schreibmethode des Anbieters in dieses importiert |

Anmeldungen gehören zu Konten: Ein Router kann mehrere Konten eines Anbieters
haben (ein kostenloses und ein bezahltes, zwei WireGuard-Dienste), jedes für
sich angemeldet, und jede Instanz benutzt eines davon. Die Konten eines
Anbieters teilen eine Serverliste, geladen mit dem höchsten Tarif unter ihnen;
jedem Konto werden nur die Server angeboten, die sein eigener Tarif umfasst.
Ein `burrow-wireguard`-Konto hat eine eigene Liste: das, was in dieses Konto
importiert wurde.

## Schlüssel

Der Schlüssel gehört zur Instanz, nicht zum Server: Er wird einmal registriert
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

Für jeden Anbieter ist die Reihenfolge dieselbe: erst registrieren, dann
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
  Router schickt dem Browser nach der Anmeldung weder das NordVPN-Token noch die
  Kontonummer noch einen privaten Schlüssel.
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

- Nur WireGuard: kein OpenVPN, kein IKEv2, kein Stealth, keine obfuszierten
  Server.
- Ein Hop-Modus je Instanz, jedes eine eigene Flotte; ein Tor-Ausgang oder ein
  Secure-Core-Server wird nie zufällig gewählt, und kein Modus fällt auf einen
  anderen zurück.
- Mullvads verschachtelter Multihop (zwei Peers auf einem Interface) liegt
  außerhalb des Vertrags; burrow benutzt die dokumentierte Form mit einem Peer
  (Adresse des Eintritts-Relays, `multihop_port` und Schlüssel des Austritts).
- DAITA, quantenresistente Tunnel und Verschleierung brauchen den eigenen
  Client des Anbieters.
