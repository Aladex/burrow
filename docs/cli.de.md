# Befehlszeile

[English](cli.md) · [Русский](cli.ru.md) · **Deutsch** · [← README](../README.de.md)

## ubus-API

Alle Methoden liegen am Objekt `burrow`. Lesende Methoden verändern nie etwas;
es wird nie ein Geheimnis zurückgegeben. Die Zugriffskontrolle der LuCI-App
gibt die Lesemethoden an Sitzungen nur mit Leserecht und die Schreibmethoden an
Sitzungen mit Schreibrecht; von der Befehlszeile aus, als root, sind alle offen.

Sitzungen, Serverlisten und Anbieteroptionen gehören zu einem **Konto**
(`config account` in `/etc/config/burrow`; ein Router kann mehrere Konten eines
Anbieters haben). Eine Methode, die auf einem Konto arbeitet, nimmt `account`.
Fehlt es, wird das Konto des `instance` benutzt; `provider` nennt stattdessen
das Konto des Anbieters, solange er genau eines hat, und wird mit
`code: 'invalid_input'` abgelehnt, wenn er mehrere hat (`no_account`, wenn er
keines hat).

Es gibt keine Standardinstanz: Eine Methode, die auf einer Instanz arbeitet,
braucht `instance` und antwortet ohne es mit `code: 'invalid_input'` und einem
Fehler, der das sagt; eine Instanz, die es nicht gibt, ergibt
`no such instance`. Die Beispiele benutzen eine Instanz namens `home`.

```bash
ubus call burrow status '{"instance":"home"}'   # Laufzeitzustand einer Instanz
ubus call burrow instances                 # Zustand jeder eingerichteten Instanz
ubus call burrow providers                 # die installierten Anbieter und ihr Angebot
ubus call burrow accounts                  # die Konten: Anbieter, Bezeichnung, Instanzen, Tarifstufe
ubus call burrow create_account '{"provider":"proton","label":"Home"}'   # antwortet mit seiner ID, z. B. proton1
ubus call burrow rename_account '{"account":"proton1","label":"Family"}'
ubus call burrow delete_account '{"account":"proton2"}'  # meldet beim Dienst ab; abgelehnt, solange eine Instanz es benutzt
ubus call burrow session_state '{"account":"proton1"}'   # angemeldet? bis wann? was wird verlangt
ubus call burrow login '{"account":"nord1","payload":{"token":"<64 hex>"}}'
ubus call burrow login '{"account":"proton1","payload":{"step":"info","username":"..."}}'
ubus call burrow login '{"account":"proton1","payload":{"step":"proof",...}}'   # SRP-Weiterleitung
ubus call burrow login '{"account":"proton1","payload":{"step":"totp","code":"123456"}}'
ubus call burrow refresh_session '{"account":"proton1"}'  # Sitzung jetzt aktualisieren
ubus call burrow logout '{"account":"proton1"}'          # jede Instanz dieses Kontos angehalten, Sitzung vergessen (unten)
ubus call burrow account '{"account":"proton1"}'         # Tarif, Geräte, wo der Anbieter ein Konto hat
ubus call burrow devices '{"account":"mullvad1"}'        # wo der Anbieter Geräte begrenzt
ubus call burrow remove_device '{"account":"mullvad1","id":"<device id>"}'
ubus call burrow locations '{"account":"nord1"}'        # der zwischengespeicherte Länder-/Städtebaum, wie der Tarif dieses Kontos ihn hat
ubus call burrow servers '{"account":"proton1","locations":["ch","nl-amsterdam"],"hop_mode":"standard"}'
ubus call burrow refresh_locations '{"account":"proton1"}'   # asynchrone Aktualisierung der Serverliste
ubus call burrow refresh_status '{"account":"proton1"}'      # Fortschritt dieser Aktualisierung
ubus call burrow external_ip '{"instance":"home"}'       # öffentliche IP, gesehen durch den Tunnel
ubus call burrow key_renew '{"instance":"home"}'         # Schlüsselregistrierung jetzt erneuern
ubus call burrow apply '{"instance":"home"}'             # Peer neu bauen, Tunnel hochfahren; wartet
ubus call burrow apply_start '{"instance":"home"}'       # dasselbe, abgekoppelt; kehrt sofort zurück
ubus call burrow apply_status                          # Fortschritt/Ergebnis dieses Verbindens
ubus call burrow rotate_now '{"instance":"home"}'       # einmalige Rotation
ubus call burrow disconnect '{"instance":"home"}'       # Instanz aus, Tunnel unten, Routing freigegeben
ubus call burrow clear_credentials '{"instance":"home"}' # Schlüssel und Registrierung weg, Einstellungen bleiben (unten)
ubus call burrow create_instance '{"instance":"media","account":"nord1"}'
ubus call burrow set_instance_account '{"instance":"media","account":"nord2","preview":true}'  # was der Wechsel ändert
ubus call burrow set_instance_account '{"instance":"media","account":"nord2","confirm":{"vpn_dns":"off"}}'
ubus call burrow delete_instance '{"instance":"media"}'  # Tunnel, Registrierung, Interface und Abschnitt
ubus call burrow provider_rpc '{"account":"proton1","method":"client_versions"}'
ubus call burrow provider_rpc_write '{"account":"wireguard1","method":"...","args":{...}}'
ubus call burrow set_provider_options '{"account":"proton1","values":{"app_version":""}}'
```

`login` reicht die Nutzdaten unverändert an den Anbieter weiter und antwortet
mit dessen Ergebnis: `{ ok }`, `{ ok: false, next: { step, data } }`, wenn ein
weiterer Schritt nötig ist (der Zwei-Faktor-Code von Proton), oder
`{ ok: false, error, code }` mit einem der Codes des Vertrags (`not_logged_in`,
`bad_credentials`, `second_factor`, `rate_limited`, `network`,
`client_rejected` …). `provider_rpc` und `provider_rpc_write` führen zu den
eigenen Lese- und Schreibmethoden eines Anbieters, wie sein Paket sie erklärt:
Protons `client_versions` (was der offizielle Client veröffentlicht hat) und
`app_version` (der eingebaute und der eingestellte Wert) sind Lesemethoden;
WireGuards `import` und `remove` (schreiben) und `list` (lesen) verwalten die
importierten `.conf`-Dateien; AirVPNs `devices_detail` (lesen: jedes Gerät mit
seinem Zustand und der Instanz dieses Routers, die es nutzt), `create_device`
(`{ name }` wahlweise: der Name des neuen Geräts, eindeutig gemacht),
`rename_device` (`{ id, name }`) und `restore_device` (`{ id }`) (schreiben)
verwalten die Geräte des Kontos, und `remove_device` oben entfernt eines. `set_provider_options` schreibt die
Anbieteroptionen eines Kontos mit dem Geltungsbereich `account` in dessen
Abschnitt (Namen ohne das Präfix `<provider>_`; ein leerer Wert führt zum
Standard zurück) und übernimmt sie: Eine Option, die der Anbieter nicht
erklärt, eine Instanzoption oder ein Wert, der die Erklärung oder die eigene
Prüfung des Anbieters nicht besteht, lehnt das ganze Schreiben ab, mit
`code: 'invalid_input'` und der betroffenen `option`. Es nimmt das Konto nur
beim Namen, nie über eine Instanz.

`logout` schaltet eine WireGuard-Instanz des Kontos aus: Ihre Netze werden
wieder normal geroutet, bis sie wieder eingeschaltet wird.
`clear_credentials` nimmt den Tunnel einer WireGuard-Instanz herunter und
vergisst ihren Schlüssel; das nächste `apply` registriert einen neuen. Eine
AdGuard-VPN-Instanz bleibt bei beidem eingeschaltet, mit allen Schutzregeln,
ihre Netze sind also gesperrt und gehen nie über das WAN hinaus: Nach
`logout` verbindet sie sich von selbst, sobald das Konto wieder angemeldet
ist, nach `clear_credentials` beim nächsten `apply`. `disconnect` gibt ihre
Netze wieder dem normalen Routing.

Eine AirVPN-Instanz behält bei Erneuerungen das Gerät, mit dem sie
registriert ist; ein geändertes `airvpn_device` wird erst benutzt, wenn die
Registrierung gelöscht ist. **Change device** auf der Seite tut dasselbe
wie:

```sh
uci set burrow.home.airvpn_device='<device id>'
uci -q delete burrow.home.airvpn_device_made
uci commit burrow
ubus call burrow clear_credentials '{"instance":"home"}'
ubus call burrow apply '{"instance":"home"}'
```

`clear_credentials` einer AirVPN-Instanz lässt das Gerät im Konto und sagt
das in der Antwort. Bei einem Anbieter, dessen Geräte immer nur eine Instanz
zugleich nutzen darf (AirVPN), werden `remove_device` und `restore_device`
mit `code: 'busy'` abgelehnt, solange ein Apply läuft, und solange sie
laufen, startet kein Apply; ein Gerät, das eine Instanz dieses Routers nutzt,
entfernt `remove_device` nicht.

`set_instance_account` verschiebt eine Instanz auf ein anderes Konto. Mit
`"preview": true` antwortet es mit dem Plan und ändert nichts: was sich an den
Einstellungen der Instanz auf dem anderen Konto ändert. Ein angepinnter Server
und Standorte, die die Liste des anderen Kontos nicht hat, entfallen, mit einem
Hinweis. Mit einem Hinweis ändern sich auch ein Hop-Modus, den der neue Anbieter
nicht anbietet und der der übliche des alten Anbieters war (er wird der
übliche des neuen; einen Modus, den der neue Anbieter anbietet, behält die
Instanz), und eine DNS-Variante, die
der neue Anbieter nicht anbietet (sie wird die erste des neuen). Vier
Änderungen werden ohne deine Antwort nicht gemacht: ein Hop-Modus, den der
neue Anbieter nicht anbietet und der auch nicht der übliche Modus des alten
Anbieters ist; eine
IPv6-Anforderung, die der neue Anbieter nicht halten kann; eine DNS-Variante,
wenn der neue Anbieter keine anbietet (DNS wird `off`); und ein Transport,
den der neue Anbieter nicht oder nicht in diesem Modus anbietet (er wird
`udp`). Der Wechsel wird mit
`code: 'confirm'` und `needs` (`[ { what, current, proposed } ]`)
abgelehnt, bis die Antwort als `confirm` zurückkommt, z. B.
`{ "hop_mode": "standard", "vpn_dns": "off" }`.

Ein Wechsel auf ein Konto, dessen Tunnel ein Prozess ist (AdGuard VPN),
speichert auch, womit dieser Tunnel läuft, jeweils mit einem Hinweis: den
Kill-Switch an, IPv6 blockiert und den Namen des Interfaces als
Routing-Tabelle, wenn keine gesetzt ist. Ein VPN-DNS `off` bleibt `off`, ob
der Tunnel des neuen Kontos WireGuard ist oder ein Prozess: In beiden Fällen
lässt burrow das DNS der Netze der Instanz dann in Ruhe.
Ein Wechsel von einem solchen Konto
zurück zu WireGuard speichert den Kill-Switch an und IPv6 blockiert, jeweils
mit einem Hinweis, wo der Abschnitt der Instanz etwas anderes speichert: Der
Tunnel lief mit beidem, was auch immer gespeichert war, und eine mit
`create_instance` angelegte Instanz speichert keins von beiden. Braucht der
Wechsel zusätzlich eine Bestätigung, enthält der `plan` dieser Antwort schon
all das, und ein Profil, mit dem der Tunnel nicht laufen kann, wird abgelehnt,
bevor eine Bestätigung erfragt wird. Was nur du wählen kannst, wird in Stage 0 mit
`code: 'invalid_input'` und `problems` abgelehnt, ein Satz je Punkt, und
nichts wird geändert: der ganze LAN-Verkehr durch das VPN (`auto_routing`;
ein Prozess-Tunnel trägt nur gesteuerte Netze), kein gesteuertes Netz, eine
Routing-Tabelle, die eine der eigenen des Routers ist oder die einer anderen
Instanz, `nohostroute` am Interface und eigene Routen oder Regeln darauf.

Ein Wechsel, der den Plan besteht, ist nicht ein Schritt. Zuerst wird die
Instanz mit `account_pending` markiert, der ID des Ziels, und burrow startet
von da an nichts mehr für sie; dann wird ihr Tunnel gestoppt und ihre Schlüsselregistrierung beim
alten Konto aufgegeben; erst dann ändert sich `account`, und `account_pending`
verschwindet. Ein Fehlschlag antwortet mit seiner `stage`. Stage 0 hat nichts
geändert (das Gerätelimit des Ziels, das Ziel ist weg, eine geschuldete
Neuladung). Ein späterer Stage hat den Wechsel teilweise ausgeführt: Die
Instanz bleibt ausstehend, `status` sagt `action_required: 'account_change'`
mit gesetztem `account_pending`, und nichts verbindet sie. Wiederhole
denselben Aufruf (oder einen mit einem anderen Ziel), um ihn
abzuschließen; lösche `account_pending` nicht von Hand. Nach einem
erfolgreichen Wechsel verbindet sich die Instanz nicht von selbst: Rufe
`apply` auf (die Seite tut es für dich). Während der Wechsel ausstehend ist,
startet burrow für die Instanz nichts und lässt Kill Switch und IPv6-Sperre
bestehen. Konnte der alte Tunnel nicht gestoppt werden, kann er noch aktiv
sein und Verkehr tragen, bis der Wechsel abgeschlossen ist; ist er gestoppt,
bleiben Netze hinter einem Kill Switch offline, bis das neue Konto verbindet,
ohne Kill Switch gehen sie über das WAN. Ein Kill Switch, den der Wechsel
einschaltet, gilt ab dem `apply` danach: Bis dahin geht eine
WireGuard-Instanz, deren Kill Switch aus war, weiter über das WAN, während
der Schutz eines Prozess-Tunnels die ganze Zeit bestehen bleibt. Eine deaktivierte Instanz bleibt unten, bis du sie verbindest.

`delete_account` meldet das Konto beim Dienst ab und vergisst seine Sitzung,
Liste und Einstellungen; es wird mit `code: 'in_use'` und den `instances`
abgelehnt, solange eine Instanz es benutzt. Eine Entfernung, die auf halbem
Weg scheitert (`busy`, während eine Aktualisierung der eigenen Liste des
Kontos läuft, oder ein `state`-Fehler), lässt das Konto gehalten: Für es wird
nichts anderes geschrieben, und derselbe Aufruf wird wiederholt und setzt
fort, wo er stehen geblieben ist. Die ID eines Kontos wird nie wieder
vergeben.

`status` einer Instanz, und jeder Eintrag von `instances`, ist:

```json
{
  "instance": "home", "provider": "proton", "account": "proton1", "account_label": "Home",
  "account_pending": null, "plan": { "tier": 2, "known": true, "note": null },
  "runnable": true, "hop_mode": "standard", "transport": "udp",
  "enabled": true, "configured": true, "fixed": false, "interface": "pv_home",
  "state": "connected", "gateway": "NL#112", "entry": null,
  "location": { "country": "nl", "city": "nl-amsterdam" },
  "endpoint": "185.107.56.180:51820", "latest_handshake_seconds": 38,
  "session": { "logged_in": true, "expires_at": 1797000000, "action": null },
  "registration": { "present": true, "provider": "proton", "account": "proton1",
                    "expires_at": 1808000000, "renew_at": 0, "expired": false, "days_left": 311 },
  "action_required": null, "uplink_wait": null,
  "ipv6": { "mode": "auto", "active": true, "gateway_ipv6": true, "reason": null,
            "require_ipv6": false, "require_ipv6_active": false, "clients_settling": false },
  "rotation": { "enabled": true, "mode": "interval", "interval": 360, "time": "04:30",
                "next_run": 1797000000, "last_success": 1796000000 },
  "routing": { "mode": "steered", "zone": "burrow", "source_networks": ["lan", "guest"],
               "killswitch": true, "ipv6_block": true, "wan_mtu": 1492, "recommended_mtu": 1412,
               "auto_mtu": 1412 }
}
```

`state` ist `not_configured` (noch kein Schlüssel), `disconnected` (Interface
unten), `connecting` (oben, kein Handshake), `connected` (ein Handshake in den
letzten 180 Sekunden) oder `degraded` (älter). `enabled` ist der administrative
Schalter, getrennt vom Laufzeitzustand: Eine ausgeschaltete Instanz ist
absichtlich unten. `fixed` sagt, dass ein Server angepinnt ist, die Rotation
also aus ist. `action_required` nennt, was der Nutzer tun muss, falls etwas:
`set_account` (die Instanz hat keines, oder ihr Konto wurde gelöscht),
`account_unavailable` (das Anbieterpaket des Kontos ist nicht installiert),
`account_change` (ein Wechsel auf ein anderes Konto blieb auf halbem Weg
stehen; `account_pending` nennt das Ziel, siehe `set_instance_account` oben),
`login`, `second_factor`, eine eigene Aktion des Anbieters wie
`account_expired` oder `renew_key`. `plan` ist gesetzt bei einem Anbieter,
dessen Tarife sich darin unterscheiden, welche Server sie benutzen dürfen
(Proton): `tier` ist, was dem Konto angeboten wird, und `note` sagt, warum das
weniger sein kann, als der Tarif hergibt (der Tarif wurde noch nicht gelesen,
oder die Serverliste wird für ihn noch vervollständigt). `uplink_wait` ist `{ reason, since }`,
solange die Instanz mangels Uplink geparkt ist
([Traffic-Routing](routing.de.md#der-weg-des-tunnels-selbst)). `routing.mode`
ist eines von `auto`, `steered`, `manual`, `none`. `routing.auto_mtu` ist die
MTU, die eine WireGuard-Instanz mit leerem `mtu` beim nächsten Verbinden oder
Serverwechsel bekommt; `wan_mtu` ist `null`, solange die des WAN nicht gelesen
werden kann.

`transport` ist die Einstellung der Instanz ([Nutzung](usage.de.md#transport-wireguard-über-tcp-oder-tls)).
Eine Instanz mit einem anderen als `udp` hat außerdem `relay`,
`{ "running", "device", "error" }`: ob ihr Relay läuft, über welches
Uplink-Gerät es hinausgeht und sein letzter Fehlschlag in einem Satz. Solange
eine solche Instanz wegen ihres Transports unten gehalten wird, beginnt
`reason` von `uplink_wait` mit `transport: `.

Diese Zustände gelten für eine WireGuard-Instanz. Eine Prozessinstanz (AdGuard
VPN) hat `"tunnel_kind": "process"`, keinen Handshake und keine
Schlüsselregistrierung und beurteilt ihren Zustand nach der Engine und nach
burrows Probe durch den Tunnel: `disconnected` (die Schutzregeln sind nicht
bestätigt, oder die Engine soll nicht laufen, läuft nicht, wurde aufgegeben
oder wartet nach Fehlschlägen), `connecting` (die Engine läuft, noch keine
Probe hat geantwortet), `connected` (eine Probe hat in den letzten 90 Sekunden
geantwortet) oder `degraded` (älter). Dazu kommt:

```json
{
  "tunnel_kind": "process",
  "protection": { "confirmed": true, "missing": [], "activation": null },
  "engine": { "running": true, "pid": 4242, "since": 1797000000, "restarts": 0,
              "gave_up": false, "backoff_until": null, "blocked_packets": 0, "reason": null },
  "liveness": { "age_seconds": 12, "misses": 0 }
}
```

`protection` sagt, ob die Schutzregeln ihrer Netze geladen und bestätigt sind,
und `missing`, was fehlt (ein Netz, das bei der Zulassung abgewiesen wurde,
mit dem Grund). `activation` ist `null`, sobald die Netze aktiviert sind;
solange die erste Aktivierung darauf wartet, dass ausgelagerte Flows
abfließen (die, die die lokalen Netze verlassen), ist es `{ reason, failures, reloads, next_attempt, next_reload }`.
`engine.reason` sagt in den Worten des Kerns, warum die Engine nicht (oder
noch nicht) läuft: das widersprechende Paket `trusttunnel`, ein Uplink, auf
den burrow die Engine nicht beschränken kann, ein Besitzer des
Root-Dateisystems, dem es nicht trauen kann, eine Pause nach wiederholten
Fehlschlägen, `not ready to attach: …`, solange das Netzwerkgerät des Tunnels
nicht da ist. `blocked_packets` zählt, was der Ausgangsfilter der Engine
verworfen hat. `liveness.age_seconds` ist das Alter der letzten erfolgreichen
Probe, `misses` die Zahl der seitdem verpassten Proben.

Ohne `offset` antwortet `servers` mit der ganzen Auswahl in `relays`. Eine
Auswahl, die nicht in eine ubus-Nachricht passt (ein großes Land zum Beispiel),
wird mit einem `error` und `"paged": true` abgelehnt, statt abgeschnitten zu
werden. Dann seitenweise abfragen: `"offset": 0` übergeben und, solange eine
Antwort `next` enthält, diesen Wert als `offset` zurückgeben. `total` ist die
Größe der gesamten Auswahl, `generation` bezeichnet den Server-Cache, aus dem
die Seite stammt: Ändert er sich zwischen zwei Seiten, wurde der Cache ersetzt,
dann bei 0 neu beginnen. Ein Eintrag, der zu groß zum Senden ist, wird ebenfalls
als `error` gemeldet:

```bash
ubus call burrow servers '{"account":"proton1","locations":["us"],"hop_mode":"standard","offset":0}'
```

## Programme

```sh
burrow-apply [instance]        # eine Instanz jetzt verbinden; gibt das Ergebnis aus, Exit 1 bei Misserfolg
burrow-rotate [instance]       # eine Instanz jetzt rotieren, Exit 1 bei Misserfolg
burrow-cache-update [list]     # eine Serverliste oder jede benutzte aktualisieren
burrow-uplink                  # ein Durchlauf über den Weg der Tunnel selbst; sagt je Instanz, was es tat
/usr/libexec/burrow-publish boot|update|uninstall   # Prozesstunnel: Schutztabelle laden, Engines starten
```

Ohne `instance` arbeiten `burrow-apply` und `burrow-rotate` auf der einzigen
Instanz, die es gibt; gibt es keine oder mehrere, beenden sie sich mit Status 2
und nennen die vorhandenen Instanzen. Eine Serverliste wird nach ihrem Anbieter
benannt (`proton`, geteilt von jedem Proton-Konto) oder `account:<id>` für ein
Konto, das eine eigene Liste hat (`account:wireguard1`). `burrow-apply` ist der Werker, den das
asynchrone Verbinden der Seite ausführt; `burrow-rotate` und
`burrow-cache-update` sind die Werker, die der Daemon startet. `burrow-uplink`
läuft durch den Hotplug-Hook bei jedem Interface-Ereignis und durch den Daemon
alle 30 Sekunden; von Hand gibt es ein JSON-Objekt aus,
`{ "<instance>": "up" | "brought up" | "waiting" | "leak" | … }`.
`burrow-publish` ist das einzige Programm, das die Tabelle `inet burrow` lädt
und procd sagt, welche Engines von AdGuard VPN laufen sollen; der Daemon und
die Seite rufen es auf, `/etc/init.d/burrow-tunnel` führt es beim Booten aus,
das Entfernen des Pakets mit `uninstall`. Von Hand ausgeführt, veröffentlicht
`update`, was die Konfiguration gerade sagt; auf einem Router ohne
Prozesstunnel tut es nichts.

## Dienste und Logs

```sh
/etc/init.d/burrow status
/etc/init.d/burrow version        # die installierte Version
logread -e burrow
ubus call service list '{"name":"burrow-engines"}'   # die AdGuard-VPN-Engines, die procd ausführt
nft list table inet burrow        # die Schutzregeln von AdGuard VPN, falls es einen Prozesstunnel gibt
ubus call service list '{"name":"burrow-relays"}'   # die Relays der Transporte TCP und TLS
logread -e burrow-relay           # was die Relays melden
```

`/etc/init.d/burrow-tunnel` (START 19, vor Firewall und Netzwerk) lädt die
Schutzregeln von AdGuard VPN beim Booten aus der festgeschriebenen
Konfiguration. Es startet keinen eigenen Prozess, und wenn man es stoppt,
bleiben die Schutzregeln bestehen: Nur das Deaktivieren oder Löschen der
Instanz oder das Entfernen des Pakets nimmt sie zurück. Die Engines laufen
unter procd als Instanzen des Dienstes `burrow-engines`, eine je
AdGuard-VPN-Instanz, als Benutzer `burrowtun`.

Ein von procd beaufsichtigter Daemon (`/usr/bin/burrow-service`) liest
`/etc/config/burrow` bei jedem 30-Sekunden-Takt neu ein und tut bei jedem Takt
Folgendes: Er lässt jedes benutzte Konto seine Sitzung pflegen
(Token-Auffrischung) und liest bei einem Anbieter, dessen Tarife sich
unterscheiden, den Tarif des Kontos höchstens einmal je
`cache_refresh_interval` neu; aktualisiert jede benutzte Serverliste, wenn seit
dem Laden der Liste auf dem Datenträger ihr Intervall abgelaufen ist, und
sofort, wenn ein angemeldetes Konto einen höheren Tarif hat als den, mit dem die
geteilte Liste geladen wurde (beim
Start nur eine Liste, die fehlt, nicht lesbar oder älter als das Intervall
ist), erneuert Schlüsselregistrierungen vor ihrem Ablauf, führt die
Rotationsuhr und den Watchdog und macht einen Durchlauf über den Weg der
Tunnel selbst. Eine Konfigurationsänderung startet ihn neu
(`procd_add_reload_trigger`); der Neustart lässt eine Liste, die jünger als das
Intervall ist, in Ruhe. Die Rotationsuhr und die Watchdog-Timer liegen in
`/tmp/burrow/burrow_rotate_state*.json`, sodass ein Neustart sie nicht zurücksetzt
und keine unbegründete Rotation auslöst.
