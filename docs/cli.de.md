# Befehlszeile

[English](cli.md) · [Русский](cli.ru.md) · **Deutsch** · [← README](../README.de.md)

## ubus-API

Alle Methoden liegen am Objekt `burrow`. Lesende Methoden verändern nie etwas;
es wird nie ein Geheimnis zurückgegeben. Die Zugriffskontrolle der LuCI-App
gibt die Lesemethoden an Sitzungen nur mit Leserecht und die Schreibmethoden an
Sitzungen mit Schreibrecht; von der Befehlszeile aus, als root, sind alle offen.

Nimmt eine Methode `provider` und fehlt `provider` oder ist er leer, wird der
Anbieter des `instance` (Standard `main`) benutzt.

```bash
ubus call burrow status                    # Laufzeitzustand von 'main'
ubus call burrow status '{"instance":"media"}'
ubus call burrow instances                 # Zustand jeder eingerichteten Instanz
ubus call burrow providers                 # die installierten Anbieter und ihr Angebot
ubus call burrow session_state '{"provider":"proton"}'   # angemeldet? bis wann? was wird verlangt
ubus call burrow login '{"provider":"nord","payload":{"token":"<64 hex>"}}'
ubus call burrow login '{"provider":"proton","payload":{"step":"info","username":"..."}}'
ubus call burrow login '{"provider":"proton","payload":{"step":"proof",...}}'   # SRP-Weiterleitung
ubus call burrow login '{"provider":"proton","payload":{"step":"totp","code":"123456"}}'
ubus call burrow refresh_session '{"provider":"proton"}'  # Sitzung jetzt aktualisieren
ubus call burrow logout '{"provider":"proton"}'          # jede Instanz dieses Anbieters ausgeschaltet, Sitzung vergessen
ubus call burrow account '{"provider":"proton"}'         # Tarif, Geräte, wo der Anbieter ein Konto hat
ubus call burrow devices '{"provider":"mullvad"}'        # wo der Anbieter Geräte begrenzt
ubus call burrow remove_device '{"provider":"mullvad","id":"<device id>"}'
ubus call burrow locations '{"provider":"nord"}'        # der zwischengespeicherte Länder-/Städtebaum
ubus call burrow servers '{"provider":"proton","locations":["ch","nl-amsterdam"],"hop_mode":"standard"}'
ubus call burrow refresh_locations '{"provider":"proton"}'   # asynchrone Aktualisierung der Serverliste
ubus call burrow refresh_status '{"provider":"proton"}'      # Fortschritt dieser Aktualisierung
ubus call burrow external_ip '{"instance":"main"}'       # öffentliche IP, gesehen durch den Tunnel
ubus call burrow key_renew '{"instance":"main"}'         # Schlüsselregistrierung jetzt erneuern
ubus call burrow apply '{"instance":"main"}'             # Peer neu bauen, Tunnel hochfahren; wartet
ubus call burrow apply_start '{"instance":"main"}'       # dasselbe, abgekoppelt; kehrt sofort zurück
ubus call burrow apply_status                          # Fortschritt/Ergebnis dieses Verbindens
ubus call burrow rotate_now '{"instance":"main"}'       # einmalige Rotation
ubus call burrow disconnect '{"instance":"main"}'       # Instanz aus, Tunnel unten, Routing freigegeben
ubus call burrow clear_credentials '{"instance":"main"}' # Schlüssel und Registrierung weg, Einstellungen bleiben
ubus call burrow create_instance '{"instance":"media","provider":"nord"}'
ubus call burrow delete_instance '{"instance":"media"}'  # 'main' wird zurückgesetzt, nicht gelöscht
ubus call burrow provider_rpc '{"provider":"proton","method":"client_versions"}'
ubus call burrow provider_rpc_write '{"provider":"wireguard","method":"...","args":{...}}'
ubus call burrow set_provider_options '{"provider":"proton","values":{"app_version":""}}'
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
importierten `.conf`-Dateien. `set_provider_options` schreibt die eigenen
Optionen eines Anbieters mit dem Geltungsbereich `globals` (Namen ohne das
Präfix `<provider>_`; ein leerer Wert führt zum Standard zurück) und übernimmt
sie: Eine Option, die der Anbieter nicht erklärt, eine Instanzoption oder ein
Wert, der die Erklärung oder die eigene Prüfung des Anbieters nicht besteht,
lehnt das ganze Schreiben ab, mit `code: 'invalid_input'` und der betroffenen
`option`.

`status` einer Instanz, und jeder Eintrag von `instances`, ist:

```json
{
  "instance": "main", "provider": "proton", "runnable": true, "hop_mode": "standard",
  "enabled": true, "configured": true, "fixed": false, "interface": "burrow",
  "state": "connected", "gateway": "NL#112", "entry": null,
  "location": { "country": "nl", "city": "nl-amsterdam" },
  "endpoint": "185.107.56.180:51820", "latest_handshake_seconds": 38,
  "session": { "logged_in": true, "expires_at": 1797000000, "action": null },
  "registration": { "present": true, "expires_at": 1808000000, "renew_at": 0,
                    "expired": false, "days_left": 311 },
  "action_required": null, "uplink_wait": null,
  "ipv6": { "mode": "auto", "active": true, "gateway_ipv6": true, "reason": null,
            "require_ipv6": false, "require_ipv6_active": false, "clients_settling": false },
  "rotation": { "enabled": true, "mode": "interval", "interval": 360, "time": "04:30",
                "next_run": 1797000000, "last_success": 1796000000 },
  "routing": { "mode": "steered", "zone": "burrow", "source_networks": ["lan", "guest"],
               "killswitch": true, "ipv6_block": true, "wan_mtu": 1492, "recommended_mtu": 1412 }
}
```

`state` ist `not_configured` (noch kein Schlüssel), `disconnected` (Interface
unten), `connecting` (oben, kein Handshake), `connected` (ein Handshake in den
letzten 180 Sekunden) oder `degraded` (älter). `enabled` ist der administrative
Schalter, getrennt vom Laufzeitzustand: Eine ausgeschaltete Instanz ist
absichtlich unten. `fixed` sagt, dass ein Server angepinnt ist, die Rotation
also aus ist. `action_required` nennt, was der Nutzer tun muss, falls etwas:
`set_provider`, `login`, `second_factor`, eine eigene Aktion des Anbieters wie
`account_expired` oder `renew_key`. `uplink_wait` ist `{ reason, since }`,
solange die Instanz mangels Uplink geparkt ist
([Traffic-Routing](routing.de.md#der-weg-des-tunnels-selbst)). `routing.mode`
ist eines von `auto`, `steered`, `manual`, `none`.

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
ubus call burrow servers '{"provider":"proton","locations":["us"],"hop_mode":"standard","offset":0}'
```

## Programme

```sh
burrow-apply [instance]        # eine Instanz jetzt verbinden; gibt das Ergebnis aus, Exit 1 bei Misserfolg
burrow-rotate [instance]       # eine Instanz jetzt rotieren
burrow-cache-update [provider] # Serverliste eines Anbieters oder aller benutzten aktualisieren
burrow-uplink                  # ein Durchlauf über den Weg der Tunnel selbst; sagt je Instanz, was es tat
```

`instance` ist standardmäßig `main`. `burrow-apply` ist der Werker, den das
asynchrone Verbinden der Seite ausführt; `burrow-rotate` und
`burrow-cache-update` sind die Werker, die der Daemon startet. `burrow-uplink`
läuft durch den Hotplug-Hook bei jedem Interface-Ereignis und durch den Daemon
alle 30 Sekunden; von Hand gibt es ein JSON-Objekt aus,
`{ "<instance>": "up" | "brought up" | "waiting" | "leak" | … }`.

## Dienste und Logs

```sh
/etc/init.d/burrow status
/etc/init.d/burrow version        # die installierte Version
logread -e burrow
```

Ein von procd beaufsichtigter Daemon (`/usr/bin/burrow-service`) liest
`/etc/config/burrow` bei jedem 30-Sekunden-Takt neu ein und tut bei jedem Takt
Folgendes: Er lässt jeden benutzten Anbieter seine Sitzung pflegen
(Token-Auffrischung), aktualisiert die Serverliste jedes Anbieters, wenn seit
dem Laden der Liste auf dem Datenträger ihr Intervall abgelaufen ist (beim
Start nur eine Liste, die fehlt, nicht lesbar oder älter als das Intervall
ist), erneuert Schlüsselregistrierungen vor ihrem Ablauf, führt die
Rotationsuhr und den Watchdog und macht einen Durchlauf über den Weg der
Tunnel selbst. Eine Konfigurationsänderung startet ihn neu
(`procd_add_reload_trigger`); der Neustart lässt eine Liste, die jünger als das
Intervall ist, in Ruhe. Die Rotationsuhr und die Watchdog-Timer liegen in
`/tmp/burrow_rotate_state*.json`, sodass ein Neustart sie nicht zurücksetzt
und keine unbegründete Rotation auslöst.
