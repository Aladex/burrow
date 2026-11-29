# Verwendung

[English](usage.md) · [Русский](usage.ru.md) · **Deutsch** · [← README](../README.de.md)

Öffne **VPN → burrow**. Die Seite hat zwei Reiter, **Instances** (Instanzen)
und **Providers** (Anbieter); die Adresse nennt den offenen (`#instances`,
`#providers`), und der Browser merkt ihn sich.

**Providers** hat eine Zeile je installiertem Anbieter
([Proton VPN](#anmeldung-bei-proton-vpn), [NordVPN](#anmeldung-bei-nordvpn),
[Mullvad](#anmeldung-bei-mullvad), [WireGuard](#wireguard-konfigurationen)):
seinen Namen mit einer Leuchte, seinen Zustand in wenigen Worten (*signed in,
session until …*, *not signed in*, *2 files imported*), wie viele Instanzen ihn
nutzen, und seine Knöpfe. Der Pfeil vor dem Namen öffnet die Details des
Anbieters: was die Zeile nicht in wenigen Worten sagen kann, das Konto (Tarif,
bezahlte Zeit), die Instanzen und die Einstellungen des Anbieters. Zuerst
kommen die Anbieter, die Instanzen nutzen, dann die einsatzbereiten, dann die
übrigen. Weitere Anbieter sind Pakete (`burrow-<name>`); ein installiertes
erscheint hier nach dem Neuladen der Seite.

![Der Reiter Providers](screenshots/providers.png)

**Instances** hat von oben nach unten:

- eine Warnzeile für jeden Anbieter, den eine Instanz nutzt und der dich
  braucht (nicht angemeldet, ein Code ist einzugeben, eine abgelaufene
  Sitzung), mit einem Knopf zu seiner Zeile unter Providers;
- die **Statuskarte** der gewählten Instanz: was der Tunnel tut und welche
  Aktionen es darauf gibt;
- die Tabelle **VPN instances**: eine Zeile je Instanz, daneben **Add instance**;
- das Formular der gewählten Instanz: **Connection**, **Traffic routing**,
  **Automatic rotation** und **Advanced settings**.

**Save and reconnect** und **Discard changes** stehen unter **Instances** und
gehören zur gewählten Instanz. Die Einstellungen eines Anbieters unter
**Providers** (Protons Client-Version) haben in den Details des Anbieters ein
eigenes **Save settings of …** und **Discard**, sobald dort etwas geändert ist:
Sie speichern nur die Einstellungen dieses Anbieters, prüfen nichts an einer
Instanz und verbinden nichts neu. Die Optionen eines Anbieters für eine einzelne
Instanz (der Mullvad-Port) stehen im Formular dieser Instanz, in einem Abschnitt
mit dem Namen des Anbieters.

Gespeichert wird das Formular nur mit **Save and reconnect** (Speichern und neu
verbinden): Es schreibt die Einstellungen, registriert den Schlüssel der
Instanz bei ihrem Anbieter, wenn sie noch keinen hat, und verbindet. Die erste
Verbindung prüft einen echten WireGuard-Handshake und kann Dutzende Sekunden
dauern. Die Seite folgt dem Verbinden und meldet sein Ergebnis.

## Anmeldung

Eine frische Installation bringt eine Instanz mit, `main`, ohne Anbieter. Wähle
den Anbieter zuerst im Formular; ist genau ein Anbieterpaket installiert, ist
er schon gewählt. Ein Anbieter, dessen Liste oder Schlüssel ein Konto braucht,
zeigt in seiner Zeile unter Providers **Sign in**, und der Reiter Instances
sagt, dass die Instanz darauf wartet. Fügst du eine Instanz für einen Anbieter
hinzu, bei dem du noch nicht angemeldet bist, bietet die Seite die Anmeldung
gleich an. Die Anmeldung gilt je Anbieter, nicht je Instanz: jede Instanz
eines Anbieters benutzt das eine Konto.

### Anmeldung bei Proton VPN

![Der Anmeldedialog](screenshots/sign-in.png)

Drücke in der Zeile **Proton VPN** **Sign in**. Der Dialog fragt nach
deinem Proton-Benutzernamen und Passwort; das Passwort wird direkt im Browser in
einen SRP-Beweis verwandelt und erreicht den Router nie. Hat das Konto eine
Zwei-Faktor-Authentifizierung, verlangt ein zweiter Schritt den Code aus deinem
Authenticator; ein falscher Code lässt sich erneut eingeben, ohne den
Passwort-Schritt zu wiederholen.

Die Serverliste wird direkt nach einer erfolgreichen Anmeldung heruntergeladen.
Sie ist groß (Proton veröffentlicht Zehntausende Server), deshalb dauert die
erste Aktualisierung einige Sekunden; die Seite sagt **Downloading the server
list of Proton VPN…**, bis sie fertig ist.

Die Zeile zeigt die Sitzung und das Datum, bis zu dem sie läuft. Der Daemon
hält Proton-Sitzungen von sich aus am Leben und verlängert sie; endet sie doch,
bittet die Zeile um eine neue Anmeldung. Die Aufklappzeile **Client version**
in den Details der Zeile nennt die gültige Proton-Client-Version; lass sie auf
**Built into the package**, außer Proton lehnt Anmeldungen mit Code 5003 ab
([Konfiguration](configuration.de.md#optionen-der-anbieter)).

### Anmeldung bei NordVPN

Erstelle ein Access-Token in deinem Nord-Account-Dashboard unter *Manual
configuration* → **Generate new token** (ein nicht ablaufendes ist in Ordnung),
drücke in der Zeile **NordVPN** **Sign in** und füge es ein: 64
Hexadezimalzeichen; Leerraum rund um den eingefügten Text, Zeilenumbrüche
eingeschlossen, wird entfernt. Das
Token wird einmal bei NordVPN geprüft und dann in einer nur für root lesbaren
Datei behalten, denn jede neue Instanz und jede Schlüsselauffrischung braucht
es. Es läuft nach keinem Zeitplan ab; eines, das NordVPN nicht mehr annimmt,
wird vergessen, und die Zeile fragt erneut.

**Sign out** entfernt das Token nur von diesem Router. Bei NordVPN bleibt es
gültig, bis du es im Dashboard widerrufst.

### Anmeldung bei Mullvad

Drücke in der Zeile **Mullvad VPN** **Sign in** und gib die
16-stellige Kontonummer ein. Sie wird gegen ein Access-Token getauscht, und
beide bleiben nur für root lesbar. Die Details der Zeile zeigen, wie viel bezahlte Zeit das
Konto noch hat (**paid until …**), und listet die Geräte des Kontos: Ein Konto
hält fünf, jede Instanz belegt eines, und das Löschen einer Instanz entfernt
ihr Gerät. **Check again** fragt Mullvad nach der aktuellen Zeit; burrow tut das
von selbst alle paar Stunden.

### WireGuard-Konfigurationen

`burrow-wireguard` hat kein Konto. **Import** in seiner Zeile öffnet die
Details, wo eine WireGuard-`.conf` gewählt oder eingefügt und importiert wird;
die Zeile sagt, wie viele Dateien importiert sind: jeder `[Peer]` der Datei wird ein
Server, die Adressen und der DNS der Datei werden die der Instanz, und die
importierten Server bilden die Liste, die die Standort- und Serverwahl zeigen.
Die Rotation wechselt dann zwischen den importierten Peers wie zwischen den
Servern eines Anbieters. Drei Dinge sind zu wissen:

- Der Import fragt nach dem Land des Servers: Eine `.conf` sagt nicht, wo der
  Server steht, die Standortwahl braucht es aber.
- Alle importierten Dateien müssen ein und denselben `[Interface]` haben:
  denselben `PrivateKey`, dieselben `Address`-Zeilen und denselben `DNS`. Zwei
  Identitäten werden nie nebeneinander gehalten: Eine Datei mit anderer
  Identität wird abgelehnt, solange eine andere Datei importiert ist;
  entferne diese zuerst. Die einzige importierte Datei darf unter ihrem
  eigenen Namen ersetzt werden, und in eine leere Liste darf importiert
  werden — beides nur, solange keine Instanz eine Registrierung der alten
  Identität hält. Das Entfernen der letzten Datei gibt die Identität nicht
  frei: Die Registrierung hält sie, und die Instanz behält ihren Schlüssel
  und ihre Adressen. Die Ablehnung nennt diese Instanzen: Drücke bei jeder
  **Reset settings** (bei `main`) oder **Delete** und richte sie neu ein —
  oder drücke **Replace the identity** in der Ablehnung und bestätige. Die
  Notiz wird dann vergessen, die Datei importiert, und die genannten
  Instanzen bekommen bei ihrer nächsten Schlüsselerneuerung (innerhalb eines
  Tages) den neuen Schlüssel, die Adressen und den DNS.
- Die importierten Server erreichen die Auswahlen erst nach einer
  Aktualisierung der Serverliste: Drücke **Update server list** unter Advanced
  settings, wie der Hinweis nach dem Import sagt.

## Instanzen

![Eine Instanz hinzufügen](screenshots/provider-choice.png)

Jede Instanz betreibt ihre eigene WireGuard-Schnittstelle (`burrow` für `main`,
`pv_<name>` für die übrigen), ihren eigenen Schlüssel und ihre eigene
Registrierung bei ihrem Anbieter, ihre eigenen Standorte und ihren eigenen
Zeitplan und, sofern sie Traffic steuert, ihre eigene Routing-Tabelle und
Firewall-Zone. Instanzen eines Anbieters teilen dessen Konto und Serverliste;
Instanzen verschiedener Anbieter laufen nebeneinander.

**Add instance** fragt nach einem Namen (1 bis 12 Buchstaben, Ziffern oder
Unterstriche) und dem Anbieter; der Anbieter lässt sich nicht mehr wechseln,
sobald die Instanz verbunden hat. Die neue Instanz wird mit dem gewählten
Anbieter angelegt, und **Save and reconnect** verbindet sie. Ein Klick auf eine
Zeile oder auf ihre Schaltfläche **Edit** wählt die Instanz, die Formular und
Statuskarte zeigen; die gewählte Zeile schreibt statt der Schaltfläche
**Editing**.

![Die Instanzen-Tabelle](screenshots/instances.png)

**Delete** in einer Zeile nimmt den Tunnel herunter, entfernt seine
Schlüsselregistrierung beim Anbieter und beseitigt Schnittstelle,
Firewall-Objekte und Einstellungen; Netze, die über ihn liefen, fallen auf
deine übrigen Routen zurück. Bei `main` heißt die Schaltfläche **Reset
settings**: Der Abschnitt bleibt, weil er die gemeinsamen Cache-Einstellungen
verankert, und jede Option kehrt zu ihrem Standard zurück.

Typischer Einsatz: `main` für das LAN und eine zweite Instanz für ein
Gastnetzwerk oder ein Mediengerät, das in einem anderen Land oder über einen
anderen Anbieter austreten soll.

## Connection

![Die Verbindung einer NordVPN-Instanz](screenshots/nord-instance.png)

**Provider** ist nach der Wahl fest. **Hop mode** ist eine der Verbindungsarten,
die der Anbieter anbietet: Standard, Secure Core (Eintritt über einen
Proton-eigenen Server in einem datenschutzfreundlichen Land) und
Tor bei Proton; Standard, Double VPN (das gewählte Land ist der Ausgang; jede
Serverzeile zeigt, wo eingetreten wird) und Onion over VPN bei NordVPN;
Standard und Multihop (ein Relay hinein, ein anderes hinaus) bei Mullvad, wo
**Entry locations** sagt, wo der Tunnel eintreten darf. Die Modi sind
eigenständige Flotten und keine Filter über einer gemeinsamen Liste, deshalb
beginnt ein Moduswechsel mit leerem Standort-Set: wähle für den neuen Modus neu
aus.

**Locations** ist die Menge, innerhalb derer die Instanz verbindet und rotiert.
Ein Klick auf ein Land wählt es komplett aus, und **Show cities** rechts daneben
klappt die Städte dieses Landes direkt in der Liste auf (**Hide cities** klappt
sie wieder zu), sodass sich das Set auf einzelne Städte eingrenzen lässt, ohne
die Liste zu verlassen. Jede Zeile zeigt die Zahl der Server und ihre mittlere
Last im aktuellen Modus. Protons Auswahl
hat außerdem eine Checkbox je Merkmal (P2P, Streaming, Free); Mullvads eine für
die Markierung *Mullvad-owned*.

![Standorte wählen](screenshots/location-picker.png)

Leitet der Anbieter IPv6 nur auf einem Teil seiner Server weiter (Proton), liegt
im Kopf der Auswahl neben dem Filterfeld der Schalter **IPv6 only** (Nur IPv6):
Ist er aktiv, bleiben Länder und Städte ohne Server, die IPv6 weiterleiten,
außen vor, und eine
Zeile unter der Liste sagt, wie viele ausgeblendet wurden, getrennt für Länder
und Städte. Es ist ein reiner Ansichtsfilter; was die Instanz speichert und
wohin sie sich verbindet, bleibt die Option **Only use servers that forward
IPv6** im Traffic-Routing. In einem Modus, der nie IPv6 trägt (Secure Core,
Tor), ist der Schalter nicht verfügbar.

![Der Filter „IPv6 only“](screenshots/location-filter.png)

Lass **Server** auf **Automatic server**, damit die erste Verbindung und jede
Rotation aus dem Set wählen. Die Wahl eines Servers pinnt ihn fest: Rotation und
Watchdog sind für diese Instanz aus, bis **Clear** neben dem angepinnten Server
(Titel der Schaltfläche: *Back to automatic*). Die Serverliste
ist nach Last sortiert, ganz oben die Schaltfläche **Lowest load** (geringste
Last) mit einem Klick; bei gleicher Last wird nach Namen sortiert, numerisch,
sodass `NL#5` vor `NL#27` steht.

![Server wählen](screenshots/server-picker.png)

Ein gespeicherter Standort, den die Serverliste nicht mehr kennt, wird
gestrichelt und mit *not in the server list* angezeigt: Er steht weiterhin im
gespeicherten Set und wird bei jedem Speichern zurückgeschrieben, wird also
gezeigt statt versteckt; **Remove** ist der Weg, ihn loszuwerden.

## Die Statuskarte

Die Statuskarte ist eine einzige Zeile, solange alles in Ordnung ist: der
Zustand, die Instanz (wenn es mehrere gibt), der Server und sein Standort, der
Endpoint. Darunter kommen die Fakten als beschriftete Paare: Handshake-Alter,
IPv6, Rotation, Schlüsselregistrierung (verbleibende Tage), externe IP und
Tarif. Die durch den Tunnel sichtbare externe IP ist die einzige Prüfung, die
belegt, dass der Traffic wirklich über das VPN hinausgeht, was ein Handshake
allein nicht tut.

Die Zustände:

- **Connected**: ein Handshake in den letzten 3 Minuten.
- **Degraded**: Die Schnittstelle ist oben, der letzte Handshake aber älter.
- **Connecting**: Die Schnittstelle ist oben, ein Handshake fehlt noch.
- **Disconnected**: Die Schnittstelle ist unten. Der Tunnel wurde abgebaut
  (fehlgeschlagene Verbindung, ein Leak, den der Daemon stoppte)
  oder er wartet auf einen Uplink.
- **Disabled**: Die Instanz ist ausgeschaltet; ihre Netze sind wieder auf
  normalem Routing, IPv6 eingeschlossen.
- **Not configured**: Noch kein Schlüssel; die nächste Verbindung registriert
  einen.

**Refresh status** ist die eine Schaltfläche, die es immer gibt; ohne
Schlüssel ist sie die einzige. Sobald die Instanz eingerichtet und
eingeschaltet ist, kommt **Reconnect** dazu, mit **Rotate now** (entfällt,
solange ein Server angepinnt
ist, ausgegraut, solange kein Tunnel lebt) und **Disable**; für eine
ausgeschaltete Instanz ersetzt **Enable** diese drei. Ist die
Schlüsselregistrierung abgelaufen, heißt die Aktion **Renew key**: Sie
registriert denselben Schlüssel erneut beim Anbieter.

Ein Tunnel, der auf einen Uplink wartet, sagt das auf der Karte (kein Uplink
deckt die Adresse seines Servers ab), und kommt von selbst zurück, wenn einer
da ist.

## Rotation und der Watchdog

![Automatische Rotation](screenshots/rotation.png)

**Automatic rotation** wechselt die Instanz auf einen anderen Server ihres
Sets, entweder alle N Minuten (**Every few hours**) oder zu einer festen
Tageszeit (**At a set time**, lokale Zeit des Routers). Die Karte zeigt die
**Next rotation**. Das Einschalten der Rotation startet die Uhr, statt sofort zu
rotieren. Ein Kandidat wird erst akzeptiert, wenn ein echter WireGuard-Handshake
zustande kommt; wenn keiner zustande kommt, wird der vorherige Peer
wiederhergestellt. Die Rotation wählt nie den Server, auf dem die Instanz
bereits ist, und nur innerhalb ihres Hop-Modus.

Der optionale **Auto-reconnect (watchdog)** unter Advanced settings holt einen
Tunnel zurück, der eine Minute lang *Connecting*, *Degraded* oder *Disconnected*
bleibt: Er rotiert auf einen anderen verifizierten Server und wartet zwischen
fehlgeschlagenen Versuchen länger (2 Minuten, verdoppelt bis 15). Die Erkennung
erfolgt nur über den Handshake, ohne externe Probe, und ist aus, solange ein
Server angepinnt ist.

## Die Serverliste

Die Liste jedes Anbieters wird auf dem Router zwischengespeichert, eine Datei
je Anbieter, und im Hintergrund alle paar Stunden aktualisiert (**Server
cache** unter Advanced settings), gezählt seit dem letzten Laden der Liste; der
Daemon startet bei jeder Konfigurationsänderung neu und aktualisiert beim Start
nur eine Liste, die fehlt, nicht lesbar oder älter als dieses Intervall ist.
Protons Liste wird nur bei angemeldeter Sitzung geladen und erneut direkt nach
einer Anmeldung. **Update server list** — in der Zeile des Anbieters oder unter
Advanced settings — startet eine Aktualisierung jetzt. Eine fehlgeschlagene
Aktualisierung behält die vorherige Liste, die nach einem Tag als *stale*
markiert wird.

## Abmelden

**Sign out** in der Zeile eines Anbieters fragt zuerst nach und nennt die
Instanzen, die es anhält; dann schaltet es jede Instanz dieses Anbieters aus
und vergisst Sitzung oder Token. Ihre Schlüssel bleiben registriert:
Nach einer erneuten Anmeldung drücke auf jeder Instanz **Enable**; ihre
Registrierung bleibt erhalten. Instanzen
anderer Anbieter werden nicht berührt. Das Nord-Token und die Mullvad-Kontonummer
verschwinden nur vom Router; was beim Anbieter bleibt, sagen die Hinweise in
den Details ihrer Zeilen.
