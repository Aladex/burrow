# Verwendung

[English](usage.md) · [Русский](usage.ru.md) · **Deutsch** · [← README](../README.de.md)

Öffne **VPN → burrow**. Die Seite hat zwei Reiter, **Instances** (Instanzen)
und **Providers** (Anbieter); die Adresse nennt den offenen (`#instances`,
`#providers`), und der Browser merkt ihn sich.

**Providers** listet die Anbieterkonten, die du hinzugefügt hast, eine Zeile
je Konto ([Proton VPN](#anmeldung-bei-proton-vpn),
[NordVPN](#anmeldung-bei-nordvpn), [Mullvad](#anmeldung-bei-mullvad),
[AdGuard VPN](#anmeldung-bei-adguard-vpn),
[WireGuard](#wireguard-konfigurationen)): den Namen des Kontos mit einer
Leuchte (und daneben den Dienst, wenn der Name ihn nicht nennt), seinen
Zustand in wenigen Worten (*signed in, session until …*, *not signed in*,
*2 files imported*), wie viele Instanzen es nutzen, und seine Knöpfe. Der
Pfeil vor dem Namen öffnet die Details des Kontos: was die Zeile nicht in
wenigen Worten sagen kann, den Tarif (bezahlte Zeit), die Instanzen,
**Rename** und **Remove** und die Einstellungen des Kontos. Zuerst kommen die
Konten, die Instanzen nutzen, dann die einsatzbereiten, dann die übrigen. Ein
Dienst kann hier mehrere Konten haben (etwa ein Arbeits- und ein
Familienkonto bei Proton); jedes meldet sich an, lädt seine Server und hält
seine Einstellungen für sich.

**+ Add account** unter den Zeilen fragt nach dem Anbieter und einem Namen für
das Konto (vorgeschlagen wird der Name des Dienstes, dann *Proton VPN 2* und
so weiter; bis zu 32 Zeichen, und zwei Konten teilen sich keinen Namen) und
öffnet gleich die Anmeldung. Bei WireGuard öffnet sich die Zeile des neuen
Kontos auf **Import**. Angeboten werden nur installierte Anbieter; weitere
sind Pakete (`burrow-<name>`), und ein installiertes erscheint im Dialog nach
dem Neuladen der Seite. Ein Router hält höchstens acht Konten.

![Ein Konto hinzufügen](screenshots/add-account.png)

![Zwei Proton-Konten](screenshots/proton-accounts.png)

![Der Reiter Providers](screenshots/providers.png)

**Instances** hat von oben nach unten:

- eine Warnzeile für jedes Konto, das eine Instanz nutzt und das dich braucht
  (nicht angemeldet, ein Code ist einzugeben, eine abgelaufene Sitzung, ein
  nicht beendetes Entfernen), mit einem Knopf zu seiner Zeile unter
  Providers;
- die **Statuskarte** der gewählten Instanz: was der Tunnel tut und welche
  Aktionen es darauf gibt;
- die Tabelle **VPN instances**: eine Zeile je Instanz, daneben **Add instance**;
- das Formular der gewählten Instanz: **Connection**, **Traffic routing**,
  **Automatic rotation** und **Advanced settings**.

**Save and reconnect** und **Discard changes** stehen unter **Instances** und
gehören zur gewählten Instanz. Die Einstellungen eines Kontos unter
**Providers** (Protons Client-Version) haben in den Details des Kontos ein
eigenes **Save settings of …** und **Discard**, sobald dort etwas geändert ist:
Sie speichern nur die Einstellungen dieses Kontos, prüfen nichts an einer
Instanz und verbinden nichts neu. Die Optionen eines Anbieters für eine einzelne
Instanz (der Mullvad-Port) stehen im Formular dieser Instanz, in einem Abschnitt
mit dem Namen des Anbieters.

Gespeichert wird das Formular nur mit **Save and reconnect** (Speichern und
neu verbinden): Es schreibt die Einstellungen, registriert den Schlüssel der
Instanz bei ihrem Anbieter, wenn sie noch keinen hat, und verbindet. Die erste
Verbindung wartet, bis der Tunnel wirklich funktioniert (ein
WireGuard-Handshake oder bei AdGuard VPN eine Probe durch den Tunnel), und
kann Dutzende Sekunden dauern. Die Seite folgt dem Verbinden und meldet sein
Ergebnis.

## Anmeldung

Eine frische Installation bringt keine Instanz und kein Konto mit. Füge
zuerst unter **Providers** das Konto hinzu, dann die Instanz mit **Add
instance** im Reiter Instances; der Dialog bietet das Konto an, schon gewählt,
wenn es das einzige ist. Bis dahin sagt der Reiter Instances, dass es noch
keine Instanz gibt, und verweist auf **Add instance**. Wähle danach unter
**Traffic routing**, was die Instanz trägt: Hake **Route all LAN traffic
through the VPN** an oder die Netze unter **Steered networks**. Eine neue
Instanz trägt nichts, bis du das tust, sodass eine erste Einrichtung das LAN
nicht versehentlich vom Internet trennen kann; bis dahin sagen Statuskarte und
Formular, dass kein Traffic durch sie geht, verbunden oder nicht, und
**Choose routing** auf der Karte führt zu diesen Einstellungen. Ein Konto,
dessen Liste oder Schlüssel eine Anmeldung braucht, zeigt in seiner Zeile
unter Providers **Sign in**, und der Reiter Instances sagt, wenn eine Instanz
darauf wartet. Fügst du eine Instanz auf einem Konto hinzu, bei dem du noch
nicht angemeldet bist, bietet die Seite die Anmeldung gleich an. Jede
Instanz eines Kontos benutzt dessen Sitzung.

### Anmeldung bei Proton VPN

![Der Anmeldedialog](screenshots/sign-in.png)

Drücke in der Zeile deines Proton-Kontos **Sign in**. Der Dialog fragt nach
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
drücke in der Zeile deines NordVPN-Kontos **Sign in** und füge es ein: 64
Hexadezimalzeichen; Leerraum rund um den eingefügten Text, Zeilenumbrüche
eingeschlossen, wird entfernt. Das
Token wird einmal bei NordVPN geprüft und dann in einer nur für root lesbaren
Datei behalten, denn jede neue Instanz und jede Schlüsselauffrischung braucht
es. Es läuft nach keinem Zeitplan ab; eines, das NordVPN nicht mehr annimmt,
wird vergessen, und die Zeile fragt erneut.

**Sign out** entfernt das Token nur von diesem Router. Bei NordVPN bleibt es
gültig, bis du es im Dashboard widerrufst.

### Anmeldung bei Mullvad

Drücke in der Zeile deines Mullvad-Kontos **Sign in** und gib die
16-stellige Kontonummer ein. Sie wird gegen ein Access-Token getauscht, und
beide bleiben nur für root lesbar. Die Details der Zeile zeigen, wie viel bezahlte Zeit das
Konto noch hat (**paid until …**), und listet die Geräte des Kontos: Ein Konto
hält fünf, jede Instanz belegt eines, und das Löschen einer Instanz entfernt
ihr Gerät. **Check again** fragt Mullvad nach der aktuellen Zeit; burrow tut das
von selbst alle paar Stunden.

### Anmeldung bei AdGuard VPN

AdGuard VPN meldet den Router mit einem Code an. **Sign in with AdGuard**
fordert bei AdGuard einen an; der Dialog zeigt den Code mit **Open the AdGuard
sign-in page**, wo du dich mit deinem AdGuard-Konto anmeldest und den Code
bestätigst. Dein AdGuard-Passwort gibst du nur auf der Seite von AdGuard ein,
und es erreicht den Router nie. Der Code gilt 30 Minuten, der Dialog zählt sie
herunter; ist er abgelaufen, beginnt **Get a new code** von vorn.

Du kannst den Dialog schließen: Der Router schließt die Anmeldung von selbst
ab, sobald der Code bestätigt ist, und die Zeile des Kontos sagt, dass eine
Anmeldung aussteht, mit **Show code**, das den Code wieder anzeigt, und
**Cancel sign-in**. Ist der Code bestätigt, zeigt die Zeile den Tarif (Premium
oder Free und wann die Lizenz endet), und die Liste der Standorte wird
geladen.

AdGuard gibt dem Router ein Access-Token ohne Refresh-Token, die Sitzung hält
also so lange, wie AdGuard sie gewährt, meist 30 Tage; die Zeile zeigt, bis
wann, und die Seite warnt drei Tage vorher. **Sign in again** ersetzt die
Sitzung vorher, während die Tunnel weiterlaufen. Ist sie abgelaufen, werden
laufende Tunnel nicht gestoppt: Sie behalten ihre Zugangsdaten, und burrow
erneuert diese mit dem VPN-Token des Kontos, solange AdGuard es akzeptiert.
Lehnt AdGuard es ab, zeigt das Konto *not signed in*, die Statuskarte fordert
zur Anmeldung auf, und die Netze der Instanzen bleiben gesperrt (sie fallen
nie auf das WAN zurück), bis du dich wieder anmeldest.

**Sign out** stoppt die Tunnel des Kontos und vergisst seine Token. Die
Instanzen bleiben eingeschaltet und ihre Netze gesperrt; meldest du dich
wieder an, verbinden sie sich von selbst. Um die Netze bis dahin wieder normal
zu routen, schalte die Instanz aus.

### WireGuard-Konfigurationen

`burrow-wireguard` hat keine Anmeldung: Ein WireGuard-Konto sind die Dateien,
die du hineinimportierst. **Import** in seiner Zeile öffnet die
Details, wo eine WireGuard-`.conf` gewählt oder eingefügt und importiert wird;
die Zeile sagt, wie viele Dateien importiert sind: jeder `[Peer]` der Datei wird ein
Server, die Adressen und der DNS der Datei werden die der Instanz, und die
importierten Server bilden die Liste, die die Standort- und Serverwahl zeigen.
Die Rotation wechselt dann zwischen den importierten Peers wie zwischen den
Servern eines Anbieters. Drei Dinge sind zu wissen:

- Der Import fragt nach dem Land des Servers: Eine `.conf` sagt nicht, wo der
  Server steht, die Standortwahl braucht es aber.
- Alle in ein Konto importierten Dateien müssen ein und denselben
  `[Interface]` haben: denselben `PrivateKey`, dieselben `Address`-Zeilen und
  denselben `DNS`. Eine Datei mit anderer Identität gehört in ein anderes
  WireGuard-Konto (**+ Add account**) mit eigenen Dateien und eigener
  Serverliste; in einem Konto wird sie abgelehnt, solange eine andere Datei
  importiert ist, also entferne diese zuerst. Die einzige importierte Datei darf unter ihrem
  eigenen Namen ersetzt werden, und in eine leere Liste darf importiert
  werden — beides nur, solange keine Instanz eine Registrierung der alten
  Identität hält. Das Entfernen der letzten Datei gibt die Identität nicht
  frei: Die Registrierung hält sie, und die Instanz behält ihren Schlüssel
  und ihre Adressen. Die Ablehnung nennt diese Instanzen: Drücke bei jeder
  **Delete** und richte sie neu ein —
  oder drücke **Replace the identity** in der Ablehnung und bestätige. Die
  Notiz wird dann vergessen, die Datei importiert, und die genannten
  Instanzen bekommen bei ihrer nächsten Schlüsselerneuerung (innerhalb eines
  Tages) den neuen Schlüssel, die Adressen und den DNS.
- Die importierten Server erreichen die Auswahlen erst nach einer
  Aktualisierung der Serverliste: Drücke **Update server list** unter Advanced
  settings, wie der Hinweis nach dem Import sagt.

## Instanzen

![Eine Instanz hinzufügen](screenshots/provider-choice.png)

Jede Instanz betreibt ihren eigenen Tunnel auf ihrem eigenen Interface
(`pv_<name>`): eine WireGuard-Schnittstelle mit eigenem Schlüssel und eigener
Registrierung bei ihrem Anbieter oder, bei AdGuard VPN, die TrustTunnel-Engine
auf einem eigenen TUN-Gerät; ihre eigenen Standorte und ihren eigenen
Zeitplan und, sofern sie Traffic steuert, ihre eigene Routing-Tabelle und
Firewall-Zone. Instanzen eines Kontos teilen dessen Sitzung und Serverliste;
Instanzen verschiedener Konten, eines Dienstes oder mehrerer, laufen
nebeneinander.

**Add instance** fragt nach einem Namen (1 bis 12 Buchstaben, Ziffern oder
Unterstriche) und dem Konto, jedes mit seinem Zustand (*Work (Proton VPN),
not signed in*). Solange kein Konto hinzugefügt ist, bietet der Dialog
stattdessen **Add account** an. Bei einem Konto, dessen Anbieter die Geräte
begrenzt (Mullvad: fünf), fragt der Dialog den Anbieter beim Wählen des Kontos,
wie viele belegt sind, und sagt es (*3 of 5 devices in use*); darin zählen
auch deine Telefone und andere Router. Ein Konto ohne freies Gerät wird
abgelehnt, bevor etwas angelegt wird, mit den Zahlen und **Devices of …**, das
die Zeile des Kontos mit seiner Geräteliste öffnet; Instanzen auf diesem
Router, die noch kein Gerät haben, zählen als je eines. Lässt sich der
Anbieter nicht fragen (offline, abgemeldet), entscheiden wie bisher die
Instanzen auf diesem Router. Die neue Instanz wird auf diesem Konto angelegt,
und **Save and reconnect** verbindet sie. Ein Klick auf eine
Zeile oder auf ihre Schaltfläche **Edit** wählt die Instanz, die Formular und
Statuskarte zeigen; die gewählte Zeile schreibt statt der Schaltfläche
**Editing**.

![Die Instanzen-Tabelle](screenshots/instances.png)

**Delete** in einer Zeile nimmt den Tunnel herunter, entfernt seine
Schlüsselregistrierung beim Anbieter und beseitigt Schnittstelle,
Firewall-Objekte und Einstellungen; Netze, die über ihn liefen, fallen auf
deine übrigen Routen zurück. Jede Instanz wird auf dieselbe Weise gelöscht,
auch die letzte; die Seite wählt dann die Zeile, die an die Stelle der
gelöschten getreten ist, oder sagt, dass keine Instanz mehr da ist.

Typischer Einsatz: eine Instanz für das LAN und eine zweite für ein
Gastnetzwerk oder ein Mediengerät, das in einem anderen Land oder über einen
anderen Anbieter austreten soll.

## Connection

![Die Verbindung einer NordVPN-Instanz](screenshots/nord-instance.png)

**Account** ist das Konto, mit dem sich die Instanz anmeldet und ihre Server
lädt. Ein anderes zu wählen zieht die Instanz dorthin um, nach einer Vorschau
dessen, was sich ändert: Ein festgelegter Server fällt weg (Server-IDs
gehören zur Liste eines Kontos), Standorte, die das neue Konto nicht anbietet,
fallen weg, und wo dem neuen Konto die Verbindungsart, IPv6 in dieser Art
oder das VPN-DNS fehlt, sagt der Dialog, was daraus wird, und **Change
account** stimmt dem zu. Der Schlüssel wird vom alten Konto genommen und beim
nächsten Verbinden beim neuen registriert; ließ sich das Gerät des alten
Kontos nicht entfernen, sagt die Seite das, denn es belegt weiter einen
Geräteplatz jenes Kontos. Bei einem Anbieter mit Gerätegrenze sagt die
Vorschau, wie viele Geräte des neuen Kontos belegt sind (in dem Moment beim
Anbieter erfragt), und ein Umzug auf ein Konto ohne freies Gerät wird mit den
Zahlen und **Devices of …** abgelehnt. Eine Instanz, die auf diesem Konto
schon ein Gerät hat, wird deswegen nie abgelehnt. Eine eingeschaltete Instanz
verbindet sofort neu; bis dahin hält ihr Kill Switch, sofern er an ist, ihre
Netze offline. Ein Wechsel, der auf halbem Weg stehen bleibt, sagt das auf der
Statuskarte, mit **Finish**. Ungespeicherte Änderungen im Formular verwirft
ein Kontowechsel.

**Zwischen WireGuard und AdGuard VPN.** Ein AdGuard-VPN-Tunnel läuft nur in
einer Form (siehe [Traffic-Routing](routing.de.md#adguard-vpn-der-prozesstunnel)),
deshalb ändert ein Umzug zwischen einem WireGuard-Konto und einem
AdGuard-VPN-Konto auch, was diese Form braucht, und die Vorschau nennt jede
Änderung:

- das VPN-DNS wird zu einem der Resolver von AdGuard (*AdGuard DNS, blocking
  ads and trackers*, mit seinen Adressen), wenn die Instanz eines hatte, das
  AdGuard nicht anbietet; *Off* bleibt aus, und burrow lässt das DNS der
  Netze dann in Ruhe, wie bei WireGuard; ein Umzug zurück zu WireGuard nennt
  den Resolver, der es dort wird; <!-- pending: dns-precedence -->
- der Kill Switch wird eingeschaltet und IPv6 blockiert, und beides wird
  gespeichert, sodass ein späterer Umzug zurück zu WireGuard den Schutz
  behält, mit dem der Tunnel lief;
- die Instanz bekommt eine eigene Routing-Tabelle, benannt nach ihrem
  Interface, wenn sie keine hatte.

Was der Wechsel nicht für dich entscheiden kann, lehnt er ab, bevor etwas
geschrieben wird, mit einer Zeile je Problem, die sagt, was wo zu ändern ist:
Routing des ganzen LANs (nimm unter **Traffic routing** den Haken heraus und
hake die Netze an, die der Tunnel tragen soll), kein Netz angehakt, eine
Routing-Tabelle, die eine der Kernel-eigenen oder die einer anderen Instanz
ist, **No Host Routes** auf dem Interface gesetzt (unter **Network →
Interfaces**) oder eigene Routen und Regeln darauf (unter **Network →
Routing**). Ändere das, speichere und wähle das Konto erneut.

![Das Konto einer Instanz wechseln](screenshots/change-account.png)

**Hop mode** ist eine der Verbindungsarten,
die der Anbieter anbietet: Standard, Secure Core (Eintritt über einen
Proton-eigenen Server in einem datenschutzfreundlichen Land) und
Tor bei Proton; Standard, Double VPN (das gewählte Land ist der Ausgang; jede
Serverzeile zeigt, wo eingetreten wird) und Onion over VPN bei NordVPN;
Standard und Multihop (ein Relay hinein, ein anderes hinaus) bei Mullvad.
Darunter zeigt eine Zeile den Weg: *Router → Entry → Exit → Internet* in einem
Modus, dessen Eintritt burrow wählt, sonst *Router → Server → Internet*. Ein
Moduswechsel behält die Servereinstellungen: Der Server eines Ein-Hop-Modus
wird zum Ausgang von Multihop und umgekehrt. Ein Standort oder festgelegter
Server, den der neue Modus nicht anbietet, bleibt markiert stehen, und Save
bittet um einen anderen.

AdGuard VPN hat eine Verbindungsart, und seine Standorte sind Städte: Jede ist
ein einzelnes Gateway, hinter dem AdGuard seine eigenen Server verteilt; die
Auswahl listet also Städte, keine Server, und ein bestimmter Server lässt sich
nicht wählen. Rotation und Watchdog wechseln die Instanz zwischen den Städten,
die du gewählt hast.

Der Rest des Abschnitts folgt dem Verkehr. Bei Mullvads Multihop, wo burrow das
Relay wählt, über das der Tunnel eintritt, hat er zwei Gruppen, **Entry** (wo
der Verkehr ins VPN eintritt) und **Exit** (wo er ins Internet austritt); in
jedem anderen Modus eine, **Server**, die der Ausgang ist. Jede Gruppe hat eine
**Selection**, darunter das Feld der gewählten Art, eine Zeile Hilfe (das **?**
daneben öffnet den Rest) und eine Zeile, welchen Server der Tunnel gerade
nutzt, oder *Not connected*.

**Entry** ist eine Wahl aus dreien:

- **Automatic (near this router)**, die Voreinstellung: ein Relay in der Stadt,
  die dem Router am nächsten liegt, oder in einer anderen, die höchstens
  500 km weiter vom Router entfernt ist als diese, sodass der Umweg ein paar
  Millisekunden kostet und keinen Kontinent.
  Wo der Router steht, entnimmt burrow seiner Zeitzone (**System → System →
  Timezone**) und fragt dafür keinen Dienst. Ein Router auf UTC hat keinen
  bekannten Ort; dann kann jedes Relay der Eintritt sein.
- **Chosen locations**: die Länder und Städte, die du darunter unter **Entry
  locations** auswählst.
- **Specific server**: ein Server, den du unter **Entry server** aus allen
  Servern wählst, die den Modus tragen; er ist der Eintritt jeder Verbindung.

Automatic und gewählte Standorte treten nie im Land des Ausgangs ein, solange ein
anderes Land bleibt, denn zwei Hops in einem Land unterliegen einer
Rechtsordnung. Enthalten die gewählten Standorte nur das Land des Ausgangs,
nimmt burrow es, und die Statuskarte sagt, dass beide Hops in einem Land
liegen. Rotation und Watchdog wählen jeden neuen Eintritt genauso.

Nur die gewählte Art gilt. Was du unter den anderen beiden gewählt hast,
bleibt erhalten und ist beim Zurückwechseln wieder da. Ein bestimmter
Eintrittsserver gilt auch im Land des Ausgangs, und die Zeile Entry der
Statuskarte sagt *pinned*. Anders als ein festgelegter Ausgangsserver schaltet
er Rotation und Watchdog nicht ab: Der Ausgang rotiert weiter, der Eintritt
bleibt. Verlässt er die Serverliste oder trägt er den Modus nicht mehr,
verbindet nichts, wie bei einem festgelegten Ausgangsserver, und die
Statuskarte sagt warum, bis du einen anderen oder eine andere Art wählst. Ein
gescheiterter Verbindungsaufbau kehrt nie zu einer früheren Verbindung zurück,
die anderswo oder gar nicht eintrat. Save lehnt einen bestimmten Server ab,
wenn keiner gewählt ist oder er der festgelegte Ausgangsserver ist. Ein Umzug
auf ein anderes Konto hebt die Festlegung auf, denn ein Server gehört zur
Liste eines Kontos; bleibt dem Eintritt danach nichts, worüber er eintreten
kann (der festgelegte Server oder alle gewählten Standorte fallen weg), geht er
auf Automatic zurück, und die Vorschau des Umzugs sagt das. Kann eine
Verbindung den eingestellten Eintritt gar nicht einrichten (der Anbieter lehnt
ab, bevor etwas geschrieben ist), bleibt die vorige Verbindung, wie sie war,
und die Statuskarte sagt, dass der eingestellte Eintritt noch nicht genutzt
wird. Reconnect wendet ihn an; die nächste Rotation ebenso, auf demselben
Austritt, wenn es der einzige ist.

**Exit** (in einem Ein-Hop-Modus **Server**) ist eine Wahl aus zweien:

- **Chosen locations**: Jede Verbindung und jede Rotation wählt einen Server aus
  den Ländern und Städten unter **Exit locations** (**Locations** in einem
  Ein-Hop-Modus).
- **Specific server**: Jede Verbindung nutzt den einen Server, den du unter
  **Exit server** (**Server**) wählst; solange das die Wahl ist, sind Rotation
  und Watchdog aus.

Nur die gewählte Art gilt: Die Standorte bleiben, solange ein Server
festgelegt ist, und die Festlegung bleibt, solange die Standorte gelten, sodass
beim Zurückwechseln alles da ist. Save lehnt einen bestimmten Server ab, wenn
keiner gewählt ist oder die Serverliste des Modus ihn nicht hat. Ein Umzug auf
ein anderes Konto hebt die Festlegung auf und stellt den Ausgang auf gewählte
Standorte zurück; die Vorschau sagt das.

**Exit locations** ist die Menge, innerhalb derer die Instanz verbindet und rotiert.
Ein Klick auf ein Land wählt es komplett aus, und **Show cities** rechts daneben
klappt die Städte dieses Landes direkt in der Liste auf (**Hide cities** klappt
sie wieder zu), sodass sich das Set auf einzelne Städte eingrenzen lässt, ohne
die Liste zu verlassen. Jede Zeile zeigt die Zahl der Server und ihre mittlere
Last im aktuellen Modus; zwei oder mehr Standorte werden darunter als *N
locations, about M servers* zusammengefasst. Protons Auswahl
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

Die Serverauswahl trägt den Titel ihrer Rolle (**Choose entry server**,
**Choose exit server**, **Choose server**). Sie zeigt Länder, darunter ihre
Städte, darunter die Server; jeder Zweig öffnet sich mit seinem Pfeil, und ein
Land mit einer Stadt zeigt seine Server direkt, numerisch sortiert, sodass
`NL#5` vor `NL#27` steht. Die Suche durchsucht den ganzen Katalog nach Land,
Stadt und Servername, mehrere Wörter auf einmal, und listet die gefundenen
Server mit Land und Stadt, einen exakten Namen zuerst, höchstens 50 auf einmal.
Eine Serverzeile zeigt ihre Last, wo der Anbieter sie liefert, die Markierungen
des Anbieters (Mullvads *Mullvad-owned*, mit dem Filter *Mullvad-owned only*)
und *● Connected now* an dem Server, den diese Rolle gerade nutzt. Die Wahl
einer Zeile markiert sie nur: **Use server** legt den Server fest, **Cancel**,
das Kreuz oder Escape lassen die Festlegung, wie sie war. Erneut geöffnet,
beginnt die Auswahl beim gewählten Server. Geschlossen zeigt sie Flagge, Land
und Stadt dieses Servers und seinen vollen Namen in einer eigenen Zeile.

![Server wählen](screenshots/server-picker.png)

Ein gespeicherter Standort, den die Serverliste nicht mehr kennt, wird
gestrichelt und mit *not in the server list* angezeigt: Er steht weiterhin im
gespeicherten Set und wird bei jedem Speichern zurückgeschrieben, wird also
gezeigt statt versteckt; **Remove** ist der Weg, ihn loszuwerden.

## Die Statuskarte

Die Statuskarte ist eine einzige Zeile, solange alles in Ordnung ist: der
Zustand, die Instanz (wenn es mehrere gibt), der Server und sein Standort, der
Endpoint. Darunter kommen die Fakten als beschriftete Paare: der Eintritt eines
Multihop-Tunnels (wo er liegt, und sein Server), Handshake-Alter (bei AdGuard
VPN: das Alter der letzten erfolgreichen Probe durch den Tunnel), IPv6,
Rotation, Schlüsselregistrierung (verbleibende Tage; AdGuard VPN hat keine),
externe IP und Tarif.
Liegt der Eintritt im Land des Ausgangs oder wurde er beliebig gewählt, weil
die Zeitzone des Routers keinen Ort nennt (etwa UTC), sagt das ein Satz unter
den Fakten. Die durch den Tunnel sichtbare externe IP ist die einzige Prüfung, die
belegt, dass der Traffic wirklich über das VPN hinausgeht, was ein Handshake
allein nicht tut.

Die Zustände:

- **Connected**: ein Handshake in den letzten 3 Minuten; bei AdGuard VPN hat
  eine Probe durch den Tunnel in den letzten 90 Sekunden geantwortet.
- **Degraded**: Die Schnittstelle ist oben, der letzte Handshake (die letzte
  Probe) aber älter.
- **Connecting**: Die Schnittstelle ist oben, ein Handshake fehlt noch; bei
  AdGuard VPN läuft die Engine, und noch keine Probe hat geantwortet.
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
solange ein Ausgangsserver angepinnt
ist, ausgegraut, solange kein Tunnel lebt) und **Disable**; für eine
ausgeschaltete Instanz ersetzt **Enable** diese drei. Ist die
Schlüsselregistrierung abgelaufen, heißt die Aktion **Renew key**: Sie
registriert denselben Schlüssel erneut beim Anbieter.

Ein Tunnel, der auf einen Uplink wartet, sagt das auf der Karte (kein Uplink
deckt die Adresse seines Servers ab), und kommt von selbst zurück, wenn einer
da ist.

Eine AdGuard-VPN-Instanz sagt auf der Karte außerdem, was ihre Netze schützt,
und, wenn ihre Engine nicht läuft, warum: ein Netz, das die Zulassung
abgelehnt hat, Netze, die noch nicht geschützt sind, ein Uplink, auf den
burrow die Engine nicht beschränken kann, das widersprechende Paket
`trusttunnel`, eine Pause der Engine nach wiederholten Fehlschlägen oder ein
Netzwerkgerät des Tunnels, das noch nicht da ist. Ein Netz, das die Instanz
übernommen hat, bleibt gesperrt, solange die Engine steht, und geht nie über
das WAN hinaus; die Karte sagt das. Ein Netz, das burrow abgelehnt hat, wird
gar nicht übernommen: Es bleibt auf seinem normalen Weg, über deinen
Provider, bis der Grund beseitigt ist, und die Karte nennt es und den Grund.
Trug die Instanz schon ein anderes Netz, ist dieses so lange gesperrt. burrow
versucht es von selbst erneut; nennt der Grund etwas, das zu ändern ist,
ändere es.

## Rotation und der Watchdog

![Automatische Rotation](screenshots/rotation.png)

**Automatic rotation** wechselt die Instanz auf einen anderen Server ihres
Sets, entweder alle N Minuten (**Every few hours**) oder zu einer festen
Tageszeit (**At a set time**, lokale Zeit des Routers). Die Karte zeigt die
**Next rotation**. Das Einschalten der Rotation startet die Uhr, statt sofort
zu rotieren. Ein Kandidat wird erst akzeptiert, wenn der Tunnel auf ihm
wirklich funktioniert (ein WireGuard-Handshake oder eine AdGuard-VPN-Probe
durch den Tunnel); andernfalls wird der vorherige Server wiederhergestellt.
Die Rotation wählt nie den Server, auf dem die Instanz bereits ist, und nur
innerhalb ihres Hop-Modus.

Der optionale **Auto-reconnect (watchdog)** unter Advanced settings holt einen
Tunnel zurück, der eine Minute lang *Connecting*, *Degraded* oder *Disconnected*
bleibt: Er rotiert auf einen anderen verifizierten Server und wartet zwischen
fehlgeschlagenen Versuchen länger (2 Minuten, verdoppelt bis 15). Bei
WireGuard erfolgt die Erkennung nur über den Handshake, ohne externe Probe;
bei AdGuard VPN über burrows Probe durch den Tunnel, und die Wiederherstellung
wechselt zu einer anderen der gewählten Städte. Er ist aus, solange ein
Ausgangsserver angepinnt ist. Eine AdGuard-VPN-Engine, die sich beendet oder
abstürzt, wird in jedem Fall wieder gestartet; der Watchdog entscheidet nur
über einen Wechsel des Standorts.

## Die Serverliste

Serverlisten werden auf dem Router zwischengespeichert: eine Liste je
Anbieter, geladen mit seinem angemeldeten Konto mit dem umfassendsten Tarif,
von der jedes Konto nur sieht, was sein Tarif enthält; WireGuard hat eine
Liste je Konto. Die Standortliste von AdGuard VPN wird nur bei angemeldeter
Sitzung geladen. Sie werden im Hintergrund alle paar Stunden aktualisiert
(**Server cache** unter Advanced settings), gezählt seit dem letzten Laden
der Liste; der Daemon startet bei jeder Konfigurationsänderung neu und
aktualisiert beim Start nur eine Liste, die fehlt, nicht lesbar oder älter
als dieses Intervall ist. Protons Liste wird nur bei angemeldeter Sitzung
geladen und erneut direkt nach einer Anmeldung. **Update server list** (in
der Zeile des Kontos oder unter Advanced settings) startet eine
Aktualisierung jetzt; es lädt immer nur eine Liste zugleich, und eine
Aktualisierung, die auf eine andere wartet, sagt das. Eine fehlgeschlagene
Aktualisierung behält die vorherige Liste, die nach einem Tag als *stale*
markiert wird.

## Abmelden

**Sign out** in der Zeile eines Kontos fragt zuerst nach und nennt die
Instanzen, die es anhält; dann schaltet es jede Instanz dieses Kontos aus und
vergisst Sitzung oder Token. Das Konto selbst bleibt, mit Namen und
Einstellungen, sodass eine erneute Anmeldung ein Schritt ist. Die Schlüssel
der Instanzen bleiben registriert: Nach einer erneuten Anmeldung drücke auf
jeder Instanz **Enable**; ihre Registrierung bleibt erhalten. Ein
AdGuard-VPN-Konto ist die Ausnahme: Seine Instanzen werden angehalten, bleiben
aber eingeschaltet, ihre Netze also gesperrt, statt wieder normal geroutet zu
werden, und nach einer erneuten Anmeldung verbinden sie sich von selbst;
schalte eine aus, um ihren Netzen bis dahin das WAN zu geben. Instanzen
anderer Konten, auch desselben Dienstes, werden nicht berührt. Das Nord-Token und die Mullvad-Kontonummer
verschwinden nur vom Router; was beim Anbieter bleibt, sagen die Hinweise in
den Details ihrer Zeilen.

## Ein Konto umbenennen und entfernen

**Rename** in den Details des Kontos ändert nur seinen Namen.

**Remove** fragt zuerst nach, meldet dann ab und löscht alles, was burrow für
das Konto auf dem Router hält: seine Einstellungen, seine Sitzung und bei
WireGuard die importierten Dateien. Das lässt sich nicht rückgängig machen.
Ließ sich die Sitzung beim Dienst nicht beenden, sagt die Seite das nach dem
Entfernen.
Ein Konto, das noch Instanzen nutzen, wird nicht entfernt: Der Dialog nennt
sie, jede mit einem Knopf zu ihrem Formular, wo sie ein anderes Konto bekommt
oder gelöscht wird. Bleibt ein Entfernen auf halbem Weg stehen (etwa weil die
Serverliste des Kontos gerade aktualisiert wurde), ist das Konto nicht mehr
nutzbar und seine Zeile bietet **Retry removal**, das das Entfernen
abschließt. Ein Konto, dessen Anbieterpaket entfernt wurde, zeigt *provider
not installed* und **Remove**; mit dem Paket kommt es zurück.
