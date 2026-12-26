# Verwendung

[English](usage.md) · [Русский](usage.ru.md) · **Deutsch** · [← README](../README.de.md)

Öffne **VPN → burrow**. Die Seite hat zwei Reiter, **Instances** (Instanzen)
und **Providers** (Anbieter); die Adresse nennt den offenen (`#instances`,
`#providers`), und der Browser merkt ihn sich.

**Providers** listet die Anbieterkonten, die du hinzugefügt hast, eine Zeile
je Konto ([Proton VPN](#anmeldung-bei-proton-vpn),
[NordVPN](#anmeldung-bei-nordvpn), [Mullvad](#anmeldung-bei-mullvad),
[AirVPN](#anmeldung-bei-airvpn),
[AdGuard VPN](#anmeldung-bei-adguard-vpn),
[WireGuard](#wireguard-konfigurationen)): den Namen des Kontos mit einer
Leuchte (und daneben den Dienst, wenn der Name ihn nicht nennt), seinen
Zustand in wenigen Worten (*signed in, session until …*, *not signed in*,
*2 files imported*), wie viele Instanzen es nutzen, und seine Knöpfe. Ein
Datum in einem anderen als dem laufenden Jahr steht mit seinem Jahr da. Der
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
Instanz (der Mullvad-Port, das AirVPN-Gerät) stehen im Formular dieser Instanz,
in einem Abschnitt mit dem Namen des Anbieters.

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

### Anmeldung bei AirVPN

Erstelle einen API-Schlüssel auf der API-Seite der Client Area von AirVPN;
der Anmeldedialog verlinkt sie (**Open the API page of the AirVPN Client
Area**). Drücke in der Zeile deines AirVPN-Kontos **Sign in** und füge den
Schlüssel in **API key** ein: 16 bis 128 Buchstaben oder Ziffern, Leerraum
drumherum wird entfernt. Einen Schlüssel anderer Form lehnt schon der
Browser ab, bevor etwas gesendet wird. Der Router prüft den Schlüssel
einmal, indem er das Konto bei AirVPN liest, und behält ihn in einer nur für
root lesbaren Datei; das Feld wird geleert, sobald der Router geantwortet
hat.

Die Details der Zeile zeigen den Tarif, bis wann er bezahlt ist und wie
viele der fünf Verbindungen des Kontos belegt sind (*Premium, until …, 1 of
5 connections in use*). burrow liest das Konto alle sechs Stunden neu. Ist
der Tarif abgelaufen, sagt die Zeile *the AirVPN plan has expired*, und die
Tunnel können sich nicht verbinden; hast du ihn verlängert, fragt **Check
again** AirVPN sofort. Einen Schlüssel, den AirVPN nicht mehr annimmt,
vergisst burrow, und die Zeile bittet um eine neue Anmeldung. Meldet AirVPN,
dass Anfragen zu schnell kommen, schickt burrow ihm eine Weile nichts mehr:
so viele Sekunden, wie das `Retry-After` von AirVPN verlangt, wenn es eine
ganze Zahl von 1 bis 3600 ist, sonst zehn Minuten (kein Wert, eine größere
Zahl oder ein Datum). Eine laufende Wartezeit wird nie verkürzt. Die Seite
sagt, wann du es wieder versuchen kannst; sie kann dabei die Angabe von
AirVPN selbst zeigen, die von der Wartezeit von burrow abweichen kann.

**Sign out** entfernt den API-Schlüssel von diesem Router und stoppt die
Tunnel des Kontos. AirVPN wird dabei nichts gefragt: Der Schlüssel bleibt
gültig, und die Geräte bleiben in deinem Konto.

### AirVPN-Geräte

Eine AirVPN-Instanz verbindet sich als ein Gerät des Kontos. Schlüssel und
Adressen jedes Geräts erzeugt AirVPN; burrow nutzt das Gerät, das du für
eine Instanz wählst, und ein Gerät kann immer nur von einer Instanz
zugleich genutzt werden. **Devices on the account** in den Details der Kontozeile listet sie.
Die Liste fragt AirVPN, wenn du sie öffnest, und noch einmal mit
**Reload**. Jedes Gerät steht dort mit seinem Namen und dem, was es gerade
tut: *ready, not used by any instance on this router*, *ready, used by
instance …*, *AirVPN is creating it* oder wird entfernt (unten). Zwei Geräte
mit demselben Namen lassen sich erst nutzen, wenn eines umbenannt ist, und
die Liste sagt das. burrow kennt nur die Instanzen dieses Routers: Ein
Gerät, mit dem sich ein Telefon oder ein anderer Router verbindet, steht als
unbenutzt da. Wähle eines, das nichts anderes nutzt, oder lege für den
Router ein eigenes an.

- **Add a device** legt sofort ein Gerät im Konto an und nennt es `burrow-`
  mit sechs Hexadezimalziffern (nimmt AirVPN den Namen nicht an, bittet die
  Seite darum, das Gerät umzubenennen, bevor eine Instanz es nutzt). AirVPN
  braucht einen Moment, bis es bereit ist; bis dahin wird die Liste alle 10
  Sekunden neu gelesen, höchstens 3 Minuten lang. Das Lesen hört früher auf,
  wenn AirVPN Anfragen begrenzt, wenn ein Lesen fehlschlägt und wenn die
  Seite nicht mehr zu sehen ist; **Reload** sieht erneut nach. Die Zeile
  neben der Schaltfläche zählt die Geräte (*3 of 10 devices on the
  account.*). Ein Konto hält höchstens zehn Geräte, das Maximum von AirVPN:
  Hat es zehn, ist **Add a device** deaktiviert.
- **Rename device** gibt einem Gerät einen Namen aus 1 bis 64 druckbaren
  ASCII-Zeichen in einer Zeile, den kein anderes Gerät des Kontos hat:
  lateinische Buchstaben ohne Akzent, Ziffern, Leerzeichen und die üblichen
  Satzzeichen, aber nicht nur Leerzeichen. Umlaute, ß, Kyrillisch und andere
  nichtlateinische Zeichen werden abgelehnt. Ein Gerät, das noch angelegt wird, lässt sich nicht
  umbenennen. Namen, die mit `burrow-removing-` beginnen, sind Geräten
  vorbehalten, die gerade entfernt werden.
- **Remove device** gibt es für ein bereites Gerät, das keine Instanz
  dieses Routers nutzt, und fragt zuerst nach. Dann gibt burrow dem Gerät
  einen Namen, der es als zu entfernen markiert, `burrow-removing-` und den
  Anfang seiner ID, und bittet AirVPN, sobald die Liste diesen Namen zeigt,
  es zu löschen. Das Entfernen lässt sich nicht rückgängig machen: Alles,
  was das Gerät sonst nutzt, ein Telefon oder ein anderer Router, verbindet
  sich nicht mehr. Solange eine Instanz angewendet wird, lehnt der Router das
  Entfernen ab (*an apply is running*); versuche es einen Moment später.

Ein Gerät, dessen Name es als zu entfernen markiert, nutzt keine Instanz.
Solange die Löschung nicht gesendet ist (die Markierung steht, aber AirVPN
hat die Löschung abgelehnt, oder sie wurde nie angefragt), sagt seine Zeile
*Removal not sent yet* und bietet **Restore** und noch einmal **Remove
device**. **Restore** macht das Gerät wieder nutzbar und gibt ihm seinen
früheren Namen zurück; lässt sich dieser nicht mehr verwenden (ein anderes
Gerät trägt ihn jetzt, oder er wurde nicht behalten), bekommt das Gerät
stattdessen einen neuen `burrow-`-Namen. Ist die Löschung gesendet, auch
wenn die Antwort von AirVPN darauf nicht zurückkam, steht dort *AirVPN is
removing it*, ohne Aktion; steht das Gerät am nächsten
Tag noch in der Liste, entferne es in der Client Area. Worauf Restore sich
stützt, kennt nur dieser Router, und es geht verloren, wenn sich das Konto
abmeldet: Eine Löschung, die anderswo angefragt wurde, in der Client Area
oder von burrow auf einem anderen Router, ist hier nicht zu sehen.

burrow entfernt ein Gerät nur, wenn du es verlangst. Das Löschen einer Instanz, ihr
Verschieben in ein anderes Konto, das Löschen ihrer Zugangsdaten oder das
Abmelden lassen ihr Gerät im AirVPN-Konto, außer du hakst das Kästchen an,
das der Dialog zum Löschen oder Verschieben anbietet
([unten](#das-gerät-einer-airvpn-instanz)).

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
deine übrigen Routen zurück. Bei einer AirVPN-Instanz gilt das für die
Registrierung nicht: AirVPN wird zu ihrem Gerät nichts gefragt, außer du
hakst das Kästchen im Dialog an ([unten](#das-gerät-einer-airvpn-instanz)).
Jede Instanz wird auf dieselbe Weise gelöscht, auch die letzte; die Seite wählt dann die Zeile, die an die Stelle der
gelöschten getreten ist, oder sagt, dass keine Instanz mehr da ist.

Typischer Einsatz: eine Instanz für das LAN und eine zweite für ein
Gastnetzwerk oder ein Mediengerät, das in einem anderen Land oder über einen
anderen Anbieter austreten soll.

### Das Gerät einer AirVPN-Instanz

Der Abschnitt **AirVPN** im Formular einer AirVPN-Instanz enthält ihr Gerät,
den Eintritt und den Port. Jede Instanz braucht ein eigenes Gerät, denn
das Gerät hält ihren WireGuard-Schlüssel. **AirVPN device** listet die
Geräte des Kontos. Wählbar ist ein bereites Gerät, dessen Name kein anderes
Gerät trägt; die übrigen stehen ausgegraut da, mit dem Grund: *used by
instance …*, *being created*, *being removed*, *rename it first*. Eine
Instanz ohne Gerät bekommt gleich das erste, das sie nehmen kann; du
speicherst es mit dem Formular oder änderst es vorher. Ist keines frei,
sagt das Formular das neben der Schaltfläche darunter. Ohne gewähltes Gerät
lehnt Save das Formular ab. **Create a new device for this instance** legt
sofort ein Gerät im Konto an und benennt es nach der Instanz,
`burrow-<Instanz>`. Trägt ein anderes Gerät diesen Namen schon, kommt `-2`,
`-3` und so weiter dazu; ein Name, der dann mit `burrow-removing-` begänne,
bekommt stattdessen `_2`, `_3`. Die Schaltfläche wartet wie **Add a
device**, bis AirVPN das Gerät bereit gemacht hat, und wählt es. Wird das
Formular danach nicht gespeichert, bleibt das Gerät unbenutzt im Konto;
entferne es in der Geräteliste.

**Entry** ist die Eintrittsadresse des Servers, mit der sich der Tunnel
verbindet: **Entry 1** oder **Entry 3**, eine andere Adresse desselben
Servers für Netze, die die erste sperren. **Port** ist der UDP-Port:
standardmäßig 1637, außerdem 47107 oder 51820, den burrow nur mit Eintritt 3
erlaubt. Eintritt 3 und Port 51820 stehen hier so, wie AirVPN sie angibt;
an einem echten Tunnel ist beides noch nicht ausprobiert.

Ist die Instanz registriert, steht ihr Gerät als Text da, und Save ändert es
nicht mehr. **Change device** daneben wechselt zu einem anderen Gerät: Es
fragt zuerst nach, löscht dann die Registrierung der Instanz, wodurch der
Tunnel heruntergeht, und verbindet sich mit dem gewählten Gerät neu. Bis
dahin hält der Kill Switch, sofern er an ist, die Netze der Instanz offline.
Das alte Gerät bleibt im Konto. Der Dialog bietet nur Geräte an, die es
schon gibt: Um eine Instanz auf ein neues Gerät zu bringen, lege es zuerst
mit **Add a device** im Reiter Providers an und wähle es dann in **Change
device**.

Löschst du die Instanz oder verschiebst sie in ein anderes Konto, bekommt
der Dialog ein Kästchen: *Also remove the device "…" from your AirVPN
account*. Es ist angehakt, wenn das Gerät im Formular dieser Instanz angelegt
wurde, und nicht angehakt, wenn du ein Gerät gewählt hast, das schon da war.
Die Entfernung wird erst gesendet, wenn die Instanz gelöscht oder verschoben
ist, einmal, an das Konto, in dem die Instanz war, und nie erneut. Kann der
Router sagen, dass nichts zum Löschen gesendet wurde (AirVPN nicht
erreicht, keine Sitzung oder eine Ablehnung vor jeder Anfrage), sagt die
Seite das, und das Gerät bleibt in der Geräteliste, um es dort zu
entfernen. Hat AirVPN die Löschung abgelehnt oder nicht bestätigt, sagt die
Seite das; drücke **Reload** in der Geräteliste, um zu sehen, ob das Gerät
noch da ist. Ein Gerät, dessen Löschung vielleicht schon angenommen ist,
steht als *AirVPN is removing it* da, ohne Aktion; steht es am nächsten Tag
noch in der Liste, entferne es in der Client Area. Eine Instanz, die nie
registriert war, bekommt kein Kästchen.

## Connection

![Die Verbindung einer NordVPN-Instanz](screenshots/nord-instance.png)

**Account** ist das Konto, mit dem sich die Instanz anmeldet und ihre Server
lädt. Ein anderes zu wählen zieht die Instanz dorthin um, nach einer Vorschau
dessen, was sich ändert: Ein festgelegter Server fällt weg (Server-IDs gehören
zur Liste eines Kontos), Standorte, die das neue Konto nicht anbietet, fallen
weg, und wo dem neuen Konto die Verbindungsart, der Transport, IPv6 in dieser
Art oder das VPN-DNS fehlt, sagt der Dialog, was daraus wird, und
**Change account** stimmt dem zu. Der Schlüssel wird vom alten Konto genommen
und beim nächsten Verbinden beim neuen registriert; ließ sich das Gerät des
alten Kontos nicht entfernen, sagt die Seite das, denn es belegt weiter einen
Geräteplatz jenes Kontos. Bei einem Anbieter mit Gerätegrenze sagt die
Vorschau, wie viele Geräte des neuen Kontos belegt sind (in dem Moment beim
Anbieter erfragt), und ein Umzug auf ein Konto ohne freies Gerät wird mit den
Zahlen und **Devices of …** abgelehnt. Eine Instanz, die auf diesem Konto schon
ein Gerät hat, wird deswegen nie abgelehnt. Eine eingeschaltete Instanz
verbindet sofort neu; bis dahin hält ihr Kill Switch, sofern er an ist, ihre
Netze offline. Ein Wechsel, der auf halbem Weg stehen bleibt, sagt das auf der
Statuskarte, mit **Finish**. Ungespeicherte Änderungen im Formular verwirft ein
Kontowechsel.

**Zwischen WireGuard und AdGuard VPN.** Ein AdGuard-VPN-Tunnel läuft nur in
einer Form (siehe [Traffic-Routing](routing.de.md#adguard-vpn-der-prozesstunnel)),
deshalb ändert ein Umzug zwischen einem WireGuard-Konto und einem
AdGuard-VPN-Konto auch, was diese Form braucht, und die Vorschau nennt jede
Änderung:

- das VPN-DNS wird zu einem der Resolver von AdGuard (*AdGuard DNS, blocking
  ads and trackers*, mit seinen Adressen), wenn die Instanz eines hatte, das
  AdGuard nicht anbietet; *Off* bleibt aus, und burrow lässt das DNS der
  Netze dann in Ruhe, wie bei WireGuard; ein Umzug zurück zu WireGuard nennt
  den Resolver, der es dort wird;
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
Standard und Multihop (ein Relay hinein, ein anderes hinaus) bei Mullvad;
Standard bei AirVPN. Darunter zeigt eine Zeile den Weg:
*Router → Entry → Exit → Internet* in einem Modus, dessen Eintritt burrow wählt, sonst *Router → Server → Internet*. Ein
Moduswechsel behält die Servereinstellungen: Der Server eines Ein-Hop-Modus
wird zum Ausgang von Multihop und umgekehrt. Ein Standort oder festgelegter
Server, den der neue Modus nicht anbietet, bleibt markiert stehen, und Save
bittet um einen anderen.

**Transport** gibt es bei Proton VPN und Mullvad VPN: wie die WireGuard-Pakete
zum Server gelangen. **UDP**, die Voreinstellung, ist gewöhnliches WireGuard;
die anderen sind für Netze, die es blockieren, und brauchen das Paket
`burrow-relay`. Siehe [Transport](#transport-wireguard-über-tcp-oder-tls).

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

## Transport: WireGuard über TCP oder TLS

WireGuard wird über UDP gesendet, und manche Netze blockieren das. Für sie kann
eine Instanz von Proton VPN oder Mullvad VPN dieselben WireGuard-Pakete über
TCP oder in TLS übertragen, an Port 443 des Servers. Der Tunnel bleibt
WireGuard im Kernel, mit denselben Schlüsseln, demselben Routing, Kill Switch
und DNS. Ein kleines Programm auf dem Router, das Relay (`burrow-relay`), nimmt
die Pakete von WireGuard entgegen und schickt sie weiter.

| Transport | Anbieter | Verbindungsarten |
|---|---|---|
| **UDP** (Voreinstellung) | jeder WireGuard-Anbieter | alle |
| **Stealth (TLS)** | Proton VPN | alle |
| **TCP** | Proton VPN | alle |
| **TCP** | Mullvad VPN | nur Standard: Multihop geht nur über UDP |

NordVPN, AirVPN und importierte `.conf`-Dateien kennen nur UDP. AdGuard VPN hat
keine solche Wahl: Sein eigenes Protokoll läuft ohnehin über TLS oder QUIC.

**Was es kostet.** Bleib bei UDP, solange es funktioniert. Über ein Relay ist
der Tunnel langsamer und braucht mehr von der CPU des Routers, weil jedes Paket
durch ein Programm läuft. TCP in TCP leidet auf einer Leitung mit Verlusten:
Beide Schichten senden Verlorenes erneut, und das Tempo kann stark einbrechen.

**Was es nicht leistet.** Ein Transport ist für ein Netz gedacht, das das UDP
von WireGuard blockiert. Er verspricht nicht, jede Sperre zu überwinden: Ein
Netz, das die Adresse des Servers sperrt oder den Verkehr auf andere Weise
erkennt, kann ihn weiterhin stoppen. AmneziaWG und andere Arten, WireGuard zu
tarnen, gehören nicht dazu.

**Was erprobt ist.** Auf einem Router mit OpenWrt 24.10 (MediaTek MT7986,
aarch64) und an den echten Servern der Anbieter: Proton über TLS und über TCP
sowie Mullvad über TCP, jeweils mit einer Instanz, durch die kein Verkehr
geleitet wurde; außerdem Proton über TLS mit einer Instanz, die den gesamten
Verkehr des Routers und seines LAN führte, hinter DS-Lite. Noch nicht auf einem
Router erprobt: der gesamte Verkehr über einfaches TCP (Proton oder Mullvad),
OpenWrt 25.12, andere Prozessoren sowie Secure Core und Tor von Proton über
einen Transport.

**Einschalten.** Installiere [`burrow-relay`](installation.de.md#das-relay-für-tcp-und-tls-burrow-relay),
wähle **Transport** im Abschnitt **Connection** der Instanz und drücke **Save
and reconnect**. Wieder **UDP** zu wählen entfernt die Einstellung. Eine
Verbindungsart, die der gewählte Transport nicht trägt, lässt sich nicht
zusammen mit ihm speichern; das Formular sagt, was zu ändern ist. Zieht die
Instanz auf ein Konto um, dem der Transport fehlt, kehrt sie zu UDP zurück,
nachdem der Dialog das gesagt hat. Die Einstellung **Port** von Mullvad wirkt
über TCP nicht.

burrow startet das Relay vor dem Tunnel und beendet es danach. Was ein Relay in
der Netzwerkkonfiguration braucht, `nohostroute '1'` eingeschlossen, schreibt
burrow selbst und nimmt es mit dem Transport wieder zurück
([Konfiguration](configuration.de.md#was-anderswo-liegt)).

### Wenn das Relay nicht läuft

Ohne sein Relay bleibt der Tunnel unten, und der Kill Switch hält, falls
eingeschaltet, die Netze der Instanz offline. Die Statuskarte und das Log
(`logread -e burrow`) nennen den Grund. burrow prüft weiter und bringt den
Tunnel von selbst hoch, sobald der Grund behoben ist; Rotation und Watchdog
lassen die Instanz solange in Ruhe.

- **Das Paket ist nicht installiert** (*install the package burrow-relay*):
  [installiere es](installation.de.md#das-relay-für-tcp-und-tls-burrow-relay). Mehr ist nicht zu tun.
- **Der Port ist belegt** (*port … of this router, which the relay needs, is
  used by another program*): Das Relay jeder Instanz lauscht auf einem Port des
  Loopbacks des Routers, von 28460 bis 28715. Beende das Programm, das ihn
  belegt.
- **Das Relay beendet sich immer wieder** (*the relay ended by itself (exit
  code …)*): Die Zeilen des Relays selbst stehen im Log,
  `logread -e burrow-relay`. burrow versucht es nach 30 Sekunden erneut, dann
  nach 60, und so weiter bis 15 Minuten. *Cannot run on this router; the
  package may be for another architecture* (läuft nicht auf diesem Router; das
  Paket ist vielleicht für eine andere Architektur): Prüfe die Architektur des
  Routers und installiere das Paket aus dem Feed dafür.
- **Das Relay läuft, aber es gibt keinen Handshake:** Kann das Relay sich nicht
  verbinden, sagt das Log, warum (`next attempt in …`). Versuche den anderen
  Transport oder einen anderen Server. Helfen beide nicht, blockiert dieses Netz
  sie vielleicht auch, oder ein Server ist ausgefallen.

Zwei weitere Meldungen bedeuten etwas anderes. Sie stehen auf der Statuskarte
und in `logread -e burrow`, und burrow versucht es von selbst erneut:

- **Die Route ließ sich nicht anlegen** (*the route to … via … could not be
  made*): Die Route zum Server legt burrow selbst an. Der Tunnel bleibt oben, und
  sobald die Route da ist, verschwindet die Meldung.
- **Das Relay ließ sich nicht beenden** (*Stopping the relay is not finished*; im
  Log *it could not be stopped: …*): Solange die Meldung steht, läuft das Relay
  vielleicht noch, auch nach **Disable**.

## Die Statuskarte

Die Statuskarte ist eine einzige Zeile, solange alles in Ordnung ist: der
Zustand, die Instanz (wenn es mehrere gibt), der Server und sein Standort, der
Endpoint. Darunter kommen die Fakten als beschriftete Paare: der Eintritt eines
Multihop-Tunnels (wo er liegt, und sein Server), Handshake-Alter (bei AdGuard
VPN: das Alter der letzten erfolgreichen Probe durch den Tunnel), der
Transport, wenn er nicht UDP ist, IPv6,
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

Eine Instanz mit einem anderen Transport als UDP sagt auf der Karte, warum ihr
Relay nicht läuft: siehe [Transport](#wenn-das-relay-nicht-läuft).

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
markiert wird. Öffnet sich das Formular einer Instanz auf einem Konto, dessen
Anbieter auf dem Router noch keine Liste hat (ein gerade installierter
Anbieter, ein gerade hinzugefügtes Konto oder eines, auf das die Instanz
gerade verschoben wurde), wird die Liste dann geladen, und das Formular
sagt, dass sie lädt; ein Anbieter, dessen Liste eine Anmeldung braucht,
wartet auf sie, denn die Anmeldung lädt die Liste selbst.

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
anderer Konten, auch desselben Dienstes, werden nicht berührt. Das Nord-Token, die Mullvad-Kontonummer
und der AirVPN-API-Schlüssel verschwinden nur vom Router, und die
AirVPN-Geräte bleiben im Konto; was beim Anbieter bleibt, sagen die Hinweise
in den Details ihrer Zeilen.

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
