# Traffic-Routing

[English](routing.md) · [Русский](routing.ru.md) · **Deutsch** · [← README](../README.de.md)

Jede Instanz entscheidet selbst, wie der Traffic der Netze des Routers in ihren
Tunnel gelangt. Es gibt drei verwaltete Schemata und eines, bei dem burrow die
Finger davon lässt, und burrow findet heraus, welches gilt, bevor es
irgendetwas berührt:

- **Automatisch**: `auto_routing` an, eine Firewall-Zone für das Interface und
  der gesamte LAN-Traffic durch den Tunnel.
- **Gelenkt** (steered): Nur die in `source_network` genannten Netze gehen
  durch den Tunnel, per Policy-Regeln in die Routing-Tabelle der Instanz.
- **Manuell**: Eigene Routen oder Regeln verweisen auf das Interface (oder
  liegen in seiner Tabelle, während es nichts lenkt): burrow lässt Routing und
  Firewall in Ruhe, und das Panel Traffic routing ist rein informativ. Eine
  Routing-Tabelle allein ist *kein* manueller Modus; nenne eine und kreuze
  gelenkte Netze an, um sie zu benutzen, oder füge eigene Regeln hinzu.
- **Keins**: Weder noch: Der Tunnel kommt hoch, und nichts wird in ihn
  geroutet.

Eine AdGuard-VPN-Instanz läuft nur gelenkt, mit eigenen Schutzregeln; siehe
[AdGuard VPN: der Prozesstunnel](#adguard-vpn-der-prozesstunnel).

![Traffic-Routing](screenshots/routing.png)

Alles, was die verwalteten Schemata erzeugen, trägt einen Stempel:
`burrow_managed '1'`, eine `burrow_role` und das `burrow_iface`, zu dem es
gehört. Geändert und entfernt werden nur gestempelte Objekte, sodass eine Zone,
ein Forwarding, eine Route oder eine Regel von dir nie berührt wird, und das
Ausschalten eines Schalters genau das entfernt, was der Schalter erzeugt hat.
Eine **ausgeschaltete** Instanz (Disable) gibt jedes verwaltete Objekt frei, das
sie auf ihre Netze gesetzt hat; die nächste Verbindung erstellt sie neu.

## Automatisches Routing

Mit **Route all LAN traffic through the VPN** legt das Backend für das Interface
der Instanz eine Firewall-Zone mit Masquerading an (`masq`, `mtu_fix`, NAT6),
ein Forwarding aus der LAN-Zone hinein und lässt netifd die Standardroute
durch den Tunnel installieren (`route_allowed_ips` am Peer, aus dessen
`0.0.0.0/0` und `::/0`). netifd entfernt die Route des Tunnels, wenn das
Interface heruntergeht, und installiert sie wieder, wenn es hochkommt. Hat die
IPv4-Standardroute des WAN dieselbe Metrik (0 bei beiden, wenn du keine setzt),
nimmt die des Tunnels ihren Platz in der Haupttabelle ein, und netifd setzt sie
nicht von selbst zurück, wenn der Tunnel heruntergeht: Über UDP kommt sie mit
der nächsten Neuverbindung des WAN wieder, über einen anderen
[Transport](usage.de.md#transport-wireguard-über-tcp-oder-tls) setzt burrow sie
zurück, sobald der Router keine Standardroute mehr hat. Mit einer Metrik am
WAN-Interface bleiben beide.

Zwei optionale Regeln, beide REJECT aus der LAN-Zone in die WAN-Zone,
ausgewertet vor jedem Forwarding:

- **Kill Switch** (`killswitch`): LAN-Clients kommen ohne Internet weg, während
  der Tunnel unten ist, statt still über deinen Anbieter hinauszugehen.
- **IPv6-Leak-Blockade**: dasselbe, nur für IPv6 (`family ipv6`), sofern
  `ipv6_mode` nicht `off` ist. WireGuard trägt IPv6 nur dort in den Tunnel, wo
  die Server des Anbieters es weiterleiten (unten); auf den übrigen würde ein
  direkter IPv6-Pfad am Tunnel vorbei deine Adresse genauso offenlegen wie gar
  kein VPN.

### Nur die eigene Adresse des Tunnels verlässt ihn

Über NAT entscheidet einmal das erste Paket eines Flows. Ein Flow, der schon vor
dem Tunnel da war, behält, was er hatte: hinter DS-Lite gar kein NAT, bei einem
festen Source-NAT die Adresse des WAN. Wandert die Standardroute in den Tunnel,
liefe ein solcher Flow darin mit dieser Adresse weiter. Ein Server kann die
Adresse des ersten Pakets, das er sieht, für die des Clients halten, und dann
kommt im Tunnel keine Antwort mehr an.

Deshalb lädt burrow für jeden WireGuard-Tunnel in einer Firewall-Zone mit
Masquerading eine eigene Tabelle (`nft list table inet burrow_source`), bevor
das Interface hochkommt, beim Booten vor dem Netzwerk, und der Dienst prüft alle
30 Sekunden, dass sie da ist. Lässt sie sich nicht laden oder das dafür Nötige
nicht lesen, steht das im Log, die Tunnel kommen wie früher ohne sie hoch, und
der Dienst versucht es erneut. Was den Tunnel mit einer anderen Adresse als der
des Interfaces verlassen würde, wird verworfen und gezählt (`refused`). Danach
werden die Connection-Tracking-Einträge mit der Gegenadresse eines solchen Flows
entfernt, damit er durch den Tunnel neu beginnt: Ein UDP-Flow läuft weiter, ein
Programm mit einer TCP-Verbindung muss sich eventuell neu verbinden.

Der Kernel entfernt Einträge nach Adresse, deshalb verliert auch jeder andere
Flow mit dieser Gegenadresse seinen Eintrag. In unseren Tests lief eine aus dem
LAN geöffnete Verbindung mit dem nächsten Paket weiter. Eine, die über eine
Portweiterleitung hereingekommen war, lief weiter, wenn die Gegenseite als
Nächste sendete, und brach ab, wenn es das Gerät im LAN tat.

Wird diese Version installiert, während ein Tunnel läuft, prüfen diese Regeln
keine Flows, die schon in den Tunnel ausgelagert sind (Flow Offloading). Sie
enden mit der nächsten Neuverbindung oder Rotation des Tunnels.

Eine ältere Version von burrow kennt die Tabelle nicht. Nach einem Downgrade
bleibt sie bis zum Neustart des Routers oder bis du sie mit `nft delete table
inet burrow_source` entfernst.

Einen Tunnel, den du selbst routest, lässt burrow in Ruhe: eine Zone ohne `masq`
(für IPv6 ohne `masq6`), mit `masq_src` oder `masq_dest` oder mit einer
`nat`-Sektion oder einem `redirect`, die einem Teil des Verkehrs eine andere
Absenderadresse geben (`ACCEPT` oder `SNAT`). Das gilt für jede Adressfamilie
einzeln. Eine `nat`-Sektion ohne `family` und ohne Adressen gilt für IPv4; hat
ihre Zone eine `family`, nimmt burrow an, dass sie für beide gilt. Was burrow
nicht versteht, etwa ein Muster in `device`, nimmt es als zutreffend an und
schützt nichts, was die Sektion betreffen könnte. Durch einen Tunnel aus deiner
eigenen WireGuard-Konfiguration werden Verbindungen, die die Gegenseite zu einer
Adresse in deinem LAN öffnet, von dieser Adresse beantwortet. NAT-Regeln
außerhalb von `/etc/config/firewall` sieht burrow nicht: Beschreibe die Ausnahme
dann zusätzlich in einer `nat`-Sektion.

**DNS** (`vpn_dns`) schreibt die gewählten Resolver auf das Interface, solange
das Routing verwaltet wird, sodass die Clients des Tunnels durch ihn auflösen.
`off` lässt den System-Resolver.

In einem gelenkten WireGuard-Netz mit einer `vpn_dns`-Variante und bekanntem
Resolver leitet burrow neue DNS-Ströme über UDP und TCP (Port 53) an den ersten
Resolver des Anbieters dieser Instanz um, gleich ob sie an den Router oder eine
beliebige andere Adresse gerichtet waren. Die Regel gilt nur für dieses Netz und
passt auf dessen eingehendes Gerät, nicht auf die ganze Firewall-Zone. Das Ziel
wird im Prerouting vor der Routing-Entscheidung geändert; die vorhandene
Policy-Regel des Netzes führt die Anfrage danach in den Tunnel. Eine eigene
DNS-Umleitung oder ein anderes DNAT, das vorher greift, gewinnt, auch wenn es die
Anfrage an den Router schickt. Ein älterer DNS-Strom an den Router, den dein
DNAT nicht bereits behandelt hat, wird am Eingang abgewiesen, statt weiterhin
dnsmasq zu erreichen. Bei `vpn_dns` `off`, ohne bekannten Resolver oder ohne
aktive Lenkung installiert burrow keine solche Umleitung.

Die Regel verwendet bei aktivem Netz dessen tatsächliches L3-Gerät aus netifd
und bei einem inaktiven Netz als Rückfall das konfigurierte Gerät.
Schnittstellen-Ereignisse und die regelmäßige Abstimmung aktualisieren diese
Bindung, sodass ein verschobenes Netz nicht weiterhin auf seinem alten Gerät
erkannt wird.

IPv6-DNS folgt derselben Umleitung, wenn die Variante einen IPv6-Resolver hat und
`ipv6_mode auto` auf einem Server aktiv ist, der IPv6 weiterleitet. Apply und
Rotation treffen diese Entscheidung, nachdem die Fähigkeit des endgültigen
Servers bekannt ist. Sonst werden
DNS-Anfragen aus dem gelenkten Netz an die eigenen IPv6-Adressen des Routers
abgewiesen, damit der Client sofort auf IPv4 zurückfallen kann; DNS an andere
IPv6-Adressen folgt weiterhin der gewöhnlichen IPv6-Richtlinie. Selbst bei einem
IPv6-fähigen Tunnel wird eine Anfrage an die Link-Local-Adresse des Routers
abgewiesen statt umgeleitet: Ihre Link-Local-Absenderadresse kann nicht zum
entfernten Resolver geroutet werden. Lokale Namen, die
nur der Router kennt, lösen sich über eine umgeleitete Anfrage nicht auf. Für
IPv4 lässt bei liegendem Tunnel das vorhandene `prohibit` eines eingeschalteten
Kill Switches diese Anfragen nicht nach außen. Ohne Kill Switch erreicht die
umgeleitete Anfrage den Resolver unverschlüsselt über die Haupttabelle, genau wie
der übrige IPv4-Traffic dieses Netzes, während sein Tunnel unten ist.

Die Umleitung trägt den Stempel ihrer Instanz und verschwindet, wenn diese
deaktiviert oder entfernt wird, die Lenkung oder DNS-Variante abgeschaltet wird
oder ein Netz aus `source_network` entfernt wird; das Entfernen des Pakets nimmt
sie ebenfalls zurück. Eine bestehende Instanz erhält sie beim nächsten Apply nach
einem Upgrade, ohne neue Option oder UCI-Migration. AdGuard-VPN-Netze verwenden
ihre eigenen, unten beschriebenen Schutzregeln.

Ein Forwarding aus der LAN-Zone, das bereits besteht und nicht gestempelt ist,
bleibt, wie es ist, und wird nicht dupliziert.

## Gelenkte Netze

Kreuze statt alles zu leiten Netze unter **Steered networks** an
(`list source_network`, logische Netzwerknamen aus `/etc/config/network`;
`auto_routing` ist dann aus). Nur ihr Traffic wird per Policy-Routing in die
`routing_table` der Instanz geleitet; der Traffic des Routers selbst und die
übrigen Netze bleiben unberührt. Für jedes gelenkte Netz hält burrow vor:

| Regel | Priorität | Zweck |
|---|---|---|
| `rule in <net> lookup <table>` | 20000 | schickt das IPv4 des Netzes in die Tabelle des Tunnels |
| `rule in <net> prohibit` | 21000 | der Kill Switch: nur mit eingeschaltetem `killswitch` |
| `rule6 in <net> lookup <table>` | 20000 | IPv6, nur mit `ipv6_mode` `auto` auf einem Server, der es weiterleitet |
| `rule6 in <net> prohibit` | 21000 | die IPv6-Wache, sofern `ipv6_mode` nicht `off` ist |

Ein prohibit liegt unter der Lookup-Regel und über der Tabelle main, sodass es
nur greift, wenn die Tabelle des Tunnels den Traffic nicht bedienen kann: ein
liegender Tunnel, ein Server ohne IPv6. Diese Reihenfolge ist die
Leck-Wache, und sie bleibt stehen, solange die Instanz aktiviert ist.

Die Standardroute der gelenkten Tabelle verschluckt auch lokale Ziele, deshalb
spiegelt burrow jedes lokale IPv4-Subnetz in sie hinein (Interface-Subnetze,
statische Routen und die Allowed-IPs deiner eigenen WireGuard-Links, die Adressen
der burrow-Instanzen selbst ausgenommen), gestempelt mit `steer_local`. Deine
eigenen Routen für ein Subnetz gewinnen immer. Die Instanz erhält dieselbe
Firewall-Zone wie im automatischen Modus, mit Forwardings aus den Zonen der
gelenkten Netze; ein Netz ohne Zone wird im Log genannt und bekommt kein
Forwarding.

Die Routing-Tabelle wird in `/etc/iproute2/rt_tables` mit einer gestempelten
Zeile registriert, wenn sie dort noch nicht steht; die gestempelte Zeile geht
wieder, wenn das Lenken endet, eine Zeile von dir nie.

## IPv6

Ob IPv6 überhaupt durch den Tunnel gehen kann, sagt der Anbieter, und burrow
nimmt es aus seiner Erklärung statt aus einem Namen:

- **je Server** (Proton VPN): Nur ein Teil der Server leitet es weiter, und der
  Anbieter markiert sie (Proton: Bit 16 der `Features`-Bitmaske des logischen
  Servers).
- **keins** (NordVPN): Die Tunnel tragen nur IPv4. Die Seite bietet `block` und
  `off`; der Peer leitet `::/0` trotzdem in den Tunnel, sodass IPv6 nicht um
  ihn herum lecken kann.
- **überall** (Mullvad, AirVPN): Jeder Server leitet es weiter, in jedem Hop-Modus.
  Bei AirVPN ist das die Angabe des Anbieters, nach der burrow handelt;
  IPv6 durch den Tunnel ist auf den zwei bisher probierten Servern bestätigt.

Auf einer Flotte mit IPv6 je Server nachgemessen, auf 12 Servern in 11 Ländern,
jeweils mit einer Anfrage an `2606:4700:4700::1111` durch den Tunnel: Alle
sechs, die es weiterleiten, antworteten in 0,02–1,07 s, alle sechs ohne liefen
jedes Mal in einen Timeout von 8–12 s, während der Sendezähler von WireGuard
weiter stieg. Auf einem solchen Server gehen die Pakete hinaus und nichts kommt
zurück. Das ist kein „IPv6 aus“, sondern ein schwarzes Loch, und ein schwarzes
Loch ist schlimmer als eine Blockade: Clients warten bei jeder Verbindung Happy
Eyeballs ab, und alles, was kein Browser ist, hängt schlicht.

Daraus ergeben sich drei Modi:

- `block` (Vorgabe): Eine `prohibit`-Regel stoppt IPv6 auf den geleiteten
  Netzen, ein REJECT in der Firewall im automatischen Modus, das oben
  beschriebene `rule6` je Netz im gelenkten Modus.
- `auto`: Auf einem Server, der IPv6 weiterleitet, geht es durch den Tunnel; auf
  einem ohne greift dasselbe `prohibit` wie im Modus `block`. `auto` gilt nur
  für gelenkte Netze: Bei `auto_routing` gibt es keine Regeln pro Netz, an die
  sich ein Lookup hängen ließe, also verhält es sich dort wie `block`, und die
  Seite sagt das.

  Nur das Deaktivieren der Instanz nimmt die Wache weg, und das muss es auch:
  **Disable** gibt den gelenkten Netzen ihre normale Adressierung zurück, die
  Clients halten also wieder eine ISP-Adresse. Ein danach stehen
  gebliebenes `prohibit` schützt nichts und zerbricht alles: Es weist jedes
  IPv6-Paket aus diesen Netzen ab und übersteht als netifd-Konfig jeden
  Neustart. Wer die Absicherung ohne Deaktivieren loswerden will, nimmt `off`.
- `off`: burrow fasst IPv6 überhaupt nicht an.

Die Tunneladresse selbst ist eine einzelne (`/128`) bei den Anbietern, die eine
Adresse unter allen Clients teilen, es gibt kein Präfix zu delegieren: Unter
`auto` werden die gelenkten Netze aus der ULA des Routers adressiert
(`ip6assign 64`, `ip6class local`, `delegate 0` und ein Hinweis auf ein
Sub-Präfix je Netz, damit zwei gelenkte Netze nie dasselbe `/64` beanspruchen)
und hinter der Zone der Instanz per NAT6 übersetzt. Der Client sieht dann nur
eine ULA und keine ISP-Adresse, und genau das hindert Happy Eyeballs
daran, das WAN vorzuziehen. Ein Präfix zuzuteilen heißt aber nicht, es
anzukündigen: In einem Netz, in dem IPv6 nie benutzt wurde, `ra 'disabled'`,
wozu die frühere Blockade-Politik geradezu einlud, bekäme der Client überhaupt
keine Adresse. Deshalb schaltet `auto` für diese Netze auch das Router
Advertisement ein (`ra 'server'`, `ra_slaac 1`) und setzt `ra_default 1`; ohne
das kündigt odhcpd auf einem Interface mit ausschließlich ULA eine
Router-Lifetime von 0 an, und der Client erhält eine Adresse, mit der er nicht
routen kann. Das Gerät selbst bekommt `ipv6 '1'`, falls es aus war, sonst nimmt
der Kernel auf der Bridge gar keine Adresse an.

Außerdem werden zwei Überbleibsel eines Netzes entfernt, das zuvor hinter einem
ISP-Relay hing: `ra_flags` (die Flags *managed* und *other configuration*) und
`ndp`. Das M-Flag schickt den Client zu DHCPv6, um eine Adresse zu holen, die
das Advertisement bereits mitbringt: reine Verzögerung beim Umschalten, und ein
Client ganz ohne DHCPv6 wartet auf etwas, das nie kommt. `ndp 'relay'` leitet
Neighbour Discovery zum Uplink weiter und hält damit den Weg zum ISP-Router
genau für die Clients offen, die gerade davon weggeholt werden. DHCPv6 selbst
bleibt in beide Richtungen unangetastet: `auto` schaltet keinen Server ein, den
du ausgeschaltet hast, und keinen aus, den du eingeschaltet hast.

Die Adressierung zu ändern ist nicht dasselbe, wie sie von den Clients benutzen
zu lassen. Die unaufgeforderten Advertisements von odhcpd liegen Minuten
auseinander, und ein Client, der das entscheidende verpasst hat, behielt seine
ISP-Adresse bis zum nächsten. Beim Übernehmen wie beim Freigeben eines
Netzes wartet burrow deshalb, bis netifd die neue Adressierung meldet, und bittet
odhcpd dann um eine erneute Ankündigung, was es die von RFC 4861 vorgesehene
Anfangsserie senden lässt. Für fünf Minuten danach sagt die Statuskarte, dass
die Clients noch umziehen, damit „IPv6 ist aktiv“ nicht als „alle Geräte benutzen
es bereits“ gelesen wird.

Zusätzlich wird Neighbour Discovery für die gelenkten Netze geöffnet, Router
Solicitation sowie Neighbour Solicitation/Advertisement, ausschließlich IPv6 und
gebunden an das Gerät des Netzes selbst, sodass nichts anderes aus seiner
Firewall-Zone erfasst wird. Eine Gast-Zone weist ab, was sie nicht ausdrücklich
nennt, und Neighbour Discovery nennt dort niemand; ohne das kann der Router die
Adresse eines Clients nicht auflösen, und jede Antwort aus dem Tunnel geht auf
dem letzten Stück verloren. Sowohl die Netzwerk- als auch die
`dhcp`-Einstellungen gehören dir, also werden die vorigen Werte gemerkt und
zurückgeschrieben, sobald `auto` abgeschaltet wird.

Für welche Netze das gilt, wird entschieden, bevor irgendetwas geschrieben
wird, und die drei Teile (Adressierung, Ankündigung, Öffnung) werden gemeinsam
gewährt oder gemeinsam verweigert: Ein Client, der eine ULA bekommt und diesen
Router als Standard-Gateway genannt bekommt, dessen Netzwerk Neighbour Discovery
dann aber verweigert wurde, hat eine Adresse, die er nicht benutzen kann, und
erfährt es nicht. Ein Netz qualifiziert sich, wenn es eines ist, in dem der
Router Clients bedient: ein Protokoll, mit dem er nicht nach außen wählt, keine
eigene Standardroute, eine Firewall-Zone, an die sich die Regel hängen lässt,
und genau ein Gerät, an das sie gebunden werden kann (gefragt wird das Gerät,
nicht das Netz: Ein Alias oder ein zweites Subnetz auf derselben Bridge kann
ein eigenes Gateway führen). Ein Netz, das sich nicht qualifiziert, bleibt genau
so, wie du es hattest, und das Log nennt das Netz und den Grund.

**`require_ipv6`** dreht `auto` um: Statt auf den Server zu geraten, den die
Auswahl hergibt, und IPv6 entsprechend zu leiten oder zu verbieten, werden nur
Server berücksichtigt, die IPv6 weiterleiten, beim ersten Verbinden, bei jeder
Rotation und bei der Wiederherstellung durch den Watchdog gleichermaßen, nicht
bloß in der angezeigten Liste. Enthält die gewählten Standorte kein solcher
Server, verbindet die Instanz nicht und sagt das auch; ein Rückfall auf einen
Server ohne IPv6 findet nie statt. Ein angepinnter `fixed_server` ohne IPv6 wird
aus demselben Grund abgelehnt: Anpinnen deaktiviert die Rotation ohnehin, du
bliebest also dauerhaft darauf sitzen. Schaltest du die Anforderung ein, während
du mit einem Server ohne IPv6 verbunden bist, und lässt sich kein geeigneter
erreichen, wird der Tunnel abgebaut statt weiterzulaufen; ein Tunnel, der die
Anforderung erfüllt, bleibt unangetastet. IPv6 entweicht dabei nicht: Die
`prohibit`-Regel steht, ob der Tunnel oben oder unten ist, solange die Instanz
aktiviert ist. IPv4 aus den gelenkten Netzen geht bei liegendem Tunnel über
deinen ISP, genau wie nach jedem anderen Verbindungsfehler; schalte den Kill
Switch ein, wenn dir lieber ist, dass diese Netze dann gar keinen Zugang haben.

Beide Hälften stehen dort, wo du sie siehst: Die Statuskarte nennt die
Anforderung und, bei ausgeschaltetem Kill Switch, dass die gelenkten Netze jetzt
über deinen Anbieter laufen, samt dem Hinweis, den Kill Switch einzuschalten.
Sie sagt auch, auf welche Weise die Anforderung unerfüllt blieb, denn die
Abhilfe unterscheidet sich: Kein Server in diesen Standorten leitet IPv6 weiter
(nimm einen Standort dazu, der solche hat), die IPv6-Server hier waren nicht
erreichbar (verbinde einfach neu, ohne etwas zu ändern), oder der angepinnte
Server leitet es nicht weiter (wähle einen anderen).

Die Option gilt nur dort, wo `auto` IPv6 überhaupt liefern kann: mit `ipv6_mode`
`auto`, einem Hop-Modus, der IPv6 tragen kann (der Anbieter sagt das je Modus;
Secure Core und Tor können es nicht), und gelenktem Routing. Sonst deaktiviert
die Seite sie und nennt den Grund, und eine von Hand geschriebene Konfiguration,
die keine der Bedingungen erfüllt, behält ihre ganze Flotte, statt an einer
Option zu scheitern, die nichts ändert. Der gespeicherte Wert übersteht einen
Ausflug durch die anderen Modi.

## AdGuard VPN: der Prozesstunnel

Eine AdGuard-VPN-Instanz trägt die Netze, die unter **Steered networks**
angehakt sind, und sonst nichts: Ein automatisches Routing des ganzen LANs
gibt es nicht. Ihr Traffic geht über eine Engine im Userspace hinaus statt
über den Kernel, und eine Engine kann jederzeit stoppen, neu starten oder sich
neu verbinden; burrow verlässt sich deshalb nicht darauf, dass sie diese Netze
drinnen hält. Jedes gelenkte Netz wird von Schutzregeln gehalten, die stehen,
bevor die Engine startet, und bleiben, solange sie unten ist:

- **Zulassung.** Ein Netz wird nur genommen, wenn es auf der LAN-Seite liegt,
  ein eigenes Gerät hat und dieses Gerät zu keinem Uplink gehört: nicht die
  Bridge oder das VLAN-Elterngerät des WAN, keine WLAN-Station, nicht mit
  einem anderen Netz geteilt. Ein Netz, das durchfällt, wird mit dem Grund
  abgewiesen und bleibt, wie es ist; der Status der Instanz nennt es.
- **Routing.** Die Lenkungsregel schickt das Netz in die Tabelle der Instanz
  (Priorität 20000), eine `prohibit`-Regel direkt dahinter (21000) fängt, was
  diese Tabelle nicht routet, für IPv4 und IPv6, und eine Blackhole-Route ganz
  unten in der Tabelle verhindert, dass es nach `main` durchfällt. Das ist der
  Kill Switch, und er lässt sich nicht ausschalten.
- **Weiterleitung.** burrows Firewall-Tabelle `inet burrow` lässt ein
  geschütztes Netz in seinen Tunnel und zurück weiterleiten, außerdem zu den
  eigenen LAN-seitigen Netzen des Routers und von ihnen (IPv4): den Netzen
  der Interfaces in deinen LAN-seitigen Firewall-Zonen (darunter das eigene
  Netz eines WireGuard-Servers, nicht das, was seine Peers routen) und
  anderen Netzen im privaten Adressraum (10/8, 172.16/12, 192.168/16), die
  über den Router erreicht werden, keines breiter als /8. Das eigene, direkt
  verbundene Link-Netz eines Uplinks an einem Ethernet-WAN zählt nur, wenn es
  privat ist, etwa das Verwaltungsnetz eines Modems am WAN-Port; ein
  öffentliches oder geteiltes (100.64/10) Zugangssegment des Anbieters nicht.
  Eine Route von Adressraum des Internets über ein anderes Gerät (ein zweiter
  VPN-Client, ein Split-Tunnel) macht ihn nie lokal. Die Tabelle der Instanz
  routet genau diese Netze am Tunnel vorbei und folgt ihnen, wenn eines
  hinzukommt oder wegfällt. Dort entscheidet deine Firewall, wie bei jedem
  LAN. Nichts anderes, was über
  einen Uplink (Ethernet, ein DS-Lite- oder PPPoE-Tunnel) oder in einen
  anderen Tunnel von burrow hinausginge, wird durchgelassen, egal mit welcher
  Adresse: Es wird auf dem Hinweg abgewiesen (der Client scheitert sofort)
  und auf dem Rückweg verworfen. Eine Antwort bekommt nur eine
  Absenderadresse aus dem Netz, aus dem das Paket kam; jede andere wird
  verworfen, denn die Antwort zitiert das abgewiesene Paket und würde
  anderswohin geleitet. Die eigenen Pakete des Routers an ein geschütztes
  Netz (eine solche Antwort, eine DNS-Abweisung, die Antwort auf einen Ping)
  verlassen ihn nur über das Gerät dieses Netzes: Würde eine Routing-Regel
  von dir (nach TOS, nach Protokoll, nach einer gespiegelten Markierung)
  sie anderswohin schicken, werden sie dort verworfen.
  Ein Ziel gilt nur auf dem Gerät als lokal, auf dem es lokal ist.
- **DNS.** Mit einer DNS-Variante (`vpn_dns`) werden neue DNS-Anfragen aus
  dem Netz, an den Router oder an jede andere Adresse auf Port 53, durch den
  Tunnel zu diesem AdGuard-Resolver umgeleitet. Eine eigene DNS-Umleitung von
  dir (ein fw4-Redirect, Ziel DNAT, von UDP-Port 53 aus der Zone des Netzes zu
  deinem Resolver: dnsmasq, AdGuard Home, Pi-hole) kommt zuerst und gewinnt,
  über UDP und TCP, auch für eine Anfrage, die schon an die Adresse geht,
  zu der deine Umleitung sie schickt (die eigene des Routers, wie DHCP sie
  verteilt): burrows Umleitung ist der Rückfall für das, was deine nicht
  nimmt. Was
  deine nimmt, geht dorthin, wohin dein Resolver es schickt: Ein öffentlicher
  Resolver wird durch den Tunnel erreicht, ein lokaler (etwa das dnsmasq des
  Routers) leitet, was er selbst nicht kennt, an seinen eigenen Upstream
  weiter, nicht unbedingt durch den Tunnel. Anfragen, die den
  Router ohne eine Umleitung von dir erreichen, werden abgewiesen, sodass ein
  Client es erneut versucht und seine nächste Anfrage umgeleitet wird.
  Solange der Resolver nicht bekannt ist, wird DNS aus dem Netz abgelehnt,
  statt an den Router zu gehen. Mit einer Variante und ohne eine Umleitung von dir
  lösen die lokalen Namen des Routers (`*.lan`) für diese Netze nicht auf. Mit `vpn_dns` `off`
  fasst burrow das DNS des Netzes nicht an, wie bei WireGuard, ob die Instanz
  verbunden oder gestoppt ist. Der Status nennt den Weg des DNS jedes Netzes,
  gelesen aus den Firewall-Regeln, wie sie geladen sind: der Resolver des
  Anbieters durch den Tunnel, deine Regel (oder die erste davon) und wohin
  sie es schickt, abgewiesen oder unberührt.
  Verschlüsseltes DNS (DoH, DoT) ist gewöhnlicher Traffic und geht durch den
  Tunnel.
- **IPv6** ist für das Netz verboten; die Engine trägt nur IPv4.
- **Die Engine selbst** läuft als Benutzer `burrowtun`; `inet burrow` lässt
  die Pakete dieses Benutzers nur zu seinem Server hinaus, über den Uplink,
  auf dem die Engine gestartet wurde (bei DS-Lite oder MAP-E auch die
  Kapselung zum Border Router des Tunnels). Wechselt der Uplink, wird die
  Engine auf dem neuen neu gestartet.

Die Schutzregeln werden geladen und bestätigt, bevor die Engine starten darf;
beim Booten sind sie im Kernel, bevor das Netzwerk hochkommt. Ist Flow
Offloading an, wartet die erste Aktivierung eines Netzes, bis früher
ausgelagerte Flows, die die lokalen Netze verlassen, verschwunden sind (siehe
[Wie es funktioniert](architecture.de.md#zwei-arten-von-tunneln)). Sie
bleiben, bis die Instanz deaktiviert oder gelöscht wird: Dann läuft das Netz
wieder über das normale Routing.

Läuft die Engine also nicht, aus welchem Grund auch immer (sie wird gerade
eingerichtet, ist gestoppt oder abgestürzt, das Konto ist abgemeldet, der
Uplink wird nicht unterstützt), haben die Netze, die die Instanz hält, gar
kein Internet, und die Statuskarte sagt warum. Ungeschützt über das WAN gehen
sie nie. Eine abgemeldete Instanz, oder eine, deren Zugangsdaten gelöscht
wurden (`clear_credentials`), bleibt eingeschaltet und hält sie ebenso: Sie
verbindet sich wieder, sobald das Konto angemeldet ist, oder beim nächsten
`apply`. Ein gelenktes Netz, das die Zulassung abgelehnt hat, wird nicht
gehalten: Es bleibt auf seinem normalen Weg, über deinen Provider, bis der
Grund beseitigt ist.

Der eigene Traffic des Routers, einschließlich des Steuerverkehrs zwischen
burrow und AdGuard (Anmeldung, Standorte, Zugangsdaten), und seine
DNS-Anfragen gehen wie bisher über das WAN.

## Der Weg des Tunnels selbst

Die Pakete des Tunnels selbst (die von WireGuard oder die Verbindung der
AdGuard-VPN-Engine zu ihrem Server) müssen den Server über deinen echten
Uplink erreichen. Hat das Interface kein `nohostroute '1'`, legt netifd eine
Host-Route zum Server (dem Endpoint) an und nimmt sie, sich selbst überlassen,
von irgendeiner Route, die den Endpoint abdeckt, auch vom `0.0.0.0/0`, das der
Tunnel einer anderen Instanz in seiner Routing-Tabelle führt. Bei einem
WAN-Ausfall ist das die einzige Route, die bleibt: Ein Tunnel lief dann im
anderen und blieb dort, als das WAN zurückkam.

Deshalb ermittelt burrow vor jedem Verbinden, jeder Rotation, jedem Rollback und
jeder Wiederherstellung, welches Interface netifd wählen würde, gäbe es keine
Tunnel (die spezifischste Route zum Endpoint unter den Interfaces, deren Gerät
der Kernel selbst als Anbieteranbindung ausweist: Ethernet, VLAN, Bridge, PPP,
DS-Lite/MAP, ein LTE-Modem; nicht WireGuard, tun/tap, GRE, VXLAN oder etwas
darauf Aufgebautes) und schreibt es als `tunlink` auf das Netzwerk-Interface;
`burrow_tunlink` hält fest, dass burrow es geschrieben hat. Ab dann löst netifd
den Endpoint nur noch über diesen Uplink auf: Der Tunnel fällt mit ihm und kommt
mit ihm zurück, auf jedem Weg, ein Neustart oder ein von Hand ausgeführtes
`ifup` eingeschlossen.

Mit einem anderen Transport als UDP ([Nutzung](usage.de.md#transport-wireguard-über-tcp-oder-tls))
zeigt der Peer auf das Relay auf dem Router selbst, und die Host-Route von
netifd ginge zum Loopback. Dort setzt burrow `nohostroute '1'` selbst und stellt
deinen Wert wieder her, wenn der Transport wegfällt. Die Arbeit von netifd
übernimmt burrow: Es schreibt `tunlink` wie oben, bindet die Verbindung des
Relays an das Gerät dieses Uplinks, legt die Host-Route zum Server selbst an und
überwacht den Uplink. Ein `nohostroute '1'`, das du setzt, behält seine
Bedeutung: Du routest den Server, burrow legt keine Route an und verlangt keinen
Uplink. Bei automatischem Routing brauchst du dann, wenn die Default-Route des
Tunnels dieselbe Metrik wie die deines WAN hat, eine eigene Host-Route zum
Server, sonst kommt keine Verbindung zustande.

Lässt sich die Host-Route nicht anlegen, wird der Tunnel deswegen nicht beendet:
burrow versucht es erneut. Ein Relay, das sich nicht beenden lässt, auch nach
**Disable**, läuft vielleicht noch, und burrow versucht es weiter. Beides steht
auf der Statuskarte und in `logread -e burrow`
([Nutzung](usage.de.md#wenn-das-relay-nicht-läuft)).

Deckt kein Uplink den Endpoint ab, wartet die Instanz, statt sich zu verbinden:
kein `ifup`, kein Serverwechsel, keine Versuche, die dem Watchdog angerechnet
werden. War sie noch nie gebunden, wird `tunlink` auf `burrow-no-uplink` gesetzt,
einen Namen, den kein Interface tragen kann, sodass auch netifd sie nicht
ungebunden starten kann. Der Status (`uplink_wait`) und das Log sagen einmal,
warum. Wurde etwas anderes als ein Tunnel abgewiesen, etwa ein Uplink auf einem
Gerätetyp, den burrow nicht kennt, nennt das Log es und den Ausweg:
`nohostroute '1'` auf dem Interface, wenn du den Endpoint selbst routest. Sie
kommt von selbst zurück, sobald wieder ein Uplink den Endpoint abdeckt,
womöglich ein anderer als zuvor, beim nächsten Interface-Ereignis (ein Hook in
`/etc/hotplug.d/iface`) oder innerhalb von 30 Sekunden (der Takt des Dienstes).

Ein `tunlink`, den du selbst gesetzt hast, wird nie geändert, aber an dieselbe
Regel gehalten: Nennt er einen Tunnel (irgendein WireGuard- oder
TUN-Interface, von burrow oder nicht) oder ein Interface, das unten ist oder
den Endpoint nicht abdeckt, wird die Instanz nicht darüber gestartet, und das
Log sagt einmal, warum. Routest du den Endpoint wirklich auf anderem Weg,
setze stattdessen `nohostroute '1'`.

Jede aktivierte Instanz, auch mit `nohostroute` oder selbst gesetztem `tunlink`,
wird außerdem geprüft, solange sie oben ist: Routet der Kernel ihren Endpoint
durch einen Tunnel, egal wer die Route gesetzt hat, steht `LEAK` im Log, der
Tunnel wird heruntergefahren und kommt auf demselben Weg zurück, sobald die
Route wieder in Ordnung ist, nach einer Pause, die sich mit jeder Wiederholung
verdoppelt (2 bis 15 Minuten). Für eine `nohostroute`-Instanz heißt „in
Ordnung“ alles, was kein Tunnel ist: Die Standardroute, die dein
Failover-Skript in `main` legt, passt. Bis dahin startet sie nichts: nicht der
Watchdog, nicht die geplante Rotation und auch kein Verbinden oder Rotieren von
Hand; diese werden mit dem Grund („held after a leak“) abgelehnt.

Außerdem bekommt jede aktivierte Instanz eine netifd-Regel
`to <endpoint> unreachable` mit Priorität 89999. Sie kommt nach `main` und
`default` und fängt nur, was beide verfehlen: netifd gibt jedem Interface mit
Routing-Tabelle eine Regel `iif lo lookup <table>` ab Priorität 90000, und
Traffic des Routers, der in `main` nichts findet, fiele sonst in die erste
Tunnel-Tabelle, auf die er trifft. Gegen eine schlechte Route, die bereits in
`main` steht, tut sie nichts; dafür ist die Prüfung oben da. Eine Regel in der
Konfiguration wirkt erst, wenn netifd sie geladen hat, deshalb folgt jeder
Änderung ein `network reload`, und ein fehlgeschlagener wird bei jedem Takt des
Dienstes wiederholt, bis er gelingt; steht nichts aus, wird nicht neu geladen.
Solange netifd das Eingetragene nicht geladen hat, wird kein Tunnel gestartet:
Die Instanz wartet mit dem Grund, dass das Neuladen fehlschlug, und kommt von
selbst, sobald eine Wiederholung gelingt.

Was garantiert ist und was nicht:

- Über eine Bindung kann netifd den Endpoint gar nicht auf einen Tunnel legen,
  und das erste Paket des Tunnels kann nicht vor der Host-Route hinaus: Das
  Setup legt das WireGuard-Gerät heruntergefahren an, und netifd bringt es erst
  mit dem Update hoch, das auf die Endpoint-Abhängigkeit folgt, wenn die
  Host-Route schon steht. Eine AdGuard-VPN-Engine wird erst gestartet, wenn
  ihr Interface oben ist, und ihre Pakete können nur über den Uplink hinaus,
  an den sie gebunden ist.
- Ohne Uplink wird nichts gestartet.
- Nicht verhindert, nur erkannt: eine Instanz, die netifd von selbst startet,
  bevor diese Version sie zum ersten Mal gebunden hat, oder eine schlechte
  Route, die jemand in `main` legt. Sie wird beim nächsten Interface-Ereignis
  heruntergefahren oder innerhalb eines Takts (30 s), falls das Ereignis
  verloren geht.
- IPv6-Endpoints: Ob eine IPv6-Adresse eines Interfaces den Endpoint abdeckt,
  wird aus dem netifd-Dump gelesen, der nicht verrät, ob die Adresse off-link
  ist; eine solche Adresse gilt als on-link.

Das Entfernen des Pakets nimmt alles Gestempelte wieder aus `/etc/config/network`
und `/etc/config/firewall`: die Schutzregeln, die von ihm geschriebenen
`tunlink`-Werte (den Platzhalter eingeschlossen), die Schnittstellen und Peers,
die Regeln und Routen des gelenkten Routings und den DNS-Override, dazu die
Schutzregeln von AdGuard VPN samt der Tabelle `inet burrow`. Ein `tunlink` von
dir bleibt, und ebenso alles, was du selbst gemacht hast. Ein Update behält
alles. Lädt netifd das Ergebnis nicht, schlägt das Entfernen fehl (der Dienst
bleibt gestoppt) und kann wiederholt werden, solange das Paket noch da ist
([Installation](installation.de.md#upgrade-und-entfernen)).
