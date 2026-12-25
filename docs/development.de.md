# Entwicklung

[English](development.md) · [Русский](development.ru.md) · **Deutsch** · [← README](../README.de.md)

## Aufbau

```
burrow/                         # core package
  Makefile
  files/                        # installed payload: config, init.d, hotplug, uci-defaults,
                                # /usr/bin helpers, ucode modules, rpcd object
  list-sources.sh               # the shipped sources, by kind, for the CI syntax checks
  tests/                        # offline ucode suite (run.sh, test_*.uc, mocks, stubs, fixtures)
    contract/                   # the provider contract suite and its ctx double
luci-app-burrow/                # the LuCI app: one page for every provider
  htdocs/, root/                # view, menu, ACL
  po/templates/burrow.pot       # the page's strings
  tests/                        # node tests: the view harness, a made-up provider
                                # (fixtures.mjs) and the page's behaviour
providers/<id>/                 # one provider package per service, built as burrow-<id>
  Makefile                      # PKGARCH all, DEPENDS +burrow, installs provider/<id>.uc,
                                # <id>/*.uc and the LuCI plugin under /www
  stamp-appversion.sh           # (proton) stamps its client version from upstream, at package time
  files/usr/share/ucode/burrow/provider/<id>.uc   # the provider module
  files/usr/share/ucode/burrow/provider/<id>/     # its helper modules
  htdocs/luci-static/resources/burrow/provider/<id>.js   # its LuCI plugin (contract §13)
  htdocs/luci-static/resources/burrow/provider/<id>/     # the plugin's own files
  po/templates/burrow-<id>.pot  # the plugin's strings
  tests/                        # the contract suite with the provider's fixtures, its own tests,
                                # test_target_commands.uc, and (proton) test_stamp.sh
  tests/luci/                   # node tests of the plugin, run inside the real page
relay/                          # burrow-relay, the Go program that carries WireGuard over TCP
                                # and TLS (GPL-3.0-or-later), and its package Makefile
  build.sh                      # builds, vets and tests it
  architectures                 # which build each package architecture gets
scripts/check-packages.sh       # the built packages, by name and Depends, from their own metadata
scripts/feeds-mirror.sh         # the SDK's feeds from their GitHub mirrors, pins kept
                                # (test-feeds-mirror.sh tests it on fixtures/ of real SDKs)
scripts/feeds-update.sh         # the SDK's feeds for CI, the ones the build needs fetched again
                                # after a failure (test-feeds-update.sh tests it)
docs/provider-contract.md       # the provider contract
docs/installation.md            # installing burrow, and coming from the single-provider packages
docs/usage.md, configuration.md, routing.md, cli.md, architecture.md, development.md
                                # the user documentation: the page, every option, routing,
                                # the ubus API, how it works, tests and CI
docs/*.ru.md, docs/*.de.md      # the Russian and German translations of those pages
README.md, README.ru.md, README.de.md   # the overview, in the same three languages
.github/workflows/              # build.yml (checks + packages), feed.yml (signed feed),
                                # appversion-check.yml (weekly drift check of the stamped version)
```

`burrow/tests/run.sh` führt außerdem jedes `providers/<id>/tests/test_*.uc` aus,
mit dem Modulbaum dieses Providers im Suchpfad, und `burrow/list-sources.sh`
listet die Quellen der Provider-Pakete zusammen mit denen des Cores.

## Konventionen

- Conventional Commits: `type(scope): description`, Kleinbuchstaben, höchstens
  72 Zeichen.
- Codekommentare nur auf Englisch.
- Tests verwenden nie feste Kalenderdaten; die Zeit wird aus der aktuellen mit
  Versatz abgeleitet.
- Geheimnisse gehören nie in die UCI-Konfiguration.
- Versionen sind überall angepinnt (Images, SDKs, Runner-Labels), nie `latest`.

## Lokale Prüfungen

```sh
UC=/path/to/ucode/build
sh burrow/list-sources.sh shell && sh burrow/list-sources.sh ucode
for f in $(sh burrow/list-sources.sh shell); do sh -n "$f"; done
for f in $(sh burrow/list-sources.sh ucode); do $UC/ucode -L "burrow/tests/mocks/*.uc" -L "burrow/tests/compile-mocks/*.uc" -L "burrow/files/usr/share/ucode/*.uc" -L "$UC/*.so" -c "$f"; done; rm -f uc.out
UCODE=$UC/ucode UCODE_EXTRA_L="$UC/*.so" sh burrow/tests/run.sh
sh providers/proton/tests/test_stamp.sh
sh -n scripts/check-packages.sh
sh scripts/test-feeds-update.sh
sh scripts/test-feeds-mirror.sh
# process tunnels in a real kernel and as the engine user (Linux, nft, cc,
# setpriv, unshare; unprivileged through a user namespace, or as root)
UCODE=$UC/ucode UCODE_EXTRA_L="$UC/*.so" sh burrow/tests/netns/run.sh
UCODE=$UC/ucode UCODE_EXTRA_L="$UC/*.so" sh burrow/tests/engine/run.sh
node --test luci-app-burrow/tests/*.test.mjs
node --test providers/*/tests/luci/*.test.mjs
npm install --no-save eslint@9 @eslint/js@9 globals@15 && npx eslint --max-warnings 0 luci-app-burrow providers/*/htdocs
for f in $(find . -path ./node_modules -prune -o -path ./.git -prune -o -name '*.json' -print); do jq -e . "$f" >/dev/null || echo "BAD $f"; done
git add -N . && git diff --check; git reset -q
```

Die Node-Tests eines Provider-Plugins laden das Plugin über das Harness der
App (`luci-app-burrow/tests/luci-harness.mjs`) in die echte Seite, sodass eine
Änderung an der Seite, die ein Plugin bricht, dort fehlschlägt.

Die Übersetzungsvorlagen stammen vom Scanner des LuCI-Projekts selbst,
`build/i18n-scan.pl` aus einem LuCI-Checkout: die der Seite aus einem
LuCI-Baum mit der App unter `applications/luci-app-burrow`, die eines Plugins
aus der Wurzel dieses Repositorys über `providers/<id>/htdocs` (vendorter
Code bleibt außen vor). Die `i18n`-Tests schlagen fehl, wenn eine Vorlage und
ihre Quellen auseinanderliegen.

`sh burrow/tests/run.sh` deckt auch die Provider-Pakete ab: jedes
`providers/<id>/tests/test_*.uc` läuft mit den Mocks und Stubs des Cores und
mit den Modulen dieses Providers im Pfad. Zwei davon kennt man besser beim
Namen: `test_target_commands.uc` in einem Provider-Paket prüft jeden argv, den
der Provider an `ctx.exec` übergibt, gegen die Erlaubnisliste von
`burrow.contract` und gegen das, was die Abhängigkeitskette des Pakets
deklariert (dieselbe Prüfung, die der Core auf seinen eigenen Quellen in
`burrow/tests/test_target_commands.uc` fährt), und `test_stamp.sh` ist die
Regressionsreihe des Parsers für `stamp-appversion.sh`.

Für Prozesstunnel gibt es zwei weitere Testreihen, die einen echten
Linux-Kernel brauchen; CI führt beide als root auf dem Runner aus:

- `burrow/tests/netns/run.sh` lädt die Schutztabelle `inet burrow` mit dem
  echten Publisher und dem echten `nft` in eigene Network Namespaces, neben
  einem von firewall4 erzeugten Regelwerk, und misst mit echten Paketen, was
  sie durchlässt (ein ungeschütztes LAN, DS-Lite, Kernel-WireGuard, den
  eigenen Verkehr des Routers) und was sie aufhält (ein geschütztes Netz
  außerhalb seines Tunnels, den Engine-Benutzer außerhalb seines Endpoints).
- `burrow/tests/engine/run.sh` führt die Engine-Laufzeit als Engine-Benutzer
  in einer eigenen frischen Wurzel aus: Laufzeitverzeichnis und Konfiguration
  mit echten Besitzern und Modi, ein Ersatz für das Engine-Binary
  (`tests/engine/standin.c`, mit `cc` gebaut), gestartet unter der Ziel-UID,
  die Prüfung seiner IDs, Gruppen und Capabilities und das Stoppen einer
  Engine, die procd hinter burrows Rücken neu gestartet hat.

Die Offline-Testreihe braucht keines davon: Dort ist die Engine eine
Attrappe. Die Vertragstests laden einen Fake-Prozess-Provider
(`burrow/tests/test_contract_fake_process.uc`) neben den
Fake-WireGuard-Providern, und Engine, procd, nft und netifd sind Mocks, die
festhalten, was burrow von ihnen verlangt hat.

## Zeitgrenzen

Eine Rotation hält die Sperre ihrer Instanz und verspricht, innerhalb von
`ROTATE_MAX_RUNTIME` (300 s) zu enden, Rollback und WAN-Wiederherstellung
eingeschlossen (`burrow/files/usr/share/ucode/burrow/rotate.uc`). Jeder Befehl
auf ihrem Weg, der am Netz oder an netifd hängen kann, läuft gegen diese
Frist und wird dort abgebrochen (`burrow.common`, „Commands under a deadline“),
und nichts, was blockieren kann, wird nach ihrem Ablauf noch gestartet. Zwei
Dinge liegen außerhalb der Grenze:

- lokale Netlink-Lesungen über `ip` und `wg show` sind nicht begrenzt;
- die Kinder eines abgebrochenen Befehls überleben den Abbruch: SIGKILL erreicht
  nur den direkten Kindprozess, sodass das, was er gestartet hat (etwa der
  ubus-Aufruf hinter `ifup`), später noch fertig werden kann. netifd bringt
  Schnittstellen ohnehin asynchron hoch; die Instanzsperre ordnet die
  Entscheidungen von burrow, nicht die Arbeit von netifd.

## Speicher der Serverlisten

Eine Serverliste liegt im tmpfs, in Zeilen von höchstens 100 Servern
(`burrow/files/usr/share/ucode/burrow/cachefile.uc`), und jeder Leser geht
sie zeilenweise durch und behält nur, was er braucht: eine Auswahl weniger
Server, eine Seite für die Standortauswahl, Zähler je Standort. Höchstens zwei
Durchgänge laufen gleichzeitig auf dem Router; ein dritter wartet und gibt
nach seiner Wartezeit als belegt auf. Es wird immer nur eine Liste
heruntergeladen.

Was ein Leser seinem Prozess hinzufügt, gemessen von
`providers/proton/tests/test_proton_reader.uc` auf einer **synthetischen**
Proton-Flotte, die wie die echte aufgebaut ist (18.000 logische Server,
90 Länder, das größte mit 2.968 und einer Stadt mit 900; eine Liste von 7 MB),
auf dem Build-Rechner, nicht auf einem Router:

| Leser | wächst um | Budget im Test |
|---|---|---|
| Verbinden, ein Rotationsplan, ein fester Server (größtes Land) | 1,1–1,3 MB | 3 MB |
| der Baum der Standortauswahl | 3,9 MB | 6 MB |
| eine Seite Server für alle 90 Länder | 5,6 MB | 8 MB |
| dasselbe ohne Seiten, als zu groß abgelehnt | 8,6 MB | 12 MB |
| der Kopf der Liste (der Dienst) | 0 MB | 1 MB |

Ein Prozess behält seinen Höchststand bis zum Ende (`gc()` von ucode senkt
ihn nicht): die Arbeitsprozesse des Dienstes sind kurzlebig, rpcd behält
höchstens die größte Zeile oben. Acht Rotationen gleichzeitig, jede mit ihrem
Plan, behielten je 1,3 MB. Vorher hat jeder dieser Leser die ganze Liste
dekodiert: etwa 70 MB für diese Liste und 156 MB für eine gleichmäßig
verteilte gleicher Größe.

## Screenshots

`docs/screenshots/*.png` stammen von der echten Seite mit dem
LuCI-Bootstrap-Theme von OpenWrt v24.10.8, aufgenommen vom Screenshot-Rig in
`luci-app-burrow/tests/browser` (sein README sagt, was es tut und warum):

```sh
cd luci-app-burrow/tests/browser
sh fetch-theme.sh && node render.mjs && node shoot.mjs
```

Es braucht Chrome oder Chromium (`google-chrome-stable`, oder die Binärdatei
als Argument: `node shoot.mjs /path/to/chrome`), node 22 oder neuer und
optional ImageMagick, um die PNGs zu optimieren. Die Stylesheets des Themes
und die gerenderten Seiten werden nicht committet.

## Paketbau

Die Pakete sind ganz normale OpenWrt-Pakete: `burrow`, `luci-app-burrow` und je
eine `burrow-<id>` pro Verzeichnis unter `providers/`. Sie enthalten nur
Skripte und Daten und bauen in jedem x86/64-SDK. CI macht es so, wie hier
beschrieben, für das 24.10-SDK (opkg) und das Snapshot-SDK (apk):

```sh
SDK=/path/to/openwrt-sdk-...
# Every feed first (luci-app-burrow is built through luci.mk, in the luci feed);
# the packages are copied before defconfig, or defconfig does not know them.
(cd "$SDK" && ./scripts/feeds update -a)
cp -r burrow "$SDK/package/burrow"
cp -r providers/proton "$SDK/package/burrow-proton"
cp -r providers/nord "$SDK/package/burrow-nord"
cp -r providers/mullvad "$SDK/package/burrow-mullvad"
cp -r providers/airvpn "$SDK/package/burrow-airvpn"
cp -r providers/wireguard "$SDK/package/burrow-wireguard"
cp -r providers/adguard "$SDK/package/burrow-adguard"
# The client version constant comes from upstream at package time, into the
# copy being packaged — never the checkout. Falls back to the committed value.
providers/proton/stamp-appversion.sh "$SDK/package/burrow-proton/files/usr/share/ucode/burrow/provider/proton/api.uc"
rm -rf "$SDK/feeds/luci/applications/luci-app-burrow"
cp -r luci-app-burrow "$SDK/feeds/luci/applications/luci-app-burrow"
# Reindex the luci feed without fetching, so the app is registered, then install
# the links and let defconfig see everything that was copied.
(cd "$SDK" && ./scripts/feeds update -i luci && ./scripts/feeds install -a)
# burrow-adguard depends on trusttunnel-client from the TrustTunnel feed,
# pinned to the commit whose client is the vendor's 1.3.0. Only its metadata
# is needed, so that the dependency exists for defconfig: the client is not
# built (NO_DEPS below), and nothing else of that feed is installed.
echo 'src-git trusttunnel https://github.com/TrustTunnel/TrustTunnelOpenWrt.git^947aace7677924b30269c19c56f7ad4b8ccff0df' \
    >> "$SDK/feeds.conf.default"
(cd "$SDK" && ./scripts/feeds update trusttunnel && ./scripts/feeds install trusttunnel-client && make defconfig)
# Every apk package is signed with private-key.pem in the SDK root, and the
# rule that generates it is one NO_DEPS drops below — so make a throwaway
# first, the same two commands build.yml runs (harmless in an opkg SDK,
# which never reads the key).
(cd "$SDK" && openssl ecparam -name prime256v1 -genkey -noout -out private-key.pem \
    && openssl ec -in private-key.pem -pubout -out public-key.pem)
# jsmin for the LuCI app (luci.mk minifies its JavaScript with it); about a second.
(cd "$SDK" && make package/feeds/luci/luci-base/host/compile NO_DEPS=1)
# NO_DEPS: build the packages without compiling their runtime dependencies.
(cd "$SDK" && make package/burrow/compile package/burrow-proton/compile \
    package/burrow-nord/compile package/burrow-mullvad/compile package/burrow-airvpn/compile \
    package/burrow-wireguard/compile package/burrow-adguard/compile \
    package/luci-app-burrow/compile NO_DEPS=1 V=s)
# The package set and what each package declares, read back from the packages
# themselves: one "<name>=<depends>" line per package on stdin. "opkg" for ipk.
APK="$SDK/staging_dir/host/bin/apk" sh scripts/check-packages.sh "$SDK/bin/packages" apk <<'EOF'
burrow=libc ca-bundle curl ip kmod-wireguard openssl-util rpcd rpcd-mod-ucode ucode ucode-mod-fs ucode-mod-math ucode-mod-ubus ucode-mod-uci ucode-mod-uloop wireguard-tools
burrow:users=burrowtun:burrowtun
burrow-proton=libc burrow
burrow-nord=libc burrow
burrow-mullvad=libc burrow
burrow-airvpn=libc burrow>=0.4.0
burrow-wireguard=libc burrow
burrow-adguard=libc burrow>=0.3.2 trusttunnel-client kmod-tun ip-full nftables
burrow-adguard:conflicts=trusttunnel
luci-app-burrow=libc luci-base burrow
EOF
```

`NO_DEPS` ist ein Schalter des SDK selbst (`include/subdir.mk`), der die
Kanten der Baureihenfolge zwischen Paketen entfernt, die das SDK aus `DEPENDS`
(und aus `PKG_BUILD_DEPENDS`) ableitet. Diese Kanten sorgen dafür, dass ein
Image-Build die Abhängigkeiten eines Pakets vor ihm kompiliert: nötig für ein
Paket, das dagegen linkt, und für ein reines Skriptpaket das Kompilieren von
curl, openssl, ucode, rpcd, luci-base und allem, was sie nachziehen, aus den
Quellen: Minuten bis eine Stunde pro Lauf, für nichts, was der Bau braucht.
Ohne sie trägt das `.ipk`/`.apk` genau dasselbe `Depends`: dieses Feld wird
beim Verpacken aus `DEPENDS` geschrieben und vom Schalter nicht berührt.
`scripts/check-packages.sh` liest es zurück und vergleicht es mit der
erwarteten Menge, sodass eine Änderung an der Deklaration der Abhängigkeiten
nicht still eine davon verlieren kann.

Die Alternative, die Abhängigkeiten als `EXTRA_DEPENDS` zu deklarieren, würde
das Feld `Depends` behalten, sie aber auch aus Kconfig heraushalten:
Image-Builds `select`en die `DEPENDS` eines Pakets, und ein aus den Quellen
gebildetes Image mit einem solchen Paket würde nicht mehr bauen, was es
braucht. `NO_DEPS` lässt die Makefiles in Ruhe und wirkt nur auf den Aufruf,
dem es mitgegeben wird; ein Image-Build kompiliert die Abhängigkeiten genau wie
zuvor.

Bei apk signiert das SDK jedes Paket mit `private-key.pem` in seiner Wurzel, und
die Regel, die diese Datei erzeugt, ist eine der Voraussetzungen, die `NO_DEPS`
fallen lässt; daher der Wegwerfschlüssel, den das Rezept vor dem Kompilieren
anlegt, dieselben zwei Befehle, die `build.yml` ausführt. Der Feed-Workflow
installiert stattdessen das eigene Schlüsselpaar des Feeds, aus Secrets.

`appversion-check.yml` läuft wöchentlich: Er vergleicht die committete
`PM_APPVERSION` über den eigenen Parser des Stempers (`--print-upstream`) mit
Upstream und öffnet ein Issue, solange die beiden auseinanderliegen.

`$UC` ist ein Build von ucode mit den Modulen, die die Offline-Testreihe
braucht. CI führt die Kompilierprüfung und die ganze Testreihe einmal pro
ucode aus, das ein unterstütztes OpenWrt-Release mitbringt
(`.github/workflows/build.yml`, Job `ucode`), jeweils als eigener Job mit dem
Namen des Release:

| Job | ucode-Paket | Upstream-Commit |
|---|---|---|
| OpenWrt 24.10 | `2025.07.18~3f64c808` | `3f64c8089bf3ea4847c96b91df09fbfcaec19e1d` |
| OpenWrt 25.12 | `2026.07.09~b885dd0f` | `b885dd0fe1e974551fb1233ca5f3aa74d80b74d9` |
| OpenWrt snapshots | `2026.10.28~dfc64d41` | `dfc64d41fd720163ac21d9feb9cb224d1a80fd75` |

Die drei verhalten sich unterschiedlich, und der Code muss das zulassen; eine
Änderung am Backend wird deshalb auf allen dreien geprüft, auch lokal. Worin
sie sich unterscheiden, steht in der englischen Fassung dieses Dokuments.

Einen davon bauen (`UCODE_COMMIT` aus der Tabelle):

```sh
sudo apt-get install -y cmake gcc build-essential libjson-c-dev git
UCODE_COMMIT=3f64c8089bf3ea4847c96b91df09fbfcaec19e1d
git init ucode && cd ucode
git remote add origin https://github.com/jow-/ucode.git
git fetch --depth 1 origin "$UCODE_COMMIT" && git checkout FETCH_HEAD
# 24.10's tree builds with -Werror, which a current gcc trips over
# (discarded qualifiers); drop only that flag. Later trees lack the line.
sed -i 's/-Wall -Werror/-Wall/' CMakeLists.txt
cmake -B build -DCMAKE_BUILD_TYPE=Release \
  -DFS_SUPPORT=ON -DMATH_SUPPORT=ON -DSTRUCT_SUPPORT=OFF \
  -DUBUS_SUPPORT=OFF -DUCI_SUPPORT=OFF -DULOOP_SUPPORT=OFF \
  -DRTNL_SUPPORT=OFF -DNL80211_SUPPORT=OFF -DRESOLV_SUPPORT=OFF \
  -DDEBUG_SUPPORT=OFF -DLOG_SUPPORT=OFF
cmake --build build -j"$(nproc)"
# UC=$PWD/build
```

Jeden Commit in einem eigenen Verzeichnis bauen und die Prüfungen oben einmal
pro `$UC` ausführen.
