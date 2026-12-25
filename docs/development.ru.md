# Разработка

[English](development.md) · **Русский** · [Deutsch](development.de.md) · [← README](../README.ru.md)

## Структура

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

`burrow/tests/run.sh` также запускает каждый `providers/<id>/tests/test_*.uc` с
деревом модулей этого провайдера в пути поиска модулей, а
`burrow/list-sources.sh` перечисляет исходники пакетов провайдеров вместе с
исходниками ядра.

## Соглашения

- Conventional Commits: `type(scope): description`, строчными буквами, не
  длиннее 72 символов.
- Комментарии в коде — только на английском.
- В тестах никогда нет буквальных календарных дат; время выводится из текущего
  со сдвигом.
- Секреты никогда не попадают в конфигурацию UCI.
- Версии закреплены везде (образы, SDK, метки раннеров), никогда `latest`.

## Локальная проверка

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

Node-тесты плагина провайдера загружают плагин в настоящую страницу через
харнесс приложения (`luci-app-burrow/tests/luci-harness.mjs`), поэтому
изменение страницы, ломающее плагин, падает именно там.

Шаблоны переводов собираются сканером самого LuCI, `build/i18n-scan.pl` из
чекаута LuCI: шаблон страницы — из дерева LuCI с приложением в
`applications/luci-app-burrow`, шаблон плагина — из корня этого репозитория по
`providers/<id>/htdocs` (сторонний код исключается). Тесты `i18n` падают, когда
шаблон и его исходники расходятся.

`sh burrow/tests/run.sh` покрывает и пакеты провайдеров: каждый
`providers/<id>/tests/test_*.uc` запускается с моками и заглушками ядра и с
модулями этого провайдера в пути. Два из них стоит знать по имени:
`test_target_commands.uc` в пакете провайдера сверяет каждый argv, который
провайдер передаёт `ctx.exec`, с разрешающим списком `burrow.contract` и с
тем, что объявляет цепочка зависимостей пакета (та же проверка, которую ядро
запускает на своих исходниках в `burrow/tests/test_target_commands.uc`), а
`test_stamp.sh` — регрессионный набор парсера для `stamp-appversion.sh`.

У процессных туннелей есть ещё два набора, которым нужно настоящее ядро Linux;
CI запускает оба от root на раннере:

- `burrow/tests/netns/run.sh` загружает таблицу защит `inet burrow` настоящим
  публикатором и настоящим `nft` в собственные сетевые неймспейсы, рядом с
  набором правил, собранным firewall4, и настоящими пакетами проверяет, что она
  пропускает (незащищённую LAN, DS-Lite, WireGuard в ядре, собственный трафик
  роутера) и что останавливает (защищённую сеть вне её туннеля, пользователя
  движка вне его endpoint).
- `burrow/tests/engine/run.sh` запускает рантайм движка от пользователя движка
  в собственном свежем корне: рабочий каталог и конфигурация с настоящими
  владельцами и правами, заглушка вместо бинарника движка
  (`tests/engine/standin.c`, собирается через `cc`), запущенная с целевым uid,
  проверка её id, групп и capabilities, и остановка движка, которого procd
  перезапустил в обход burrow.

Офлайн-набору не нужно ни то, ни другое: там движок поддельный. Тесты
контракта загружают поддельного процессного провайдера
(`burrow/tests/test_contract_fake_process.uc`) рядом с поддельными провайдерами
WireGuard, а движок, procd, nft и netifd — моки, которые записывают, что
burrow от них попросил.

## Ограничения по времени

Ротация держит блокировку своего инстанса и обещает закончить в пределах
`ROTATE_MAX_RUNTIME` (300 с), включая откат и восстановление WAN
(`burrow/files/usr/share/ucode/burrow/rotate.uc`). Каждая команда на её пути,
которая может ждать сеть или netifd, выполняется с этим дедлайном и убивается
на нём (`burrow.common`, «Commands under a deadline»), а после его истечения
ничего блокирующего не запускается. Две вещи остаются за пределами ограничения:

- локальные чтения netlink через `ip` и `wg show` не ограничены;
- дочерние процессы убитой команды переживают убийство: SIGKILL доходит только
  до прямого потомка, поэтому то, что она запустила (например, вызов ubus за
  `ifup`), может закончиться позже. netifd и так поднимает интерфейсы
  асинхронно; блокировка инстанса упорядочивает решения самого burrow, а не
  работу netifd.

## Память списков серверов

Список серверов хранится в tmpfs строками не более чем по 100 серверов
(`burrow/files/usr/share/ucode/burrow/cachefile.uc`), и каждый читатель
проходит его по строке, оставляя себе только нужное: несколько серверов для
выбора, одну страницу для выбора локации, счётчики по локациям. Одновременно
на роутере идут не больше двух проходов; третий ждёт и после своего ожидания
отказывается как занятый. Скачивается одновременно только один список.

Сколько один читатель добавляет к своему процессу, по
`providers/proton/tests/test_proton_reader.uc` на **синтетическом** списке
Proton, устроенном как настоящий (18 000 логических серверов, 90 стран,
в крупнейшей 2 968 и город на 900; список 7 МБ), на машине сборки, не на роутере:

| читатель | прирост | бюджет в тесте |
|---|---|---|
| подключение, план ротации, закреплённый сервер (крупнейшая страна) | 1,1–1,3 МБ | 3 МБ |
| дерево локаций | 3,9 МБ | 6 МБ |
| одна страница серверов по всем 90 странам | 5,6 МБ | 8 МБ |
| то же без страниц, отклонённое как слишком большое | 8,6 МБ | 12 МБ |
| заголовок списка (демон) | 0 МБ | 1 МБ |

Процесс держит свой пик до выхода (`gc()` в ucode его не снижает): рабочие
процессы демона короткоживущие, rpcd держит не больше самой большой строки
таблицы. Восемь ротаций одновременно, каждая со своим планом, удержали по
1,3 МБ. До этого каждый из этих читателей разбирал список целиком: около 70 МБ
для этого списка и 156 МБ для равномерного списка того же размера.

## Скриншоты

`docs/screenshots/*.png` сняты с настоящей страницы с темой LuCI bootstrap из
OpenWrt v24.10.8; снимает стенд в `luci-app-burrow/tests/browser` (его README
рассказывает, что и зачем он делает):

```sh
cd luci-app-burrow/tests/browser
sh fetch-theme.sh && node render.mjs && node shoot.mjs
```

Нужны Chrome или Chromium (`google-chrome-stable`, либо бинарник как
аргумент: `node shoot.mjs /path/to/chrome`), node 22 или новее и, по желанию,
ImageMagick для оптимизации PNG. Таблицы стилей темы и отрисованные страницы
в репозиторий не попадают.

## Сборка пакетов

Пакеты — обычные пакеты OpenWrt: `burrow`, `luci-app-burrow` и по одному
`burrow-<id>` на каталог в `providers/`. Они содержат только скрипты и данные и
собираются в любом SDK x86/64. CI делает это именно так, для SDK 24.10 (opkg) и
snapshot SDK (apk):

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

`NO_DEPS` — собственный переключатель SDK (`include/subdir.mk`), который
убирает рёбра порядка сборки между пакетами, выводимые SDK из `DEPENDS` (и из
`PKG_BUILD_DEPENDS`). Именно эти рёбра заставляют сборку образа компилировать
зависимости пакета до него самого: для пакета, который линкуется с ними, это
необходимо, а для пакета из одних скриптов это компиляция curl, openssl, ucode,
rpcd, luci-base и всего, что они тянут, из исходников: от нескольких минут до
часа на запуск, ради ничего не нужного при сборке. Без них `.ipk`/`.apk` несёт
ровно тот же `Depends`: это поле пишется из `DEPENDS` при упаковке и
переключателем не затрагивается. `scripts/check-packages.sh` читает его
обратно и сравнивает с ожидаемым набором, поэтому изменение в объявлении
зависимостей не может незаметно потерять одну из них.

Альтернатива — объявить зависимости как `EXTRA_DEPENDS` — сохранила бы поле
`Depends`, но оставила бы их и вне Kconfig: сборка образа делает `select`
`DEPENDS` пакета, и образ, собранный из исходников с таким пакетом, больше не
собирал бы то, что ему нужно. `NO_DEPS` не трогает Makefile и влияет только на
запуск, в который его передали; сборка образа компилирует зависимости точно
как раньше.

В apk SDK подписывает каждый пакет ключом `private-key.pem` в своём корне, и
правило, которое этот файл создаёт, — одно из условий, которые `NO_DEPS`
отбрасывает; отсюда одноразовый ключ, который рецепт создаёт перед
компиляцией, — те же две команды, что выполняет `build.yml`. Workflow фида
вместо этого ставит собственную пару ключей фида, из секретов.

`appversion-check.yml` запускается еженедельно: он сравнивает
закоммиченный `PM_APPVERSION` с апстримом через собственный парсер
стемпера (`--print-upstream`) и открывает один issue, пока они расходятся.

`$UC` — сборка ucode с модулями, нужными офлайн-набору. CI запускает
проверку компиляции и весь набор по разу на каждый ucode, который поставляет
поддерживаемый релиз OpenWrt (`.github/workflows/build.yml`, job `ucode`),
каждый отдельным job с именем релиза:

| Job | Пакет ucode | Коммит апстрима |
|---|---|---|
| OpenWrt 24.10 | `2025.07.18~3f64c808` | `3f64c8089bf3ea4847c96b91df09fbfcaec19e1d` |
| OpenWrt 25.12 | `2026.07.09~b885dd0f` | `b885dd0fe1e974551fb1233ca5f3aa74d80b74d9` |
| OpenWrt snapshots | `2026.10.28~dfc64d41` | `dfc64d41fd720163ac21d9feb9cb224d1a80fd75` |

Они ведут себя по-разному, и код это учитывает, поэтому изменение, которое
трогает бэкенд, проверяют на всех трёх, локально тоже. Чем они отличаются,
перечислено в английской версии этого документа.

Сборка одного из них (`UCODE_COMMIT` из таблицы):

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

Каждый коммит собирают в своём каталоге и прогоняют проверки выше по разу на
каждый `$UC`.
