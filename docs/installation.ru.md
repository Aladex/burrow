# Установка

[English](installation.md) · **Русский** · [Deutsch](installation.de.md) · [← README](../README.ru.md)

## Из подписанного feed-репозитория пакетов (рекомендуется)

CI собирает подписанные пакеты для каждого релиза и публикует их на
<https://aladex.github.io/burrow/>. Все они не зависят от архитектуры, кроме
одного — необязательного [`burrow-relay`](#релей-для-tcp-и-tls-burrow-relay), это
компилируемая программа.

**OpenWrt 24.10 (opkg):**

```sh
# ключ usign фида, он же лежит в keys/ репозитория
wget -O /etc/opkg/keys/9e948a869cc83e31 https://aladex.github.io/burrow/keys/9e948a869cc83e31
echo 'src/gz burrow https://aladex.github.io/burrow/packages/opkg' \
  >> /etc/opkg/customfeeds.conf
opkg update
opkg install luci-app-burrow burrow-proton
```

**OpenWrt 25.12 и snapshots (apk):**

```sh
wget -O /etc/apk/keys/burrow-apk.pem \
  https://aladex.github.io/burrow/keys/burrow-apk.pem
echo 'https://aladex.github.io/burrow/packages/apk/packages.adb' \
  >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add luci-app-burrow burrow-proton
```

Добавьте пакеты провайдеров, у которых есть аккаунты: `burrow-nord`,
`burrow-mullvad`, `burrow-airvpn`, `burrow-wireguard`, `burrow-adguard`. `luci-app-burrow`
тянет за собой `burrow`, и каждый пакет провайдера тоже зависит от `burrow`,
так что `opkg install burrow-nord` (или `apk add burrow-nord`) само по себе —
полная установка без LuCI. Остальное, что нужно burrow (WireGuard, `wg`, `ip`,
`curl`, `openssl`, пакет корневых сертификатов, rpcd с модулем ucode, ucode с
модулями `fs`, `math`, `ubus`, `uci` и `uloop`), приходит как зависимости.
`burrow-adguard` тянет ещё клиент TrustTunnel и то, что ему нужно для работы
(`kmod-tun`, `ip-full`, `nftables`); клиент лежит в отдельном фиде, который
надо добавить заранее ([ниже](#adguard-vpn-фид-клиента-trusttunnel)).
`burrow-airvpn` нужен `burrow` версии 0.4.0 или новее, и больше ничего.
`burrow-proton`, `burrow-mullvad` и `burrow-relay` требуют `burrow` 0.5.0 или
новее, `luci-app-burrow` 0.5.1 — `burrow` 0.5.1 или новее; при обновлении или
установке любого из них `burrow` обновляется вместе с ним.

Сетям, которые работают через Wi-Fi, нужен `ucode-mod-nl80211`: через него
burrow спрашивает ядро, работает ли интерфейс Wi-Fi точкой доступа. В образах
OpenWrt для устройств с Wi-Fi он есть. Без него инстанс AdGuard VPN не берёт
сеть, которая работает через Wi-Fi, и объясняет почему
(`… is a Wi-Fi device whose mode cannot be read: the ucode nl80211 module
(ucode-mod-nl80211) is not installed`); `opkg install ucode-mod-nl80211`
(или `apk add ucode-mod-nl80211`) это исправляет.

После установки выйдите из LuCI и войдите снова, затем откройте **VPN → burrow**.

Инстанс AdGuard VPN можно подключать сразу после установки, без перезапуска
сети и без перезагрузки: burrow сам создаёт устройство туннеля и ставит на
него адрес и маршруты. При обновлении с более ранней сборки, в которой
интерфейсы AdGuard VPN использовали собственный протокол (`proto burrowtun`),
эти интерфейсы преобразуются, а конфигурация сети перечитывается
(`network reload`, не перезапуск).

## AdGuard VPN: фид клиента TrustTunnel

`burrow-adguard` запускает AdGuard VPN через открытый клиент TrustTunnel,
пакет `trusttunnel-client`. Его нет ни в фидах OpenWrt, ни в фиде burrow: он
лежит в собственном подписанном фиде проекта TrustTunnel на
<https://trusttunnel.github.io/TrustTunnelOpenWrt/>, собранном для `x86_64`,
`aarch64`, `arm` (v7/v8), `mips` и `mipsel`. Добавьте этот фид до установки
`burrow-adguard`. Команды ниже делают с менеджером пакетов то же, что
`install.sh` проекта, но больше ничего не ставят.
AdGuard VPN пока работал на роутере с OpenWrt 24.10 (opkg); на 25.12 и
снапшотах (apk) он собран, но вживую ещё не проверен.

**OpenWrt 24.10 (opkg).** Пакеты opkg собраны под 22.03.7 и работают на
24.10; каталог — это архитектура пакетов (`DISTRIB_ARCH` в
`/etc/openwrt_release`, например `aarch64_cortex-a53`):

```sh
. /etc/openwrt_release
TT=https://trusttunnel.github.io/TrustTunnelOpenWrt/releases/22.03.7/packages/$DISTRIB_ARCH/trusttunnel
echo "src/gz trusttunnel $TT" >> /etc/opkg/customfeeds.conf
# opkg ищет ключ фида по его отпечатку usign
wget -O /tmp/trusttunnel.pub "$TT/opkg-key.pub"
cp /tmp/trusttunnel.pub "/etc/opkg/keys/$(usign -F -p /tmp/trusttunnel.pub)"
opkg update
opkg install burrow-adguard luci-app-burrow
```

**OpenWrt 25.12 и snapshots (apk).** Пакеты apk собраны под 25.12.5; каталог —
это архитектура из `/etc/apk/arch`:

```sh
TT=https://trusttunnel.github.io/TrustTunnelOpenWrt/releases/25.12.5/packages/$(cat /etc/apk/arch)/trusttunnel
wget -O /etc/apk/keys/trusttunnel.pub "$TT/key-build.pub"
echo "$TT/packages.adb" > /etc/apk/repositories.d/trusttunnel.list
apk update
apk add burrow-adguard luci-app-burrow
```

В том же фиде есть `trusttunnel` и `luci-app-trusttunnel` — собственный
сервис проекта для этого клиента. **Не ставьте их рядом с burrow:** у этого
сервиса своя маршрутизация, своя зона файрвола и свои перезапуски, и они
воюют с burrow. `burrow-adguard` объявляет конфликт, а если `trusttunnel` всё
же установлен, burrow не запускает туннель AdGuard VPN и объясняет почему на
карточке состояния:
`the trusttunnel package is installed (…); it runs the same client with
routing and a firewall of its own, which conflict with burrow's: remove it
(opkg remove trusttunnel, or apk del trusttunnel)`. Удалите его (и
`luci-app-trusttunnel`), и burrow запустит туннель при следующем проходе.

## Релей для TCP и TLS: burrow-relay

`burrow-relay` передаёт WireGuard инстанса по TCP или TLS
([Transport](usage.ru.md#transport-wireguard-поверх-tcp-или-tls)). Он нужен только инстансу с
транспортом, отличным от UDP, и ни один пакет от него не зависит, поэтому он
ставится вручную. Это компилируемая программа: пакет весит 2,3–2,6 МБ и после
установки занимает 5,5–6,8 МБ флеш-памяти — слишком много для роутера, где её
совсем мало. Лицензия — GPL-3.0-or-later; остальной burrow — MIT.

Сначала добавьте ключ и фид burrow, как описано выше.

**OpenWrt 24.10 (opkg).** У релея свой фид для каждой архитектуры:

```sh
. /etc/openwrt_release
url=https://aladex.github.io/burrow/packages/opkg-relay/$DISTRIB_ARCH
grep -q '^src/gz burrow_relay ' /etc/opkg/customfeeds.conf ||
	{ wget -q -O /dev/null "$url/Packages.gz" && printf '\nsrc/gz burrow_relay %s\n' "$url" >> /etc/opkg/customfeeds.conf; }
opkg update
opkg install burrow-relay
```

На архитектуре без сборки строка не добавляется, а `opkg install` заканчивается
сообщением `Unknown package 'burrow-relay'`. Не добавляйте строку туда вручную:
после этого каждый `opkg update` будет завершаться ошибкой.

**OpenWrt 25.12 и snapshots (apk).** Релей лежит в общем фиде burrow:

```sh
url=https://aladex.github.io/burrow/packages/apk/packages.adb
grep -qxF "$url" /etc/apk/repositories.d/customfeeds.list || printf '\n%s\n' "$url" >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add burrow-relay
```

Сборок нет для `arm_fa526`, `armeb_xscale`, `powerpc_464fp`, `powerpc_8548` и
`powerpc64_e5500` (вашу архитектуру показывает
`. /etc/openwrt_release; echo $DISTRIB_ARCH`). Сборке для LoongArch по
документации Go нужен процессор LA364 или новее; на более старых LA264 она не
проверялась.

## Что попадает на роутер

- `/etc/config/burrow` — настройки, одна секция `config instance` на туннель
  ([Конфигурация](configuration.ru.md)). Это conffile: обновление его
  сохраняет, а правка — ваша.
- `/usr/bin/burrow-service` — демон, который procd запускает как сервис
  `burrow`; одноразовые воркеры `burrow-apply`, `burrow-rotate`,
  `burrow-cache-update`, `burrow-uplink` ([Командная строка](cli.ru.md)); и
  `burrow-instance-owners`, который запускает скрипт миграции конфигурации,
  чтобы узнать, какие интерфейсы принадлежат инстансам.
- `/usr/share/rpcd/ucode/burrow.uc` — объект ubus `burrow`, к которому
  обращаются страница и скрипты.
- `/etc/burrow/` — рабочие секреты, только для root: сессия и токены каждого
  провайдера, регистрации ключей. Создаётся при первом использовании,
  переживает sysupgrade (`/lib/upgrade/keep.d/burrow`) и удаляется вместе с
  пакетом.
- Для процессных туннелей (AdGuard VPN), в ядре: пользователь и группа
  `burrowtun`, от которых работают движки (их добавляет менеджер пакетов на
  каждом роутере с burrow, есть там такой туннель или нет);
  `/usr/libexec/burrow-publish`, который загружает их защиты и сообщает procd,
  какие движки запускать; `/etc/init.d/burrow-tunnel`, который при загрузке
  ставит защиты раньше, чем поднимется сеть, а затем создаёт устройства
  туннелей; и `/usr/libexec/burrow-tun`, который создаёт устройство туннеля и
  ставит на него адрес и маршруты (netifd лишь поднимает на нём интерфейс как
  `proto none`). На роутере без процессных туннелей они ничего не делают: ни
  таблицы файрвола, ни устройства, ни процесса.
- `luci-app-burrow` — страница в **VPN → burrow**, её пункт меню и права
  доступа.
- `burrow-relay`, если установлен, — `/usr/libexec/burrow-relay` и
  пользователь и группа `burrowrelay`, от имени которых он работает. Своей
  конфигурации и init-скрипта у него нет: burrow запускает его под procd как
  сервис `burrow-relays`, по одному процессу на каждый инстанс, которому он
  нужен.
- Каждый пакет провайдера — его модуль в
  `/usr/share/ucode/burrow/provider/<id>.uc` и его плагин LuCI в
  `/www/luci-static/resources/burrow/provider/`.

## Из исходников

Пакеты — обычные пакеты OpenWrt: `burrow`, по одному `burrow-<id>` на каталог в
`providers/` и `luci-app-burrow`; `burrow-relay` (`relay/`) устроен иначе: его
программа собирается Go вне SDK, а пакет только перевозит её (`relay/Makefile`,
`scripts/relay-binaries.sh`). Соберите их из корня checkout'а SDK OpenWrt для
24.10 или 25.12 так же, как это делает CI (команды фидов идут в подоболочке,
чтобы копии ниже, относительные к checkout'у, находили исходники):

```sh
SDK=/path/to/openwrt-sdk-...
(cd "$SDK" && ./scripts/feeds update -a)
cp -r burrow "$SDK/package/burrow"
cp -r providers/proton "$SDK/package/burrow-proton"
cp -r providers/nord "$SDK/package/burrow-nord"
cp -r providers/mullvad "$SDK/package/burrow-mullvad"
cp -r providers/airvpn "$SDK/package/burrow-airvpn"
cp -r providers/wireguard "$SDK/package/burrow-wireguard"
cp -r providers/adguard "$SDK/package/burrow-adguard"
# Stamps the current Proton client version into the copy being packaged
providers/proton/stamp-appversion.sh \
  "$SDK/package/burrow-proton/files/usr/share/ucode/burrow/provider/proton/api.uc"
cp -r luci-app-burrow "$SDK/feeds/luci/applications/luci-app-burrow"
# Only now does defconfig see the packages; one copied after it is not built
(cd "$SDK" && ./scripts/feeds update -i luci && ./scripts/feeds install -a)
# burrow-adguard depends on trusttunnel-client from the TrustTunnel feed,
# pinned to the commit CI builds with; only that package of it is installed
echo 'src-git trusttunnel https://github.com/TrustTunnel/TrustTunnelOpenWrt.git^947aace7677924b30269c19c56f7ad4b8ccff0df' \
  >> "$SDK/feeds.conf.default"
(cd "$SDK" && ./scripts/feeds update trusttunnel && ./scripts/feeds install trusttunnel-client && make defconfig)
# An apk build signs every package with private-key.pem in the SDK root
openssl ecparam -name prime256v1 -genkey -noout -out "$SDK/private-key.pem"
openssl ec -in "$SDK/private-key.pem" -pubout -out "$SDK/public-key.pem"
# jsmin, which luci.mk minifies the page with
make -C "$SDK" package/feeds/luci/luci-base/host/compile NO_DEPS=1
make -C "$SDK" package/burrow/compile package/burrow-proton/compile \
  package/burrow-nord/compile package/burrow-mullvad/compile \
  package/burrow-airvpn/compile package/burrow-wireguard/compile \
  package/burrow-adguard/compile package/luci-app-burrow/compile NO_DEPS=1 V=s
```

Полный рецепт, включая то, почему сборка идёт с `NO_DEPS`, и проверку пакетов,
которую CI делает после, — в [Разработке](development.ru.md). Из-за `NO_DEPS`
не собирается и `trusttunnel-client`: на роутер он приходит из фида
TrustTunnel ([выше](#adguard-vpn-фид-клиента-trusttunnel)). Поставьте
результат на роутер:

```sh
opkg install ./burrow_*.ipk ./burrow-proton_*.ipk ./luci-app-burrow_*.ipk   # 24.10
apk add --allow-untrusted ./burrow-*.apk ./burrow-proton-*.apk ./luci-app-burrow-*.apk   # snapshots (apk)
```

Пакет, собранный так, подписан одноразовым ключом, созданным выше, которого
роутер не знает; `--allow-untrusted` говорит apk принять это.

## Обновление и удаление

Обновление сохраняет `/etc/config/burrow`, `/etc/burrow` и всё, что пакет
записал в `/etc/config/network`, `/etc/config/firewall` и `/etc/config/dhcp`.
Свои миграции конфигурации burrow выполняет при обновлении пакета (после
обновления прошивки — при первой загрузке), до старта сервиса.

Удаление `burrow` возвращает роутер в то состояние, в котором он был до него:
всё, что пакет создал и отметил как своё, уходит вместе с ним — зона файрвола
с её forwarding и правилами (kill switch и блок IPv6 включены), правила и
маршруты steered-режима, интерфейсы WireGuard и их пиры, подмена DNS; у
инстансов AdGuard VPN ещё и их движки, их TUN-устройства, собственная таблица
файрвола burrow `inet burrow` и пользователь движков `burrowtun`, — после
чего файрвол и сеть перезагружаются один раз. Созданные вами объекты не
трогаются, и заданный вами `tunlink` остаётся. `/etc/config/burrow` тоже
остаётся (это conffile; удалите его вручную, если хотите начать с чистого
листа), а `/etc/burrow` уходит вместе с пакетом, так что переустановка означает
новый вход.

Переустановка той же версии — не удаление. `opkg install --force-reinstall
burrow` сначала запускает скрипты удаления пакета, а потом ставит его заново;
burrow это распознаёт и ведёт себя как при обновлении, так что ничего не
откатывается и ничего не теряется, как бы ни назывался файл пакета и даже если
опция задана в `opkg.conf`. Если установка после этого не удалась, программ
burrow на роутере нет, а его данные и настроенные туннели, правила файрвола и
маршруты остаются: чтобы продолжить, установите пакет ещё раз, а если они не
нужны, после этого удалите его. Версии до 0.5.0 включительно распознают
принудительную переустановку только по собственному имени пакета (`burrow` или
`burrow_*.ipk`) и по опции в командной строке, иначе удаляют всё. `apk fix
--reinstall burrow` в apk запускает скрипты обновления и тоже всё сохраняет.

Если удаление не удалось, оно говорит почему — какой файл не удалось
сохранить, какой демон не принял перезагрузку, — и его можно просто повторить,
пока пакет ещё стоит. Неудача не откатывает то, что удаление уже сохранило
или загрузило; повтор доделывает остальное. Что означает неудача, зависит от
того, где она произошла.

Файл конфигурации, который не удалось сохранить (`/etc/config/firewall`,
`network` или `dhcp`), останавливает удаление на этом: после него ничего не
сохраняется и ничего не перезагружается, поэтому работающий роутер в точности
как прежде — туннели и kill switch остаются вместе. Если роутер
перезагрузится до повтора, причём файрвол был сохранён, а сеть — нет, у LAN
может не быть интернета, пока удаление не будет выполнено снова, — или, если
экземпляр маршрутизирует весь трафик LAN, интернет может идти через WAN в
обход туннеля: kill switch ушёл вместе с файрволом. Сам роутер остаётся
доступен из LAN.

Демон, не принявший перезагрузку (файрвол, netifd или odhcpd), — другой
случай. К этому моменту все файлы уже сохранены, очистка лежит на диске, и
остальные демоны могли уже загрузить свою часть этой очистки: работающий
роутер уже частично очищен, а не как прежде, и у LAN может пропасть интернет,
пока удаление не будет выполнено снова и отказавшая перезагрузка не пройдёт.
Запись в `rt_tables`, которую не удалось убрать, тоже делает удаление
неудачным: всё остальное уже сохранено и перезагружено, а повтор убирает и
её.

Пока удаление не повторено, burrow остаётся остановленным, в том числе после
перезагрузки роутера. Сети, которые защищает инстанс AdGuard VPN, всё это
время отрезаны: его движок не работает (работающий останавливается при
следующем сетевом событии), ничего из этих сетей не пересылается, а роутер
отказывает им в DNS-запросах. Запуск службы (`/etc/init.d/burrow start`) —
это решение оставить пакет: туннели вернутся сами.

## Корневая файловая система не принадлежит root

Файлы движка AdGuard VPN и собственное приватное состояние burrow хранит в
каталогах, которые может менять только root, и проверяет каждый из них,
включая `/`, прежде чем на него положиться. Образы сборки сообщества и
восстановленные бэкапы часто оставляют корневую файловую систему (в OpenWrt —
верхний каталог overlay, смонтированного в `/`) во владении uid того, кто их
собирал. burrow с этим соглашается, если ни у одной учётной записи, ни у
одного диапазона подчинённых uid и ни у одного запущенного процесса на роутере
этого uid нет: тогда никто на роутере не может от него действовать. Если такой
есть, burrow не запускает движок (удаление пакета отказывает по той же
причине) и называет исправление, например `/ is not owned by root but by uid
1000, which the account … has, and whoever acts as it can replace what is
under it: give it to root: chown 0:0 / (/ is an overlay: that changes the
owner of its upper directory /overlay/upper)`. Выполните то, что он называет:

```sh
chown 0:0 /
```

Отдайте root сам `/`, а не верхний каталог оверлея: если поменять его при
смонтированном оверлее, верхний каталог сразу числится за root, а прежний
владелец ещё один раз может изменить `/`.

## Если стояли protonvpn-wireguard или nordvpn-wireguard

Сначала удалите старые пакеты:

```sh
opkg remove luci-app-protonvpn protonvpn-wireguard      # OpenWrt 24.10
opkg remove luci-app-nordvpn nordvpn-wireguard
apk del luci-app-protonvpn protonvpn-wireguard          # snapshots (apk)
apk del luci-app-nordvpn nordvpn-wireguard
```

burrow не переносит их настройки: войдите заново и настройте инстансы.
