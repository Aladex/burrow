# Установка

[English](installation.md) · **Русский** · [Deutsch](installation.de.md) · [← README](../README.ru.md)

## Из подписанного feed-репозитория пакетов (рекомендуется)

CI собирает подписанные, архитектурно-независимые пакеты для каждого релиза и
публикует их на <https://aladex.github.io/burrow/>.

**OpenWrt 24.10 (opkg):**

```sh
# ключ usign фида, он же лежит в keys/ репозитория
wget -O /etc/opkg/keys/9e948a869cc83e31 https://aladex.github.io/burrow/keys/9e948a869cc83e31
echo 'src/gz burrow https://aladex.github.io/burrow/packages/opkg' \
  >> /etc/opkg/customfeeds.conf
opkg update
opkg install luci-app-burrow burrow-proton
```

**OpenWrt snapshots (apk):**

```sh
wget -O /etc/apk/keys/burrow-apk.pem \
  https://aladex.github.io/burrow/keys/burrow-apk.pem
echo 'https://aladex.github.io/burrow/packages/apk/packages.adb' \
  >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add luci-app-burrow burrow-proton
```

Добавьте пакеты провайдеров, у которых есть аккаунты: `burrow-nord`,
`burrow-mullvad`, `burrow-wireguard`. `luci-app-burrow` тянет за собой `burrow`,
и каждый пакет провайдера тоже зависит от `burrow`, так что `opkg install
burrow-nord` (или `apk add burrow-nord`) само по себе — полная установка без
LuCI. Остальное, что нужно burrow (WireGuard, `wg`, `ip`, `curl`, `openssl`,
пакет корневых сертификатов, rpcd с модулем ucode, ucode с модулями `fs`,
`math`, `ubus`, `uci` и `uloop`), приходит как зависимости.

После установки выйдите из LuCI и войдите снова, затем откройте **VPN → burrow**.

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
- `luci-app-burrow` — страница в **VPN → burrow**, её пункт меню и права
  доступа.
- Каждый пакет провайдера — его модуль в
  `/usr/share/ucode/burrow/provider/<id>.uc` и его плагин LuCI в
  `/www/luci-static/resources/burrow/provider/`.

## Из исходников

Пакеты — обычные пакеты OpenWrt: `burrow`, по одному `burrow-<id>` на каталог
в `providers/` и `luci-app-burrow`. Соберите их из корня checkout'а SDK OpenWrt
для 24.10 или snapshots так же, как это делает CI (команды фидов идут в
подоболочке, чтобы копии ниже, относительные к checkout'у, находили исходники):

```sh
SDK=/path/to/openwrt-sdk-...
(cd "$SDK" && ./scripts/feeds update -a)
cp -r burrow "$SDK/package/burrow"
cp -r providers/proton "$SDK/package/burrow-proton"
cp -r providers/nord "$SDK/package/burrow-nord"
cp -r providers/mullvad "$SDK/package/burrow-mullvad"
cp -r providers/wireguard "$SDK/package/burrow-wireguard"
# Stamps the current Proton client version into the copy being packaged
providers/proton/stamp-appversion.sh \
  "$SDK/package/burrow-proton/files/usr/share/ucode/burrow/provider/proton/api.uc"
cp -r luci-app-burrow "$SDK/feeds/luci/applications/luci-app-burrow"
# Only now does defconfig see the packages; one copied after it is not built
(cd "$SDK" && ./scripts/feeds update -i luci && ./scripts/feeds install -a && make defconfig)
# An apk build signs every package with private-key.pem in the SDK root
openssl ecparam -name prime256v1 -genkey -noout -out "$SDK/private-key.pem"
openssl ec -in "$SDK/private-key.pem" -pubout -out "$SDK/public-key.pem"
# jsmin, which luci.mk minifies the page with
make -C "$SDK" package/feeds/luci/luci-base/host/compile NO_DEPS=1
make -C "$SDK" package/burrow/compile package/burrow-proton/compile \
  package/burrow-nord/compile package/burrow-mullvad/compile \
  package/burrow-wireguard/compile package/luci-app-burrow/compile NO_DEPS=1 V=s
```

Полный рецепт, включая то, почему сборка идёт с `NO_DEPS`, и проверку пакетов,
которую CI делает после, — в [Разработке](development.ru.md). Поставьте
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
маршруты steered-режима, интерфейсы WireGuard и их пиры, подмена DNS, — после
чего файрвол и сеть перезагружаются один раз. Созданные вами объекты не
трогаются, и заданный вами `tunlink` остаётся. `/etc/config/burrow` тоже
остаётся (это conffile; удалите его вручную, если хотите начать с чистого
листа), а `/etc/burrow` уходит вместе с пакетом, так что переустановка означает
новый вход.

Переустановка той же версии — не удаление. `opkg install --force-reinstall
burrow` сначала запускает скрипты удаления пакета, а потом ставит его заново;
burrow это распознаёт и ведёт себя как при обновлении, так что ничего не
откатывается и ничего не теряется. Распознаётся только опция в командной
строке, а не заданная в `opkg.conf` (`option force_reinstall`): тогда это было
бы полное удаление. `apk fix --reinstall burrow` в apk запускает скрипты
обновления и тоже всё сохраняет.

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

## Если стояли protonvpn-wireguard или nordvpn-wireguard

Сначала удалите старые пакеты:

```sh
opkg remove luci-app-protonvpn protonvpn-wireguard      # OpenWrt 24.10
opkg remove luci-app-nordvpn nordvpn-wireguard
apk del luci-app-protonvpn protonvpn-wireguard          # snapshots (apk)
apk del luci-app-nordvpn nordvpn-wireguard
```

burrow не переносит их настройки: войдите заново и настройте инстансы.
