# burrow: один WireGuard-клиент для нескольких VPN-сервисов

<p align="center"><img src="docs/mascot.png" alt="Талисман burrow" width="240"></p>

[English](README.md) · **Русский** · [Deutsch](README.de.md)

**Поддерживаются: Proton VPN, NordVPN, Mullvad VPN и любой WireGuard `.conf`.
Другие провайдеры будут добавлены позже.**

burrow — WireGuard-клиент для OpenWrt, который работает с несколькими VPN-сервисами
через одно ядро и одну страницу LuCI. Ядро не зависит от провайдера: оно ведёт
инстансы (у каждого свой интерфейс WireGuard и свой ключ), маршрутизацию (весь
трафик LAN, выбранные сети или собственная таблица), kill switch (аварийное
отключение), обработку IPv6, ротацию серверов, watchdog, проверку handshake и
кэш списка серверов. Пакет провайдера добавляет один сервис: `burrow-proton`,
`burrow-nord`, `burrow-mullvad` или `burrow-wireguard` для любого `.conf`
WireGuard. Инстансы разных провайдеров работают бок о бок.

> **Неофициальный проект.** burrow не связан с Proton AG, Nord Security или
> Mullvad VPN AB, не одобрен и не поддерживается ими. «Proton», «ProtonVPN»,
> «NordVPN», «NordLynx» и «Mullvad VPN» — торговые марки их владельцев; здесь
> они названы только чтобы сказать, что поддерживается. Используйте свою
> учётную запись в каждом сервисе.

![Страница LuCI](docs/screenshots/overview.png)

## Поддерживаемые релизы

OpenWrt 24.10 (opkg) и OpenWrt snapshots (apk). Пакеты содержат только
скрипты и данные, поэтому одной сборки хватает для любой платформы. OpenWrt
25.x (apk) предположительно работает, но не проверялся.

## Быстрый старт

CI собирает подписанные пакеты для каждого релиза и публикует их на
<https://aladex.github.io/burrow/>.

**OpenWrt 24.10 (opkg):**

```sh
# ключ usign фида, он же лежит в keys/ этого репозитория
wget -O /etc/opkg/keys/9e948a869cc83e31 https://aladex.github.io/burrow/keys/9e948a869cc83e31
echo 'src/gz burrow https://aladex.github.io/burrow/packages/opkg' \
  >> /etc/opkg/customfeeds.conf
opkg update
opkg install luci-app-burrow burrow-proton      # и любые другие пакеты провайдеров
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

После установки выйдите из LuCI и войдите снова, затем откройте **VPN → burrow**.
На вкладке **Providers** нажмите **+ Add account**, выберите провайдера и имя
аккаунта и войдите, как он попросит (для WireGuard импортируйте `.conf` в строке
нового аккаунта). На вкладке **Instances** нажмите **Add instance**, задайте
имя, выберите этот аккаунт и локации. Затем выберите, что пойдёт через него, в
разделе **Traffic routing**: отметьте **Route all LAN traffic through the VPN**
или нужные сети в **Steered networks**. Пока вы этого не сделали, через
инстанс ничего не идёт, и карточка состояния об этом говорит. Нажмите
**Save and reconnect**.
Без LuCI поставьте только `burrow` и
пакет провайдера и работайте через [Конфигурацию](docs/configuration.ru.md) и
[Командную строку](docs/cli.ru.md).
`opkg install --force-reinstall burrow` сохраняет конфигурацию, ключи и
состояние, как обновление; см. [Обновление и удаление](docs/installation.ru.md#обновление-и-удаление).

Для собственной сборки см. [Установку](docs/installation.ru.md).

## Пакеты провайдеров

| Пакет | Вход | Режимы подключения | IPv6 в туннеле |
|---|---|---|---|
| `burrow-proton` | имя пользователя и пароль Proton, из которых браузер сам вычисляет доказательство; код двухфакторной аутентификации, если он включён | Standard, Secure Core, Tor | на серверах, которые его форвардят |
| `burrow-nord` | access-токен из дашборда Nord Account | Standard, Double VPN, Onion over VPN | нет |
| `burrow-mullvad` | номер аккаунта | Standard, Multihop | на каждом сервере |
| `burrow-wireguard` | без входа; импортируется `.conf` WireGuard | Standard (каждый импортированный пир — сервер) | как в файле |

У каждого инстанса своя регистрация ключа у своего провайдера, и свой ключ он
сохраняет при смене серверов; ротация меняет только пира. У NordVPN и WireGuard
это один и тот же ключ для всех инстансов одного аккаунта. Аккаунты, которыми
вы пользуетесь, добавляются на вкладке Providers, при необходимости несколько
у одного сервиса (до восьми на роутер); каждый инстанс работает с одним из
них, и инстансы одного аккаунта делят его вход и список серверов.

## Если у вас стоят protonvpn-wireguard или nordvpn-wireguard

Сначала удалите старые пакеты, потом ставьте burrow:

```sh
opkg remove luci-app-protonvpn protonvpn-wireguard      # OpenWrt 24.10
opkg remove luci-app-nordvpn nordvpn-wireguard
```

```sh
apk del luci-app-protonvpn protonvpn-wireguard          # snapshots (apk)
apk del luci-app-nordvpn nordvpn-wireguard
```

Выполните ту пару команд, что соответствует установленному у вас. Их feed-строки
тоже можно убрать из `/etc/opkg/customfeeds.conf` или
`/etc/apk/repositories.d/customfeeds.list`.

burrow не импортирует их настройки. Он не читает `/etc/config/protonvpn` и
`/etc/config/nordvpn`, и ничего из старой установки не используется: войдите
заново, добавьте инстанс на каждый туннель, который у вас был, и заново
настройте его локации и маршрутизацию. Эти два файла можно удалить.

## Не поддерживается

- OpenVPN и IKEv2: burrow говорит только по WireGuard.
- Proton Stealth, обфусцированные серверы NordVPN.
- Mullvad DAITA, квантово-стойкие туннели и обфускация (Shadowsocks, QUIC,
  LWO): для этого нужен собственный клиент Mullvad.
- Ротация ключей устройств Mullvad: burrow хранит ключ устройства и не
  ротирует его.

## Документация

- [Установка](docs/installation.ru.md) — подписанный feed пакетов или сборка из исходников
- [Использование](docs/usage.ru.md) — вход, инстансы, локации, ротация
- [Маршрутизация трафика](docs/routing.ru.md) — режимы маршрутизации, kill switch, режимы IPv6
- [Конфигурация](docs/configuration.ru.md) — все параметры `/etc/config/burrow`
- [Командная строка](docs/cli.ru.md) — ubus API, программы, сервисы и логи
- [Как это устроено](docs/architecture.ru.md) — пакеты, ключи, безопасность
- [Контракт провайдера](docs/provider-contract.md) — что должен пакет провайдера
- [Разработка](docs/development.ru.md) — тесты и CI

## Связанные проекты

- [protonvpn-wg-luci](https://github.com/Aladex/protonvpn-wg-luci) и
  [nordvpn-luci](https://github.com/Aladex/nordvpn-luci): два пакета под один
  сервис, из которых вырос burrow.

## Поддержать

<p align="center"><a href="https://ko-fi.com/burrowwrt"><img src="docs/donate.png" alt="Поддержать burrow на Ko-fi" width="200"></a></p>

burrow делается в свободное время. Если он вам пригодился, можно поддержать
разработку на [Ko-fi](https://ko-fi.com/burrowwrt).

## Лицензия

[MIT](LICENSE) — делайте что угодно, только сохраняйте копирайт.
