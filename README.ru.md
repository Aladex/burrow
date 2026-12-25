# burrow: один VPN-клиент для нескольких VPN-сервисов

<p align="center"><img src="docs/mascot.png" alt="Талисман burrow" width="240"></p>

[English](README.md) · **Русский** · [Deutsch](README.de.md)

**Поддерживаются: Proton VPN, NordVPN, Mullvad VPN, AirVPN, AdGuard VPN и
любой WireGuard `.conf`. Другие провайдеры будут добавлены позже.**

burrow — VPN-клиент для OpenWrt, который работает с несколькими провайдерами и
оставляет маршрутизацию, kill switch (аварийное отключение) и DNS под
контролем роутера. Сервисы работают через одно ядро и одну страницу LuCI.
Ядро не зависит от провайдера: оно ведёт инстансы (у каждого свой туннель),
маршрутизацию (весь трафик LAN, выбранные сети или собственная таблица), kill
switch, обработку IPv6, VPN DNS, ротацию серверов, watchdog, проверку того,
что новый туннель действительно пропускает трафик, и кэш списка серверов.
Пакет провайдера добавляет один сервис и приносит туннель, на котором этот
сервис работает: `burrow-proton`, `burrow-nord`, `burrow-mullvad`,
`burrow-airvpn` и `burrow-wireguard` (любой `.conf` WireGuard) поднимают
WireGuard в ядре;
`burrow-adguard` говорит с AdGuard VPN по протоколу TrustTunnel через
открытый клиент TrustTunnel, который burrow сам запускает и изолирует. Инстансы разных
провайдеров работают бок о бок.

> **Неофициальный проект.** burrow не связан с Proton AG, Nord Security,
> Mullvad VPN AB, AdGuard Software Ltd. или AirVPN, не одобрен и не
> поддерживается ими. «Proton», «ProtonVPN», «NordVPN», «NordLynx», «Mullvad
> VPN», «AirVPN», «AdGuard» и «AdGuard VPN» — торговые марки их владельцев;
> здесь они названы только чтобы сказать, что поддерживается. Используйте
> свою учётную запись в каждом сервисе.

![Страница LuCI](docs/screenshots/overview.png)

## Поддерживаемые релизы

OpenWrt 24.10 (opkg), а также OpenWrt 25.12 и snapshots (apk; собраны под
25.12). Пакеты содержат только скрипты и данные, поэтому одной сборки хватает
для любой платформы, — кроме необязательного релея `burrow-relay`: это
компилируемая программа, она собрана под каждую
[архитектуру](docs/installation.ru.md#релей-для-tcp-и-tls-burrow-relay).
На живом роутере пока проверялась только 24.10.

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

**OpenWrt 25.12 и snapshots (apk):**

```sh
wget -O /etc/apk/keys/burrow-apk.pem \
  https://aladex.github.io/burrow/keys/burrow-apk.pem
echo 'https://aladex.github.io/burrow/packages/apk/packages.adb' \
  >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add luci-app-burrow burrow-proton
```

Для `burrow-adguard` сначала нужен ещё один фид, в котором лежит клиент
TrustTunnel: см. [AdGuard VPN](docs/installation.ru.md#adguard-vpn-фид-клиента-trusttunnel)
в Установке. AdGuard VPN пока работал на роутере с OpenWrt 24.10 (opkg); на 25.12 и
снапшотах (apk) он собран, но вживую ещё не проверен.
`burrow-airvpn` требует `burrow` версии 0.4.0 или новее; с сервисом AirVPN он
работал на роутере с OpenWrt 24.10 (opkg).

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

| Пакет | Протокол | Вход | Режимы подключения | IPv6 в туннеле |
|---|---|---|---|---|
| `burrow-proton` | WireGuard | имя пользователя и пароль Proton, из которых браузер сам вычисляет доказательство; код двухфакторной аутентификации, если он включён | Standard, Secure Core, Tor | на серверах, которые его форвардят |
| `burrow-nord` | WireGuard (NordLynx) | access-токен из дашборда Nord Account | Standard, Double VPN, Onion over VPN | нет |
| `burrow-mullvad` | WireGuard | номер аккаунта | Standard, Multihop | на каждом сервере |
| `burrow-airvpn` | WireGuard | API-ключ из Client Area AirVPN | Standard | на каждом сервере, так его объявляет burrow (через туннель пока проверено на двух серверах) |
| `burrow-wireguard` | WireGuard | без входа; импортируется `.conf` WireGuard | Standard (каждый импортированный пир — сервер) | как в файле |
| `burrow-adguard` | TrustTunnel (HTTP/2 или HTTP/3 поверх TLS), через открытый клиент TrustTunnel | код, подтверждённый на странице входа AdGuard | Standard; локация — это город | нет: IPv6 блокируется |

Инстансы Proton VPN и Mullvad VPN могут передавать WireGuard и по TCP (Proton —
ещё и внутри TLS, *Stealth*) — для сетей, которые его блокируют: это медленнее
UDP, не обещает пройти любую блокировку и требует необязательного пакета
`burrow-relay`. См. [Transport](docs/usage.ru.md#transport-wireguard-поверх-tcp-или-tls).

У инстанса WireGuard своя регистрация ключа у своего провайдера, и свой ключ он
сохраняет при смене серверов; ротация меняет только пира. У NordVPN и WireGuard
это один и тот же ключ для всех инстансов одного аккаунта. Инстанс AirVPN
работает через одно устройство аккаунта, которое вы для него выбрали или
создали, и другой инстанс не может пользоваться этим устройством
одновременно с ним; ключ устройства создаёт AirVPN. Удаляет устройство
burrow только по вашей просьбе: кнопкой **Remove device** в списке устройств
аккаунта или галочкой в окне удаления или переноса инстанса. У инстанса AdGuard VPN ключа нет: он подключается с краткосрочными учётными данными аккаунта,
которые burrow сам обновляет, а его сети ещё до запуска туннеля закрыты
файрволом роутера. Аккаунты, которыми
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

- OpenVPN и IKEv2: ни один пакет провайдера их не предлагает.
- Обфусцированные серверы NordVPN и AmneziaWG.
- Mullvad DAITA, квантово-стойкие туннели и его другие виды обфускации
  (Shadowsocks, QUIC, LWO): для этого нужен собственный клиент Mullvad.
  Mullvad Multihop по TCP.
- Ротация ключей устройств Mullvad: burrow хранит ключ устройства и не
  ротирует его.
- AirVPN: проброс портов, обфускация и ротация ключа устройства (burrow
  использует ключ, который AirVPN создал для устройства). Один аккаунт
  AirVPN добавляется в burrow один раз: два аккаунта на странице с одним и
  тем же API-ключом не видят, какие устройства заняты инстансами другого.
- AdGuard VPN: IPv6 через туннель, автоматическая маршрутизация всей LAN
  (инстанс AdGuard VPN ведёт только отмеченные сети), локальные имена роутера
  (`*.lan`) для этих сетей, пока их DNS идёт в AdGuard без вашего
  перенаправления DNS, и выбор конкретного сервера внутри города.
  Остальное перечислено в разделе [Как это устроено](docs/architecture.ru.md#ограничения).

## Документация

- [Установка](docs/installation.ru.md) — подписанный feed пакетов или сборка из исходников
- [Использование](docs/usage.ru.md) — вход, инстансы, локации, ротация
- [Маршрутизация трафика](docs/routing.ru.md) — режимы маршрутизации, kill switch, режимы IPv6
- [Конфигурация](docs/configuration.ru.md) — все параметры `/etc/config/burrow`
- [Командная строка](docs/cli.ru.md) — ubus API, программы, сервисы и логи
- [Как это устроено](docs/architecture.ru.md) — пакеты, два вида туннелей, ключи и учётные данные, безопасность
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

[MIT](LICENSE) — делайте что угодно, только сохраняйте копирайт. Единственное
исключение — [`relay/`](relay/) (пакет `burrow-relay`): он распространяется под
[GPL-3.0-or-later](relay/LICENSE).
