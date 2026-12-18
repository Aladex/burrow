# Командная строка

[English](cli.md) · **Русский** · [Deutsch](cli.de.md) · [← README](../README.ru.md)

## ubus API

Все методы принадлежат объекту `burrow`. Методы чтения ничего не изменяют;
секреты никогда не возвращаются. Права доступа приложения LuCI дают методы
чтения сессиям только для чтения, а методы записи — сессиям с правом записи; из
командной строки, от root, открыты все.

Сессии, списки серверов и параметры провайдера принадлежат **аккаунту**
(`config account` в `/etc/config/burrow`; у одного провайдера на роутере их
может быть несколько). Метод, который работает с аккаунтом, принимает
`account`. Если он не задан, используется аккаунт инстанса `instance`;
`provider` вместо него называет аккаунт провайдера, пока он у провайдера ровно
один, и отклоняется с `code: 'invalid_input'`, когда их несколько
(`no_account`, когда нет ни одного).

Инстанса по умолчанию нет: метод, который работает с инстансом, требует
`instance`, а без него отвечает `code: 'invalid_input'` с ошибкой, которая так
и говорит; несуществующий инстанс — это `no such instance`. В примерах
используется инстанс с именем `home`.

```bash
ubus call burrow status '{"instance":"home"}'   # состояние одного инстанса в рантайме
ubus call burrow instances                 # состояние всех настроенных инстансов
ubus call burrow providers                 # установленные провайдеры и то, что они предлагают
ubus call burrow accounts                  # аккаунты: провайдер, имя, инстансы, уровень тарифа
ubus call burrow create_account '{"provider":"proton","label":"Home"}'   # возвращает его id, например proton1
ubus call burrow rename_account '{"account":"proton1","label":"Family"}'
ubus call burrow delete_account '{"account":"proton2"}'  # выходит из аккаунта у сервиса; отклоняется, пока его использует инстанс
ubus call burrow session_state '{"account":"proton1"}'   # вход выполнен? до когда? что спросят
ubus call burrow login '{"account":"nord1","payload":{"token":"<64 hex>"}}'
ubus call burrow login '{"account":"proton1","payload":{"step":"info","username":"..."}}'
ubus call burrow login '{"account":"proton1","payload":{"step":"proof",...}}'   # ретрансляция SRP
ubus call burrow login '{"account":"proton1","payload":{"step":"totp","code":"123456"}}'
ubus call burrow refresh_session '{"account":"proton1"}'  # обновить сессию сейчас
ubus call burrow logout '{"account":"proton1"}'          # все инстансы аккаунта остановлены, сессия забыта (ниже)
ubus call burrow account '{"account":"proton1"}'         # тариф, устройства — где у провайдера есть аккаунт
ubus call burrow devices '{"account":"mullvad1"}'        # где провайдер ограничивает устройства
ubus call burrow remove_device '{"account":"mullvad1","id":"<device id>"}'
ubus call burrow locations '{"account":"nord1"}'        # кэшированное дерево стран и городов, как его видит тариф этого аккаунта
ubus call burrow servers '{"account":"proton1","locations":["ch","nl-amsterdam"],"hop_mode":"standard"}'
ubus call burrow refresh_locations '{"account":"proton1"}'   # асинхронное обновление списка серверов
ubus call burrow refresh_status '{"account":"proton1"}'      # ход этого обновления
ubus call burrow external_ip '{"instance":"home"}'       # публичный IP, видимый через туннель
ubus call burrow key_renew '{"instance":"home"}'         # продлить регистрацию ключа сейчас
ubus call burrow apply '{"instance":"home"}'             # перестроить пира, поднять туннель; ждёт
ubus call burrow apply_start '{"instance":"home"}'       # то же отдельно; возвращается сразу
ubus call burrow apply_status                          # ход и результат этого подключения
ubus call burrow rotate_now '{"instance":"home"}'       # разовая ротация
ubus call burrow disconnect '{"instance":"home"}'       # инстанс выключен, туннель вниз, маршрутизация отпущена
ubus call burrow clear_credentials '{"instance":"home"}' # ключ и регистрация удалены, настройки остались (ниже)
ubus call burrow create_instance '{"instance":"media","account":"nord1"}'
ubus call burrow set_instance_account '{"instance":"media","account":"nord2","preview":true}'  # что изменит перенос
ubus call burrow set_instance_account '{"instance":"media","account":"nord2","confirm":{"vpn_dns":"off"}}'
ubus call burrow delete_instance '{"instance":"media"}'  # туннель, регистрация, интерфейс и секция
ubus call burrow provider_rpc '{"account":"proton1","method":"client_versions"}'
ubus call burrow provider_rpc_write '{"account":"wireguard1","method":"...","args":{...}}'
ubus call burrow set_provider_options '{"account":"proton1","values":{"app_version":""}}'
```

`login` передаёт payload провайдеру без изменений и возвращает его результат:
`{ ok }`, `{ ok: false, next: { step, data } }`, когда нужен ещё шаг (код
двухфакторной аутентификации Proton), или `{ ok: false, error, code }` с одним
из кодов контракта (`not_logged_in`, `bad_credentials`, `second_factor`,
`rate_limited`, `network`, `client_rejected` и т. д.). `provider_rpc` и
`provider_rpc_write` ведут к собственным методам провайдера на чтение и запись,
как их объявляет его пакет: `client_versions` (что выпустил официальный клиент)
и `app_version` (встроенное и настроенное значение) у Proton — методы чтения;
`import` и `remove` (запись) и `list` (чтение) у WireGuard управляют
импортированными файлами `.conf`; `devices_detail` (чтение: каждое устройство
с его состоянием и инстансом этого роутера, который им пользуется),
`create_device`, `rename_device` (`{ id, name }`) и `restore_device`
(`{ id }`) (запись) у AirVPN управляют устройствами аккаунта, а удаляет
устройство `remove_device` выше. `set_provider_options` записывает параметры
провайдера аккаунта с областью `account` в его секцию (имена без префикса
`<provider>_`; пустое значение возвращает значение по умолчанию) и применяет
их: параметр, который провайдер не объявляет, параметр инстанса или значение,
которое не проходит объявление или проверку самого провайдера, отклоняют всю
запись с `code: 'invalid_input'` и `option`, о котором речь. Аккаунт он
принимает только по имени и никогда не берёт из инстанса.

`logout` выключает инстанс WireGuard этого аккаунта: его сети возвращаются на
обычную маршрутизацию, пока его снова не включат. `clear_credentials` опускает
туннель инстанса WireGuard и забывает его ключ; следующий `apply`
регистрирует новый. Инстанс AdGuard VPN после обоих остаётся включённым, со
всей защитой на месте, поэтому его сети заблокированы и в WAN не уходят:
после `logout` он подключается сам, как только аккаунт снова вошёл, после
`clear_credentials` — при следующем `apply`. `disconnect` возвращает его сети
на обычную маршрутизацию.

Инстанс AirVPN при продлениях остаётся на устройстве, с которым он
зарегистрирован; изменённый `airvpn_device` используется только после сброса
регистрации. **Change device** на странице делает то же, что:

```sh
uci set burrow.home.airvpn_device='<device id>'
uci -q delete burrow.home.airvpn_device_made
uci commit burrow
ubus call burrow clear_credentials '{"instance":"home"}'
ubus call burrow apply '{"instance":"home"}'
```

`clear_credentials` у инстанса AirVPN оставляет устройство в аккаунте и
говорит об этом в ответе. У провайдера, устройством которого в каждый
момент может пользоваться только один инстанс (AirVPN), `remove_device` и
`restore_device` отклоняются с `code: 'busy'`, пока идёт apply, и пока они
работают, apply не начинается; устройство, которым пользуется инстанс этого
роутера, `remove_device` не удаляет.

`set_instance_account` переносит инстанс на другой аккаунт. С
`"preview": true` он возвращает план и ничего не меняет: что из настроек
инстанса изменится на другом аккаунте. Закреплённый сервер и локации, которых
нет в списке другого аккаунта, отбрасываются с пояснением. С пояснением
меняются и режим подключения, которого нет у нового провайдера, если он был
обычным у старого (он становится обычным у нового; режим, который новый
провайдер предлагает, остаётся), и вариант DNS, которого новый провайдер не
предлагает (он становится первым у нового). Три изменения не делаются без
вашего ответа: режим подключения, которого нет ни у нового провайдера, ни
среди обычных у старого; требование IPv6, которое новый провайдер не может
удержать; вариант DNS, когда новый провайдер не предлагает ни одного (DNS
становится `off`). Перенос отклоняется с `code: 'confirm'` и `needs`
(`[ { what, current, proposed } ]`), пока ответ не вернётся как `confirm`,
например `{ "hop_mode": "standard", "vpn_dns": "off" }`.

Перенос на аккаунт, чей туннель — процесс (AdGuard VPN), сохраняет и то, с
чем этот туннель работает, каждый раз с пояснением: kill switch включён, IPv6
заблокирован и имя интерфейса как таблица маршрутизации, если таблица не
задана. VPN DNS `off` остаётся `off`, будь туннель нового аккаунта WireGuard
или процессом: в обоих случаях burrow тогда не трогает DNS сетей инстанса.
Перенос с такого аккаунта обратно на WireGuard записывает kill switch
включённым и IPv6 заблокированным, каждый раз с пояснением, если в секции
инстанса записано иное: туннель работал с обоими, что бы ни было записано, а
инстанс, созданный через `create_instance`, не записывает ни того, ни
другого. Если перенос требует ещё и подтверждения, `plan` этого ответа уже
содержит всё перечисленное, а профиль, с которым туннель работать не может,
отклоняется до того, как подтверждение запрошено. То, что можете выбрать только
вы, отклоняется на stage 0 с `code: 'invalid_input'` и `problems`, по
предложению на пункт, и ничего не меняется: весь трафик LAN через VPN
(`auto_routing`; процессный туннель несёт только направленные сети), ни одной
направленной сети, таблица маршрутизации, которая является одной из
собственных таблиц роутера или таблицей другого инстанса, `nohostroute` на
интерфейсе и ваши собственные маршруты или правила на нём.

Перенос, прошедший план, делается не за один шаг. Сначала инстанс помечается
`account_pending` (id цели) и с этого момента ничего не запускает; затем его
туннель останавливается, а регистрация ключа у старого аккаунта сдаётся; и
только потом меняется `account` и снимается `account_pending`. Неудача
отвечает своим `stage`. Stage 0 ничего не изменил (лимит устройств у цели,
исчезнувшая цель, незавершённая перезагрузка). Более поздний stage оставил
перенос сделанным частично: инстанс остаётся в ожидании, `status` показывает
`action_required: 'account_change'` с заданным `account_pending`, и ничего
его не подключает. Повторите тот же вызов (или вызов с другой целью), чтобы
завершить его; не очищайте `account_pending` вручную. После успешного переноса
инстанс сам не подключается: вызовите `apply` (страница делает это за вас).
Пока перенос не завершён, burrow ничего не запускает для этого инстанса и
оставляет на месте kill switch и блокировку IPv6. Если старый туннель не
удалось остановить, он может оставаться поднятым и пропускать трафик, пока
перенос не завершён; после его остановки сети за kill switch остаются без
интернета, пока не подключится новый аккаунт, а без kill switch идут через
WAN. Kill switch, который включает перенос, действует с вызова `apply` после
него: до этого инстанс WireGuard с выключенным kill switch по-прежнему идёт
через WAN, а защита процессного туннеля остаётся на месте всё это время.
Выключенный инстанс остаётся опущенным, пока вы его не подключите.

`delete_account` выходит из аккаунта у сервиса и забывает его сессию, список
и настройки; он отклоняется с `code: 'in_use'` и `instances`, пока аккаунт
использует какой-либо инстанс. Удаление, остановившееся на полпути (`busy`,
пока идёт обновление собственного списка аккаунта, или ошибка `state`),
оставляет аккаунт удерживаемым: для него больше ничего не пишется, и тот же
вызов повторяется, продолжая с того места, где он остановился. Id аккаунта
никогда не выдаётся повторно.

`status` одного инстанса, и каждая запись `instances`, — это:

```json
{
  "instance": "home", "provider": "proton", "account": "proton1", "account_label": "Home",
  "account_pending": null, "plan": { "tier": 2, "known": true, "note": null },
  "runnable": true, "hop_mode": "standard",
  "enabled": true, "configured": true, "fixed": false, "interface": "pv_home",
  "state": "connected", "gateway": "NL#112", "entry": null,
  "location": { "country": "nl", "city": "nl-amsterdam" },
  "endpoint": "185.107.56.180:51820", "latest_handshake_seconds": 38,
  "session": { "logged_in": true, "expires_at": 1797000000, "action": null },
  "registration": { "present": true, "provider": "proton", "account": "proton1",
                    "expires_at": 1808000000, "renew_at": 0, "expired": false, "days_left": 311 },
  "action_required": null, "uplink_wait": null,
  "ipv6": { "mode": "auto", "active": true, "gateway_ipv6": true, "reason": null,
            "require_ipv6": false, "require_ipv6_active": false, "clients_settling": false },
  "rotation": { "enabled": true, "mode": "interval", "interval": 360, "time": "04:30",
                "next_run": 1797000000, "last_success": 1796000000 },
  "routing": { "mode": "steered", "zone": "burrow", "source_networks": ["lan", "guest"],
               "killswitch": true, "ipv6_block": true, "wan_mtu": 1492, "recommended_mtu": 1412 }
}
```

`state` — `not_configured` (ключа ещё нет), `disconnected` (интерфейс опущен),
`connecting` (поднят, handshake нет), `connected` (handshake за последние 180
секунд) или `degraded` (старше). `enabled` — административный выключатель, в
отличие от состояния в рантайме: выключенный инстанс опущен намеренно. `fixed`
говорит, что сервер закреплён, то есть ротация выключена. `action_required`
называет, что нужно от пользователя, если нужно: `set_account` (у инстанса нет
аккаунта или его аккаунт удалён), `account_unavailable` (пакет провайдера
аккаунта не установлен), `account_change` (перенос на другой аккаунт
остановился на полпути; `account_pending` называет цель, см.
`set_instance_account` выше), `login`, `second_factor`, собственное действие
провайдера вроде `account_expired` или `renew_key`. `plan` задан у провайдера,
тарифы которого различаются тем, какими серверами можно пользоваться (Proton):
`tier` — то, что предлагается аккаунту, а `note` объясняет, почему это может
быть меньше, чем даёт тариф (тариф ещё не прочитан или список серверов для него
ещё дополняется). `uplink_wait` — `{ reason, since }`, пока инстанс припаркован в
ожидании аплинка ([Маршрутизация трафика](routing.ru.md#путь-самого-туннеля)).
`routing.mode` — одно из `auto`, `steered`, `manual`, `none`.

Состояния выше относятся к инстансу WireGuard. У процессного инстанса (AdGuard
VPN) есть `"tunnel_kind": "process"`, нет handshake и регистрации ключа, а
состояние он определяет по движку и по пробе burrow через туннель:
`disconnected` (защиты не подтверждены или движок не должен работать, не
работает, брошен после неудач или ждёт паузы), `connecting` (движок работает,
ни одна проба ещё не ответила), `connected` (проба ответила за последние 90
секунд) или `degraded` (раньше). Он добавляет:

```json
{
  "tunnel_kind": "process",
  "protection": { "confirmed": true, "missing": [], "activation": null },
  "engine": { "running": true, "pid": 4242, "since": 1797000000, "restarts": 0,
              "gave_up": false, "backoff_until": null, "blocked_packets": 0, "reason": null },
  "liveness": { "age_seconds": 12, "misses": 0 }
}
```

`protection` говорит, загружены и подтверждены ли защиты его сетей, а
`missing` — чего не хватает (сеть, отклонённая при допуске, с причиной).
`activation` равно `null`, когда сети активированы, а пока первая активация
ждёт, чтобы ушли offload-потоки (те, что уходят за пределы локальных
сетей), это
`{ reason, failures, reloads, next_attempt, next_reload }`. `engine.reason`
словами ядра объясняет, почему движок не работает (или ещё не работает):
конфликтующий пакет `trusttunnel`, аплинк, к которому burrow не может
привязать движок, владелец корневой файловой системы, которому нельзя
доверять, пауза после повторных неудач, `not ready to attach: …`, пока
сетевого устройства туннеля нет. `blocked_packets` считает, сколько отбросил
фильтр исходящего трафика движка. `liveness.age_seconds` — возраст последней
успешной пробы, `misses` — сколько проб пропущено с тех пор.

Без `offset` метод `servers` отвечает всей выборкой в `relays`. Выборка,
которая не помещается в одно сообщение ubus (большая страна — такая), не
обрезается, а отклоняется с `error` и `"paged": true`. Тогда запрашивайте
постранично: передайте `"offset": 0` и, пока в ответе есть `next`, передавайте
его обратно как `offset`. `total` — размер всей выборки, `generation` — кэш
списка серверов, из которого нарезана страница: если он изменился между
страницами, кэш заменили — начните заново с 0. Запись, слишком большая для
отправки, тоже приходит как `error`:

```bash
ubus call burrow servers '{"account":"proton1","locations":["us"],"hop_mode":"standard","offset":0}'
```

## Программы

```sh
burrow-apply [instance]        # подключить инстанс сейчас; печатает результат, код выхода 1 при неудаче
burrow-rotate [instance]       # ротировать инстанс сейчас, код выхода 1 при неудаче
burrow-cache-update [list]     # обновить один список серверов или все используемые
burrow-uplink                  # один проход по пути самих туннелей; печатает, что сделал с каждым инстансом
/usr/libexec/burrow-publish boot|update|uninstall   # процессные туннели: загрузить таблицу защиты, запустить движки
```

Без `instance` `burrow-apply` и `burrow-rotate` работают с единственным
инстансом; если инстансов нет или их несколько, они завершаются с кодом 2 и
называют существующие инстансы. Список серверов называется по своему провайдеру
(`proton`, общий для всех аккаунтов Proton) или `account:<id>` для аккаунта, у
которого свой список (`account:wireguard1`). `burrow-apply` — тот воркер, который запускает
асинхронное подключение со страницы; `burrow-rotate` и `burrow-cache-update` —
воркеры, которые порождает демон. `burrow-uplink` запускается хуком hotplug на
каждое событие интерфейса и демоном каждые 30 секунд; вручную он печатает один
объект JSON, `{ "<instance>": "up" | "brought up" | "waiting" | "leak" | … }`.
`burrow-publish` — единственная программа, которая загружает таблицу
`inet burrow` и сообщает procd, какие движки AdGuard VPN запускать; её
вызывают демон и страница, при загрузке её запускает
`/etc/init.d/burrow-tunnel`, а удаление пакета — с `uninstall`. Если
запустить её вручную, `update` публикует то, что сейчас записано в
конфигурации; на роутере без процессных туннелей она ничего не делает.

## Сервисы и логи

```sh
/etc/init.d/burrow status
/etc/init.d/burrow version        # установленная версия
logread -e burrow
ubus call service list '{"name":"burrow-engines"}'   # движки AdGuard VPN, которые держит procd
nft list table inet burrow        # защита AdGuard VPN, если есть процессный туннель
```

`/etc/init.d/burrow-tunnel` (START 19, раньше файрвола и сети) при загрузке
загружает защиты AdGuard VPN из закоммиченной конфигурации. Своего процесса у
него нет, и его остановка оставляет защиты на месте: убрать их можно, только
выключив или удалив инстанс либо удалив пакет. Движки работают под procd как
инстансы сервиса `burrow-engines`, по одному на инстанс AdGuard VPN, от
пользователя `burrowtun`.

Один демон под procd (`/usr/bin/burrow-service`) перечитывает
`/etc/config/burrow` на каждом тике раз в 30 секунд и на каждом тике: даёт
каждому используемому аккаунту поддержать свою сессию (обновление токена) и, у
провайдера с различающимися тарифами, заново читает тариф аккаунта не чаще раза
за `cache_refresh_interval`; обновляет каждый используемый список серверов,
когда с загрузки списка на диске истёк его интервал, и сразу, когда у вошедшего
аккаунта тариф выше того, с которым загружен общий список (при старте — только список, которого нет, который не
читается или который старше интервала), продлевает регистрации ключей до
истечения срока, ведёт часы ротации и watchdog и делает один проход по пути
самих туннелей. Изменение конфигурации перезапускает его
(`procd_add_reload_trigger`); перезапуск не трогает список, который моложе
интервала. Часы ротации и таймеры watchdog хранятся в
`/tmp/burrow/burrow_rotate_state*.json`, поэтому перезапуск их не сбрасывает и не
вызывает ложной ротации.
