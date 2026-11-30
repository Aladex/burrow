# Командная строка

[English](cli.md) · **Русский** · [Deutsch](cli.de.md) · [← README](../README.ru.md)

## ubus API

Все методы принадлежат объекту `burrow`. Методы чтения ничего не изменяют;
секреты никогда не возвращаются. Права доступа приложения LuCI дают методы
чтения сессиям только для чтения, а методы записи — сессиям с правом записи; из
командной строки, от root, открыты все.

Там, где метод принимает `provider`, когда `provider` не задан или пуст,
используется провайдер инстанса `instance` (по умолчанию `main`).

```bash
ubus call burrow status                    # состояние 'main' в рантайме
ubus call burrow status '{"instance":"media"}'
ubus call burrow instances                 # состояние всех настроенных инстансов
ubus call burrow providers                 # установленные провайдеры и то, что они предлагают
ubus call burrow session_state '{"provider":"proton"}'   # вход выполнен? до когда? что спросят
ubus call burrow login '{"provider":"nord","payload":{"token":"<64 hex>"}}'
ubus call burrow login '{"provider":"proton","payload":{"step":"info","username":"..."}}'
ubus call burrow login '{"provider":"proton","payload":{"step":"proof",...}}'   # ретрансляция SRP
ubus call burrow login '{"provider":"proton","payload":{"step":"totp","code":"123456"}}'
ubus call burrow refresh_session '{"provider":"proton"}'  # обновить сессию сейчас
ubus call burrow logout '{"provider":"proton"}'          # все инстансы провайдера выключены, сессия забыта
ubus call burrow account '{"provider":"proton"}'         # тариф, устройства — где у провайдера есть аккаунт
ubus call burrow devices '{"provider":"mullvad"}'        # где провайдер ограничивает устройства
ubus call burrow remove_device '{"provider":"mullvad","id":"<device id>"}'
ubus call burrow locations '{"provider":"nord"}'        # кэшированное дерево стран и городов
ubus call burrow servers '{"provider":"proton","locations":["ch","nl-amsterdam"],"hop_mode":"standard"}'
ubus call burrow refresh_locations '{"provider":"proton"}'   # асинхронное обновление списка серверов
ubus call burrow refresh_status '{"provider":"proton"}'      # ход этого обновления
ubus call burrow external_ip '{"instance":"main"}'       # публичный IP, видимый через туннель
ubus call burrow key_renew '{"instance":"main"}'         # продлить регистрацию ключа сейчас
ubus call burrow apply '{"instance":"main"}'             # перестроить пира, поднять туннель; ждёт
ubus call burrow apply_start '{"instance":"main"}'       # то же отдельно; возвращается сразу
ubus call burrow apply_status                          # ход и результат этого подключения
ubus call burrow rotate_now '{"instance":"main"}'       # разовая ротация
ubus call burrow disconnect '{"instance":"main"}'       # инстанс выключен, туннель вниз, маршрутизация отпущена
ubus call burrow clear_credentials '{"instance":"main"}' # ключ и регистрация удалены, настройки остались
ubus call burrow create_instance '{"instance":"media","provider":"nord"}'
ubus call burrow delete_instance '{"instance":"media"}'  # 'main' сбрасывается, а не удаляется
ubus call burrow provider_rpc '{"provider":"proton","method":"client_versions"}'
ubus call burrow provider_rpc_write '{"provider":"wireguard","method":"...","args":{...}}'
ubus call burrow set_provider_options '{"provider":"proton","values":{"app_version":""}}'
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
импортированными файлами `.conf`. `set_provider_options` записывает собственные
параметры провайдера с областью `globals` (имена без префикса `<provider>_`;
пустое значение возвращает значение по умолчанию) и применяет их: параметр,
который провайдер не объявляет, параметр инстанса или значение, которое не
проходит объявление или проверку самого провайдера, отклоняют всю запись с
`code: 'invalid_input'` и `option`, о котором речь.

`status` одного инстанса, и каждая запись `instances`, — это:

```json
{
  "instance": "main", "provider": "proton", "runnable": true, "hop_mode": "standard",
  "enabled": true, "configured": true, "fixed": false, "interface": "burrow",
  "state": "connected", "gateway": "NL#112", "entry": null,
  "location": { "country": "nl", "city": "nl-amsterdam" },
  "endpoint": "185.107.56.180:51820", "latest_handshake_seconds": 38,
  "session": { "logged_in": true, "expires_at": 1797000000, "action": null },
  "registration": { "present": true, "expires_at": 1808000000, "renew_at": 0,
                    "expired": false, "days_left": 311 },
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
называет, что нужно от пользователя, если нужно: `set_provider`, `login`,
`second_factor`, собственное действие провайдера вроде `account_expired` или
`renew_key`. `uplink_wait` — `{ reason, since }`, пока инстанс припаркован в
ожидании аплинка ([Маршрутизация трафика](routing.ru.md#путь-самого-туннеля)).
`routing.mode` — одно из `auto`, `steered`, `manual`, `none`.

Без `offset` метод `servers` отвечает всей выборкой в `relays`. Выборка,
которая не помещается в одно сообщение ubus (большая страна — такая), не
обрезается, а отклоняется с `error` и `"paged": true`. Тогда запрашивайте
постранично: передайте `"offset": 0` и, пока в ответе есть `next`, передавайте
его обратно как `offset`. `total` — размер всей выборки, `generation` — кэш
списка серверов, из которого нарезана страница: если он изменился между
страницами, кэш заменили — начните заново с 0. Запись, слишком большая для
отправки, тоже приходит как `error`:

```bash
ubus call burrow servers '{"provider":"proton","locations":["us"],"hop_mode":"standard","offset":0}'
```

## Программы

```sh
burrow-apply [instance]        # подключить инстанс сейчас; печатает результат, код выхода 1 при неудаче
burrow-rotate [instance]       # ротировать инстанс сейчас
burrow-cache-update [provider] # обновить список серверов одного провайдера или всех используемых
burrow-uplink                  # один проход по пути самих туннелей; печатает, что сделал с каждым инстансом
```

`instance` по умолчанию `main`. `burrow-apply` — тот воркер, который запускает
асинхронное подключение со страницы; `burrow-rotate` и `burrow-cache-update` —
воркеры, которые порождает демон. `burrow-uplink` запускается хуком hotplug на
каждое событие интерфейса и демоном каждые 30 секунд; вручную он печатает один
объект JSON, `{ "<instance>": "up" | "brought up" | "waiting" | "leak" | … }`.

## Сервисы и логи

```sh
/etc/init.d/burrow status
/etc/init.d/burrow version        # установленная версия
logread -e burrow
```

Один демон под procd (`/usr/bin/burrow-service`) перечитывает
`/etc/config/burrow` на каждом тике раз в 30 секунд и на каждом тике: даёт
каждому используемому провайдеру поддержать свою сессию (обновление токена),
обновляет список серверов каждого провайдера, когда с загрузки списка на диске
истёк его интервал (при старте — только список, которого нет, который не
читается или который старше интервала), продлевает регистрации ключей до
истечения срока, ведёт часы ротации и watchdog и делает один проход по пути
самих туннелей. Изменение конфигурации перезапускает его
(`procd_add_reload_trigger`); перезапуск не трогает список, который моложе
интервала. Часы ротации и таймеры watchdog хранятся в
`/tmp/burrow_rotate_state*.json`, поэтому перезапуск их не сбрасывает и не
вызывает ложной ротации.
