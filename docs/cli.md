# Command line

**English** · [Русский](cli.ru.md) · [Deutsch](cli.de.md) · [← README](../README.md)

## ubus API

All methods are on the `burrow` object. Read methods never mutate; no secret is
ever returned. The LuCI app's access control grants the read methods to
read-only sessions and the write methods to write sessions; from the command
line, as root, all of them are open.

Where a method takes `provider`, the provider of `instance` (default `main`) is
used when `provider` is left out or empty.

```bash
ubus call burrow status                    # runtime state of 'main'
ubus call burrow status '{"instance":"media"}'
ubus call burrow instances                 # status of every configured instance
ubus call burrow providers                 # the installed providers and what they offer
ubus call burrow session_state '{"provider":"proton"}'   # signed in? until when? what is asked
ubus call burrow login '{"provider":"nord","payload":{"token":"<64 hex>"}}'
ubus call burrow login '{"provider":"proton","payload":{"step":"info","username":"..."}}'
ubus call burrow login '{"provider":"proton","payload":{"step":"proof",...}}'   # SRP relay
ubus call burrow login '{"provider":"proton","payload":{"step":"totp","code":"123456"}}'
ubus call burrow refresh_session '{"provider":"proton"}'  # refresh the session now
ubus call burrow logout '{"provider":"proton"}'          # every instance of that provider switched off, session forgotten
ubus call burrow account '{"provider":"proton"}'         # plan, devices, where the provider has an account
ubus call burrow devices '{"provider":"mullvad"}'        # where the provider limits devices
ubus call burrow remove_device '{"provider":"mullvad","id":"<device id>"}'
ubus call burrow locations '{"provider":"nord"}'        # the cached country/city tree
ubus call burrow servers '{"provider":"proton","locations":["ch","nl-amsterdam"],"hop_mode":"standard"}'
ubus call burrow refresh_locations '{"provider":"proton"}'   # async server-list refresh
ubus call burrow refresh_status '{"provider":"proton"}'      # progress of that refresh
ubus call burrow external_ip '{"instance":"main"}'       # public IP as seen through the tunnel
ubus call burrow key_renew '{"instance":"main"}'         # renew the key registration now
ubus call burrow apply '{"instance":"main"}'             # rebuild the peer, bring the tunnel up; waits
ubus call burrow apply_start '{"instance":"main"}'       # the same, detached; returns at once
ubus call burrow apply_status                          # progress/outcome of that apply
ubus call burrow rotate_now '{"instance":"main"}'       # one-shot rotation
ubus call burrow disconnect '{"instance":"main"}'       # instance off, tunnel down, routing released
ubus call burrow clear_credentials '{"instance":"main"}' # key and registration gone, settings kept
ubus call burrow create_instance '{"instance":"media","provider":"nord"}'
ubus call burrow delete_instance '{"instance":"media"}'  # 'main' is reset, not deleted
ubus call burrow provider_rpc '{"provider":"proton","method":"client_versions"}'
ubus call burrow provider_rpc_write '{"provider":"wireguard","method":"...","args":{...}}'
ubus call burrow set_provider_options '{"provider":"proton","values":{"app_version":""}}'
```

`login` relays the payload to the provider unchanged and answers with its
result: `{ ok }`, `{ ok: false, next: { step, data } }` when another step is
needed (Proton's two-factor code), or `{ ok: false, error, code }` with one of
the contract's codes (`not_logged_in`, `bad_credentials`, `second_factor`,
`rate_limited`, `network`, `client_rejected`, …). `provider_rpc` and
`provider_rpc_write` reach a provider's own read and write methods, as its
package declares them: Proton's `client_versions` (what the official client has
released) and `app_version` (the built-in and the configured value) are read
methods; WireGuard's `import` and `remove` (write) and `list` (read) manage
the imported `.conf` files. `set_provider_options` writes a provider's own
options of the scope `globals` (names without the `<provider>_` prefix; an
empty value goes back to the default) and commits them: an option the
provider does not declare, an instance option or a value that does not pass
the declaration or the provider's own check refuses the whole write, with
`code: 'invalid_input'` and the `option` it is about.

`status` of one instance, and every entry of `instances`, is:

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

`state` is `not_configured` (no key yet), `disconnected` (interface down),
`connecting` (up, no handshake), `connected` (a handshake in the last 180
seconds) or `degraded` (older). `enabled` is the administrative switch, apart
from the runtime state: a disabled instance is deliberately down. `fixed` says
a server is pinned, so rotation is off. `action_required` names what the user
must do, if anything: `set_provider`, `login`, `second_factor`, a provider's
own action such as `account_expired`, or `renew_key`. `uplink_wait` is
`{ reason, since }` while the instance is parked for want of an uplink
([Traffic routing](routing.md#the-tunnels-own-path)). `routing.mode` is one of
`auto`, `steered`, `manual`, `none`.

Without `offset`, `servers` answers the whole selection in `relays`. A
selection too large for one ubus message (a large country is one) is refused
with an `error` and `"paged": true` instead of being cut short. Ask for pages
then: pass `"offset": 0`, and as long as a reply carries `next`, pass that back
as `offset`. `total` is the size of the whole selection, and `generation`
identifies the server-list cache a page was cut from: when it changes between
two pages the cache was replaced, so start again at 0. An entry too large to
send at all is reported as an `error` too:

```bash
ubus call burrow servers '{"provider":"proton","locations":["us"],"hop_mode":"standard","offset":0}'
```

## Programs

```sh
burrow-apply [instance]        # connect one instance now; prints the result, exit 1 on failure
burrow-rotate [instance]       # rotate one instance now
burrow-cache-update [provider] # refresh one provider's server list, or of every provider in use
burrow-uplink                  # one pass of the tunnel's own path; prints what it did per instance
```

`instance` defaults to `main`. `burrow-apply` is the worker the page's
asynchronous apply runs; `burrow-rotate` and `burrow-cache-update` are the
workers the daemon spawns. `burrow-uplink` is what the hotplug hook runs on
every interface event and the daemon every 30 seconds; by hand it prints one
JSON object, `{ "<instance>": "up" | "brought up" | "waiting" | "leak" | … }`.

## Services and logs

```sh
/etc/init.d/burrow status
/etc/init.d/burrow version        # the installed version
logread -e burrow
```

One procd-supervised daemon (`/usr/bin/burrow-service`) re-reads
`/etc/config/burrow` on every 30-second tick and, on each tick: lets every
provider in use maintain its session (token refresh), refreshes each
provider's server list when its interval has elapsed since the list on disk
was fetched — on a start, so only a list that is missing, unreadable or older
than the interval — renews key registrations ahead of their expiry, runs the
rotation clock and the watchdog, and makes one pass over the tunnels' own
path. A config change restarts it (`procd_add_reload_trigger`); the restart
leaves a list younger than the interval alone. The rotation clock and the
watchdog timers are kept in `/tmp/burrow_rotate_state*.json` so a restart does
not reset them or fire a spurious rotation.
