# Command line

**English** · [Русский](cli.ru.md) · [Deutsch](cli.de.md) · [← README](../README.md)

## ubus API

All methods are on the `burrow` object. Read methods never mutate; no secret is
ever returned. The LuCI app's access control grants the read methods to
read-only sessions and the write methods to write sessions; from the command
line, as root, all of them are open.

Sessions, server lists and provider options belong to an **account**
(`config account` in `/etc/config/burrow`; a router may hold several of one
provider). A method that acts on one takes `account`. Left out, the account
of `instance` is used; `provider` instead names the provider's account while
it has exactly one, and is refused with `code: 'invalid_input'` when it has
several (`no_account` when it has none).

There is no default instance: a method that acts on an instance needs
`instance`, and without it answers `code: 'invalid_input'` with an error
that says so; an instance that does not exist is `no such instance`. The
examples use an instance named `home`.

```bash
ubus call burrow status '{"instance":"home"}'   # runtime state of one instance
ubus call burrow instances                 # status of every configured instance
ubus call burrow providers                 # the installed providers and what they offer
ubus call burrow accounts                  # the accounts: provider, label, instances, plan tier
ubus call burrow create_account '{"provider":"proton","label":"Home"}'   # answers its id, e.g. proton1
ubus call burrow rename_account '{"account":"proton1","label":"Family"}'
ubus call burrow delete_account '{"account":"proton2"}'  # signs out at the service; refused while an instance uses it
ubus call burrow session_state '{"account":"proton1"}'   # signed in? until when? what is asked
ubus call burrow login '{"account":"nord1","payload":{"token":"<64 hex>"}}'
ubus call burrow login '{"account":"proton1","payload":{"step":"info","username":"..."}}'
ubus call burrow login '{"account":"proton1","payload":{"step":"proof",...}}'   # SRP relay
ubus call burrow login '{"account":"proton1","payload":{"step":"totp","code":"123456"}}'
ubus call burrow refresh_session '{"account":"proton1"}'  # refresh the session now
ubus call burrow logout '{"account":"proton1"}'          # every instance of that account stopped, session forgotten (below)
ubus call burrow account '{"account":"proton1"}'         # plan, devices, where the provider has an account
ubus call burrow devices '{"account":"mullvad1"}'        # where the provider limits devices
ubus call burrow remove_device '{"account":"mullvad1","id":"<device id>"}'
ubus call burrow locations '{"account":"nord1"}'        # the cached country/city tree, as this account's plan has it
ubus call burrow servers '{"account":"proton1","locations":["ch","nl-amsterdam"],"hop_mode":"standard"}'
ubus call burrow refresh_locations '{"account":"proton1"}'   # async server-list refresh
ubus call burrow refresh_status '{"account":"proton1"}'      # progress of that refresh
ubus call burrow external_ip '{"instance":"home"}'       # public IP as seen through the tunnel
ubus call burrow key_renew '{"instance":"home"}'         # renew the key registration now
ubus call burrow apply '{"instance":"home"}'             # rebuild the peer, bring the tunnel up; waits
ubus call burrow apply_start '{"instance":"home"}'       # the same, detached; returns at once
ubus call burrow apply_status                          # progress/outcome of that apply
ubus call burrow rotate_now '{"instance":"home"}'       # one-shot rotation
ubus call burrow disconnect '{"instance":"home"}'       # instance off, tunnel down, routing released
ubus call burrow clear_credentials '{"instance":"home"}' # key and registration gone, settings kept (below)
ubus call burrow create_instance '{"instance":"media","account":"nord1"}'
ubus call burrow set_instance_account '{"instance":"media","account":"nord2","preview":true}'  # what the move changes
ubus call burrow set_instance_account '{"instance":"media","account":"nord2","confirm":{"vpn_dns":"off"}}'
ubus call burrow delete_instance '{"instance":"media"}'  # tunnel, registration, interface and section
ubus call burrow provider_rpc '{"account":"proton1","method":"client_versions"}'
ubus call burrow provider_rpc_write '{"account":"wireguard1","method":"...","args":{...}}'
ubus call burrow set_provider_options '{"account":"proton1","values":{"app_version":""}}'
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
the imported `.conf` files; AirVPN's `devices_detail` (read: each device with
its state and the instance of this router that uses it), `create_device`
(`{ name }` optional: the name to give the new device, made unique),
`rename_device` (`{ id, name }`) and `restore_device` (`{ id }`) (write)
manage the account's devices, and `remove_device` above removes one. `set_provider_options` writes an account's
provider options of the scope `account` on its section (names without the
`<provider>_` prefix; an empty value goes back to the default) and commits
them: an option the provider does not declare, an instance option or a value
that does not pass the declaration or the provider's own check refuses the
whole write, with `code: 'invalid_input'` and the `option` it is about. It
takes the account by name only, never from an instance.

`logout` switches a WireGuard instance of the account off: its networks go
back to normal routing until it is enabled again. `clear_credentials` takes a
WireGuard instance's tunnel down and forgets its key; the next `apply`
registers a new one. An AdGuard VPN instance stays enabled through both,
with every guard in place, so its networks are blocked, never sent out
through the WAN: after `logout` it connects again by itself once the
account is signed in, after `clear_credentials` at the next `apply`.
`disconnect` puts its networks back on normal routing.

An AirVPN instance keeps the device it is registered with through renewals;
a changed `airvpn_device` is used only once the registration is cleared.
The page's **Change device** does the same as:

```sh
uci set burrow.home.airvpn_device='<device id>'
uci -q delete burrow.home.airvpn_device_made
uci commit burrow
ubus call burrow clear_credentials '{"instance":"home"}'
ubus call burrow apply '{"instance":"home"}'
```

`clear_credentials` of an AirVPN instance keeps the device on the account
and answers so. For a provider whose devices only one instance may use at a
time (AirVPN), `remove_device` and `restore_device` are refused with
`code: 'busy'` while an apply runs, and no apply starts while they run;
`remove_device` refuses a device an instance of this router uses.

`set_instance_account` moves an instance to another account. With
`"preview": true` it answers the plan and changes nothing: what of the
instance's settings changes on the other account. A pinned server and
locations the other account's list does not have are dropped, with a note. Two
more changes are made with a note: a hop mode the new provider does not offer,
when it was the old provider's usual one, becomes the new provider's usual one
(a mode the new provider offers is kept), and a DNS variant the new provider
does not offer becomes its first. Four changes are not made without your
answer: a hop mode that is neither offered by the new provider nor the old
one's usual, an IPv6 requirement the new provider cannot keep, a DNS variant
when the new provider offers none (DNS becomes `off`), and a transport the new
provider does not offer, or not in the hop mode (it becomes `udp`). The move is
refused with `code: 'confirm'` and `needs` (`[ { what, current, proposed } ]`) until
the answer comes back as `confirm`, e.g.
`{ "hop_mode": "standard", "vpn_dns": "off" }`.

A move to an account whose tunnel is a process (AdGuard VPN) also stores
what that tunnel runs with, each with a note: the kill switch on, IPv6
blocked, and the interface's name as the routing table when none is set.
A VPN DNS of `off` stays `off`, whether the new account's tunnel is
WireGuard or a process tunnel: on both, burrow then leaves the DNS of the
instance's networks alone.
A move from such an account back to WireGuard stores the kill switch on
and IPv6 blocked, each with a note, wherever the instance's section says
otherwise: the tunnel ran with both whatever was stored, and an instance
made with `create_instance` stores neither. When the move also needs a
confirmation, the `plan` of that answer already holds all of this, and a
profile the tunnel cannot run is refused before any confirmation is asked
for. What only you can choose is refused at stage
0 with `code: 'invalid_input'` and `problems`, one sentence each, and
nothing is changed: all LAN traffic through the VPN (`auto_routing`; a
process tunnel carries only steered networks), no steered network, a routing
table that is one of the router's own or another instance's, `nohostroute`
on the interface, and routes or rules of your own on it.

A move that passes the plan is not one step. The instance is first marked
with `account_pending`, the target's id, and runs nothing from then on;
then its tunnel is stopped and its key registration with the old account is
given up; only then does `account` change and `account_pending` go. A
failure answers its `stage`. Stage 0 changed nothing (the target's device
limit, the target gone, a reload owed). A later stage left the move part
done: the instance stays pending, `status` says `action_required:
'account_change'` with `account_pending` set, and nothing connects it.
Repeat the same call (or one with another target) to finish it; do not
clear `account_pending` by hand. After a successful move nothing connects
the instance by itself: call `apply` (the page does so for you). While the
move is pending, burrow starts nothing for the instance and keeps its
kill switch and IPv6 block in place. If stopping the old tunnel failed,
that tunnel may still be up and carry traffic until the move is finished;
once it is stopped, networks behind a kill switch stay offline until the
new account connects, and without one they use the WAN. A kill switch the
move switches on is in force from the `apply` after it: until then a
WireGuard instance whose kill switch was off still uses the WAN, while a
process tunnel's guards stay in place throughout. A disabled instance stays
down until you connect it.

`delete_account` signs the account out at the service and forgets its
session, list and settings; it is refused with `code: 'in_use'` and the
`instances` while an instance uses it. A removal that fails part of the way
(`busy` while a refresh of its own list is running, or a `state` error)
leaves the account held: nothing else is written for it, and the same call
is repeated, continuing where it stopped. An account's id is never given
out again.

`status` of one instance, and every entry of `instances`, is:

```json
{
  "instance": "home", "provider": "proton", "account": "proton1", "account_label": "Home",
  "account_pending": null, "plan": { "tier": 2, "known": true, "note": null },
  "runnable": true, "hop_mode": "standard", "transport": "udp",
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
               "killswitch": true, "ipv6_block": true, "wan_mtu": 1492, "recommended_mtu": 1412,
               "auto_mtu": 1412 }
}
```

`state` is `not_configured` (no key yet), `disconnected` (interface down),
`connecting` (up, no handshake), `connected` (a handshake in the last 180
seconds) or `degraded` (older). `enabled` is the administrative switch, apart
from the runtime state: a disabled instance is deliberately down. `fixed` says
a server is pinned, so rotation is off. `action_required` names what the user
must do, if anything: `set_account` (the instance has none, or its account
was deleted), `account_unavailable` (the account's provider package is not
installed), `account_change` (a move to another account stopped part of the
way; `account_pending` names the target, see `set_instance_account` above),
`login`, `second_factor`, a provider's own action such as
`account_expired`, or `renew_key`. `plan` is set for a provider whose plans
differ in which servers they may use (Proton): `tier` is what the account is
offered, and `note` says why that may be less than the plan has (the plan has
not been read yet, or the server list is being completed for it). `uplink_wait` is
`{ reason, since }` while the instance is parked for want of an uplink
([Traffic routing](routing.md#the-tunnels-own-path)). `routing.mode` is one of
`auto`, `steered`, `manual`, `none`. `routing.auto_mtu` is the MTU a WireGuard
instance with an empty `mtu` gets at its next connect or server change;
`wan_mtu` is `null` while the WAN's cannot be read.

`transport` is the instance's setting ([Usage](usage.md#transport-wireguard-over-tcp-or-tls)).
An instance over another than `udp` also has `relay`,
`{ "running", "device", "error" }`: whether its relay runs, the uplink device
it leaves by, and its last failure in one sentence. While such an instance is
kept down because of its transport, the `reason` of `uplink_wait` starts with
`transport: `.

The states above are a WireGuard instance's. A process instance (AdGuard VPN)
has `"tunnel_kind": "process"`, no handshake and no key registration, and
judges its state by the engine and burrow's probe through the tunnel:
`disconnected` (the guards are not confirmed, or the engine is not to run,
does not run, was given up on or is backed off), `connecting` (the engine
runs, no probe has answered yet), `connected` (a probe answered in the last
90 seconds) or `degraded` (older). It adds:

```json
{
  "tunnel_kind": "process",
  "protection": { "confirmed": true, "missing": [], "activation": null },
  "engine": { "running": true, "pid": 4242, "since": 1797000000, "restarts": 0,
              "gave_up": false, "backoff_until": null, "blocked_packets": 0, "reason": null },
  "liveness": { "age_seconds": 12, "misses": 0 }
}
```

`protection` says whether the guards of its networks are loaded and
confirmed, and `missing` what is not (a network refused at admission, with
the reason). `activation` is `null` once the networks are activated, and
while the first activation waits for offloaded flows to drain (those that
leave the local networks) it is
`{ reason, failures, reloads, next_attempt, next_reload }`. `engine.reason` says why the engine does not run (or not yet),
in the core's words: the conflicting `trusttunnel` package, an uplink burrow
cannot confine the engine to, a root-filesystem owner it cannot trust, a
back-off after repeated failures, `not ready to attach: …` while the tunnel's
network device is not there. `blocked_packets` counts what the engine egress
filter has dropped. `liveness.age_seconds` is the age of the last successful
probe, `misses` the probes missed since.

Without `offset`, `servers` answers the whole selection in `relays`. A
selection too large for one ubus message (a large country is one) is refused
with an `error` and `"paged": true` instead of being cut short. Ask for pages
then: pass `"offset": 0`, and as long as a reply carries `next`, pass that back
as `offset`. `total` is the size of the whole selection, and `generation`
identifies the server-list cache a page was cut from: when it changes between
two pages the cache was replaced, so start again at 0. An entry too large to
send at all is reported as an `error` too:

```bash
ubus call burrow servers '{"account":"proton1","locations":["us"],"hop_mode":"standard","offset":0}'
```

## Programs

```sh
burrow-apply [instance]        # connect one instance now; prints the result, exit 1 on failure
burrow-rotate [instance]       # rotate one instance now, exit 1 on failure
burrow-cache-update [list]     # refresh one server list, or every list in use
burrow-uplink                  # one pass of the tunnel's own path; prints what it did per instance
/usr/libexec/burrow-publish boot|update|uninstall   # process tunnels: load the guard table, run the engines
```

Without `instance`, `burrow-apply` and `burrow-rotate` act on the only
instance there is; with none, or with several, they exit with status 2 and
name the instances that exist. A server list is named by its provider
(`proton`, shared by every Proton account) or `account:<id>` for an account
that keeps a list of its own (`account:wireguard1`). `burrow-apply` is the worker the page's
asynchronous apply runs; `burrow-rotate` and `burrow-cache-update` are the
workers the daemon spawns. `burrow-uplink` is what the hotplug hook runs on
every interface event and the daemon every 30 seconds; by hand it prints one
JSON object, `{ "<instance>": "up" | "brought up" | "waiting" | "leak" | … }`.
`burrow-publish` is the only program that loads the table `inet burrow` and
tells procd which AdGuard VPN engines to run; the daemon and the page call
it, `/etc/init.d/burrow-tunnel` runs it at boot, the package's removal with
`uninstall`. Run by hand, `update` publishes what the configuration says now;
on a router without process tunnels it does nothing.

## Services and logs

```sh
/etc/init.d/burrow status
/etc/init.d/burrow version        # the installed version
logread -e burrow
ubus call service list '{"name":"burrow-engines"}'   # the AdGuard VPN engines procd runs
nft list table inet burrow        # the AdGuard VPN guards, if there is a process tunnel
ubus call service list '{"name":"burrow-relays"}'   # the relays of TCP and TLS transports
logread -e burrow-relay           # what the relays say
```

`/etc/init.d/burrow-tunnel` (START 19, before the firewall and the network)
loads the AdGuard VPN guards at boot from the committed configuration. It runs
no process of its own, and stopping it leaves the guards in place: only
disabling or deleting the instance, or removing the package, takes them back.
The engines run under procd as instances of the service `burrow-engines`, one
per AdGuard VPN instance, as the user `burrowtun`.

One procd-supervised daemon (`/usr/bin/burrow-service`) re-reads
`/etc/config/burrow` on every 30-second tick and, on each tick: lets every
account in use maintain its session (token refresh) and, for a provider whose
plans differ, reads the account's plan again at most once per
`cache_refresh_interval`; refreshes each server list in use when its interval
has elapsed since the list on disk was fetched, and at once when a signed-in
account has a higher plan than the one the shared list was fetched with — on a start, so only a list that is missing, unreadable or older
than the interval — renews key registrations ahead of their expiry, runs the
rotation clock and the watchdog, and makes one pass over the tunnels' own
path. A config change restarts it (`procd_add_reload_trigger`); the restart
leaves a list younger than the interval alone. The rotation clock and the
watchdog timers are kept in `/tmp/burrow/burrow_rotate_state*.json` so a restart does
not reset them or fire a spurious rotation.
