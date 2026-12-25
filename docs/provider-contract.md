# The burrow provider contract

Contract version **2**.

burrow has two parts. The **core** (`burrow` package) is everything that is
not specific to a VPN service. A **provider** (`burrow-<id>` package) is the
part that talks to one service. This document is the contract between them:
what a provider module must export, what the core hands it, what it must
return, and what each side is responsible for.

The contract also exists as code:

- `burrow/files/usr/share/ucode/burrow/contract.uc` holds the version
  number, the required functions and capability fields, and one validator
  per value that crosses the boundary. The core's loader runs
  `validate_provider()` before it uses a provider.
- `burrow/tests/contract/suite.uc` is the contract test suite. Every provider
  must pass it with its own fixtures. `burrow/tests/test_contract_fake.uc`
  runs it against a small fake provider.
- `burrow/files/usr/share/ucode/burrow/provider.uc` is the core's loader: it
  finds a provider's files (§2), checks them, loads the module and validates
  it, or reports why not. `burrow/files/usr/share/ucode/burrow/ctx.uc` builds
  the production context (§5); `burrow/tests/contract/ctx.uc` is its test
  double.

Where this document and `contract.uc` disagree, that is a bug: fix both in the
same change.

Provider names in this document (Proton VPN, NordVPN, Mullvad, AirVPN,
AdGuard VPN) are trademarks of their owners. burrow is not affiliated with any of them. Provider packages
are unofficial.

## Contents

1. [Who owns what](#1-who-owns-what)
2. [The module](#2-the-module)
3. [Calling conventions and results](#3-calling-conventions-and-results)
4. [Capabilities](#4-capabilities)
5. [The context object (`ctx`)](#5-the-context-object-ctx)
6. [Authentication](#6-authentication)
7. [Servers](#7-servers)
8. [Keys](#8-keys)
9. [Peer](#9-peer)
10. [Error model](#10-error-model)
11. [Provider options in UCI](#11-provider-options-in-uci)
12. [Provider rpc methods](#12-provider-rpc-methods)
13. [The LuCI plugin](#13-the-luci-plugin)
14. [Versioning](#14-versioning)
15. [What the core guarantees](#15-what-the-core-guarantees)
16. [Fit check](#16-fit-check)
17. [Feature mapping](#17-feature-mapping)
18. [Contract tests](#18-contract-tests)
19. [Changes from the initial design](#19-changes-from-the-initial-design)

## 1. Who owns what

| | core | provider | LuCI plugin |
|---|---|---|---|
| UCI (`burrow`, `network`, `firewall`, `dhcp`) | reads and writes all of it | **never touches UCI** | edits `<id>_*` options through LuCI's uci model |
| Files, curl, sockets | owns all of them | **only** through `ctx` | — |
| Instances, the WireGuard interface, the peer section | yes | no | — |
| Routing (auto/steered/custom table), kill switch, IPv6 policy, firewall, DNS override | yes | **knows nothing about them** | — |
| Server selection, filters, rotation, watchdog, handshake check | yes, on normalized `Server` records | no | — |
| Server-list cache: storage, schedule, locking, paging to the UI | yes | fetches and normalizes the list | — |
| Login, session, token refresh | stores secrets for the provider (`ctx.secrets`) | runs the protocol | the form and any browser-side crypto |
| WireGuard key | generates it (`key_source: 'core'`) or receives it, then writes it to the interface | registers it, or derives or obtains it (`key_source: 'provider'`) | — |
| When keys are renewed or removed | decides, from the registration's dates and the user's actions | performs it | — |
| Provider-specific facts (feature flags, API codes, hop-mode semantics) | sees only the normalized forms | owns them | labels, badges, help text |

A provider is a translator. It turns its service's API into the normalized
shapes below and turns the core's requests into API calls. It has no side
effects except through `ctx`.

## 2. The module

A provider ships one ucode module: `burrow/provider/<id>.uc`. It is
installed as `/usr/share/ucode/burrow/provider/<id>.uc` and loaded with
`require('burrow.provider.<id>')`. Like `common.uc`, it ends with a CommonJS
`return { … }`. ES `export` cannot be used because the CI compile check
compiles each file as a program. The module may `require` its own helper
modules under `burrow/provider/<id>/`.

**What the module must not do.** It must not touch UCI, ubus, files, sockets
or syslog by any route, and must not run commands except through `ctx.exec`
(§5). In code terms:

- It does not import or `require` any of `fs`, `uci`, `ubus`, `uloop`,
  `socket`, `rtnl`, `nl80211`, `resolv`, `io`, `log`, `debug`
  (`contract.FORBIDDEN_MODULES`). Pure modules (`math`, `struct`, `digest`,
  `burrow.*`) are fine.
- It does not call the builtins `system`, `include`, `loadfile`,
  `loadstring` or `render` (`contract.FORBIDDEN_CALLS`). They would run a
  command or a source file outside every check here.
- It names every `require()`d module literally. A name built at run time
  (`require('f' + 's')`) would get past the two rules above.

**A provider's own files** are its entry module `burrow/provider/<id>.uc`
and every `.uc` file under `burrow/provider/<id>/`, which it loads as
`burrow.provider.<id>.*`. A provider ships no code anywhere else. The rules
above apply to every one of these files.

`contract.validate_sources()` checks all of them statically.

- It removes comments and string, template and regex literals first, so
  prose about a module in a comment or a log message is not mistaken for
  code.
- It then matches the code with any whitespace the language allows, so
  `require ('fs')`, `from<TAB>'fs'` and an import spread over several lines
  are all seen.
- The core's loader lists the same files and runs the same check before
  loading the module, and refuses a provider that fails.

**What this check is, and is not.** Providers are first-party code in this
repository, reviewed like the core, not third-party plugins. The source check
guards against mistakes: a forgotten import, a helper reaching for `fs`, a
leftover `system()`. It is not a sandbox and does not try to stop code written
to evade it, such as reaching a builtin through `global[...]` or building code
at run time. Code review covers that, as it does for the core. The runtime
boundary that *is* enforced is `ctx.exec` (§5). The contract suite adds
runtime tripwires (§18) for the routes it can observe.

| export | type | required | meaning |
|---|---|---|---|
| `contract_version` | int | yes | The contract version the provider was written for. The core refuses any value but its own `CONTRACT_VERSION` (§14). |
| `id` | string `^[a-z][a-z0-9]{1,15}$` | yes | Stable identifier: `option provider` in UCI, the `<id>_` option prefix, the package suffix. No underscore, so `<id>_<option>` splits unambiguously. |
| `name` | string | yes | Human-readable service name, used in logs and as a fallback label. |
| `capabilities` | object | yes | §4. |
| `session_status(ctx)` | function | yes | §6.1 |
| `login(ctx, payload)` | function | yes | §6.2 |
| `logout(ctx)` | function | yes | §6.3 |
| `maintain(ctx, opts?)` | function | no | §6.4 |
| `account_info(ctx)` | function | no | §6.5 |
| `fetch_servers(ctx)` | function | yes | §7 |
| `register_key(ctx, key, prev, opts?)` | function | yes | §8.2 (`opts` is optional and set by the core only) |
| `unregister_key(ctx, registration)` | function | yes | §8.3 |
| `list_devices(ctx)` | function | when `device_limit` is set | §8.4 |
| `remove_device(ctx, id)` | function | when `device_limit` is set | §8.4 |
| `peer(ctx, server, hop_mode, entry, transport?)` | function | for a WireGuard provider | §9 (`transport` only for a provider that declares `transports`). The declared `capabilities.tunnel` decides which of `peer()` or `tunnel()`/`credentials()` the core calls; a module may export the other kind's names, but the core never calls them (it refuses such a call as `unsupported` without running the function) |
| `tunnel(ctx, server, hop_mode, entry)` | function | for a process-tunnel provider | §9.1 |
| `credentials(ctx)` | function | for a process-tunnel provider | §9.1 |
| `validate_options(opts)` | function | no | §11 |
| `rpc` | object | no | §12 |

## 3. Calling conventions and results

- Every function takes `ctx` as its first argument (§5).
- Every function except `session_status` and `validate_options` returns a
  **result**:
  - success: `{ ok: true, …payload }`
  - failure: `{ ok: false, error: { code, message, retry_after? } }` (§10)
  - `login` only: `{ ok: false, next: { step, data? } }`, which asks for
    another step.
- A provider does not throw. The core catches a throw anyway, logs it, and
  treats it as `error.code = 'provider'`. A throw is still a provider bug.
- Values crossing the boundary are JSON-shaped: strings, numbers, booleans,
  arrays and objects. No functions, regexps or file handles. The only
  exception is the `pattern` of an option declaration (§11).
- Timestamps are epoch seconds (`int`). Durations are seconds.
- Calls are bounded in time (§5 `ctx.http`). One `register_key` call must
  finish in under 60 seconds, because the core's apply worker budgets for it.
- The core may call `fetch_servers` and the key functions from different
  processes at the same time (rpcd, the daemon, the apply worker). Use
  `ctx.lock` for any read-modify-write of state that must not race (§5).

## 4. Capabilities

`capabilities` is a plain object. The provider states every field. None of
them has a default, so a missing field is a defect, not an implied "no". The
exceptions are `servers_scope`, `tiered`, `tunnel`, `pooled`, `mtu`,
`exclusive_devices` and `transports`, added in version 2: they are optional
and their absence means the default given below. `validate_capabilities()` checks all of them.

| field | type | meaning | what the core and UI do with it |
|---|---|---|---|
| `login` | `'browser_srp' \| 'token' \| 'account_number' \| 'device_code' \| 'none'` | How the user signs in (§6.2). | The UI picks the plugin's login form. rpcd relays the payload unchanged. With `'none'`, no sign-in is offered and `session_status` always reports logged in. |
| `hop_modes` | array of `{ id, entry, ipv6 }`, non-empty | The connection kinds the service offers. **The first entry is the default.** `id` matches `^[a-z][a-z0-9_]{0,31}$` and is the value of the instance's `option hop_mode`. `entry` is one of `'none'` (one server, one hop), `'fixed'` (the server record already encodes its entry, e.g. a Secure Core or Double VPN server) or `'select'` (the core picks a second server as the entry, §9). `ipv6` is a boolean: whether IPv6 can be routed into the tunnel in this mode at all. | The UI builds the hop-mode selector from it and the plugin labels it. Selection only ever considers servers whose `Server.hop_modes` lists the instance's mode. A Tor exit or a Secure Core server is never chosen by accident, and no mode falls back to another. For `'select'` modes the core also selects an entry server (§9). A server forwards IPv6 only if `Server.ipv6 && hop_mode.ipv6`. |
| `ipv6` | `'none' \| 'per_server' \| 'all'` | Where tunnel IPv6 is decided: never, per server (`Server.ipv6` varies), or on every server (`Server.ipv6` always true). | `'none'`: the UI offers only `ipv6_mode` `block` and `off`. `'per_server'`: `auto`, the per-server badge and the `require_ipv6` option. `'all'`: `auto` without `require_ipv6`, because it would filter nothing. |
| `dns` | array of `{ id, v4: [..], v6?: [..] }` or `{ id, from_registration: true }` | In-tunnel or provider resolver variants. `id` is the value of `option vpn_dns`; `'off'` is reserved by the core for "do not override DNS". `from_registration` means the resolvers come from the key registration (§8.2). | The DNS selector lists `off` plus these variants. The routing layer pushes the chosen addresses. The DNS stamp records the addresses, not just the variant id, so a change of addresses under the same id is applied too. |
| `device_limit` | `null` or positive int | How many keys or devices the account may hold, when the service enforces a limit. | The UI shows used/free slots (`list_devices`) and warns that every instance takes one. Deleting an instance unregisters its key. A `device_limit` error leads the UI to the device list. Requires `list_devices` and `remove_device`. |
| `key_source` | `'core' \| 'provider'` | Who makes the WireGuard keypair (§8.1). Required for a WireGuard provider; a process-tunnel provider has no key and must not state it. | `'core'`: the core runs `wg genkey`, keeps the private key and passes only the public key to `register_key`. `'provider'`: `register_key` gets `null` and returns the private key in the registration. |
| `servers_need_login` | bool | Whether `fetch_servers` needs a session. | If true, the core refreshes the cache only while logged in, and again after a login, because the list may depend on the account. If false, the server picker works before sign-in. |
| `servers_scope` | `'provider' \| 'account'`, optional (default `'provider'`) | Whose list `fetch_servers` returns. `'provider'`: the same servers for every account of the service. `'account'`: each account has its own (the generic WireGuard provider: the configurations imported into it). | `'provider'`: one list per provider, shared by all its accounts and fetched with one of them (§7). `'account'`: one list per account, fetched in that account's context. |
| `tiered` | bool, optional (default `false`) | Whether the service's plans differ in which servers they may use. A tiered provider puts `tier` on every server (§7) and reports the account's `tier` in `account_info` (§6.5), which it must therefore have. Not with `servers_scope: 'account'`. | Each account is offered and selects only the servers its plan includes (`Server.tier <= account tier`); an account whose tier was never read gets the tier-0 servers only, and an error never widens a known tier. Without `tiered` there is no such filter, whatever fields happen to be on the servers. |
| `pooled` | bool, optional (default `false`) | Whether a server stands for its whole location: behind its address is a pool the service balances itself, as its own apps present one location. Such a provider lists one server per city in each hop mode (`validate_servers`). | The page counts locations rather than servers (cities in a country, none on a city), offers no specific server for a new choice and shows one an instance already has pinned, so it can switch back; rotation moves between the chosen locations, and with one location there is nothing to rotate. The core selects, pins and rotates as for any provider. |
| `tunnel` | `{ kind: 'wireguard' }` or `{ kind: 'process', engine }`, optional (default `{ kind: 'wireguard' }`) | What carries the traffic. `'wireguard'`: a WireGuard interface and peer. `'process'`: a supervised userspace engine on a TUN the core owns. `engine` names one of the engines the core drives (`contract.ENGINES`: `trusttunnel`). A process tunnel has no `key_source`, no hop mode with `entry: 'select'`, no `dns` variant `from_registration`, `ipv6: 'none'`, `device_limit: null`, no `mtu`, no `exclusive_devices` and no `transports`. | `'wireguard'`: everything in §8 and §9. `'process'`: the provider answers `tunnel()` and `credentials()` instead of `peer()` (§9.1); the core renders the engine's configuration from them and owns routing, the kill switch and DNS as for WireGuard. |
| `mtu` | int 1280..1500, optional (default absent) | The MTU the service expects its WireGuard tunnels to run with. Only a WireGuard provider may state it: the MTU of a process tunnel's TUN is the core's. | An instance whose `option mtu` is empty runs with this value. The core writes it to the interface as it writes a value of the instance's own, on apply and on rotation; a value the instance has set wins, and the instance's own option is never written. The page shows it as what an empty field means, and its recommendation for the WAN never exceeds it. Once a provider stops stating it (after an upgrade), the instance's next apply removes the option. |
| `exclusive_devices` | bool, optional (default `false`) | Whether one of the account's devices may serve only one instance at a time: the service ties a device to one tunnel (one key, one set of addresses), so two instances on one device would take each other's place. Only a WireGuard provider may state it. Every registration then names its device (`id`, §8.2). | The core never records one device id for two instances of the same account (§8.2): a first registration or renewal naming a device another instance holds is refused with `invalid_input`, given up again, and nothing reaches the interface. A renewal must answer the device it renews. Clearing or deleting an instance takes its tunnel down and its key off the interface, each step checked, before its registration is forgotten (§8.3); `remove_device` is refused with `busy` while an apply runs (§8.4). The provider reads which devices are held with `ctx.account_registrations()` (§5). A provider should declare it from its first version: when one adopts it later, the core marks each existing registration as it keeps or records it under the capability, and a registration that has passed through neither keeps the old clear and delete until it does. |
| `transports` | non-empty array of `{ id, mode, hop_modes? }`, optional (default absent) | What can carry the tunnel's packets to the server beside plain UDP. Only a WireGuard provider may state it. `id` matches `^[a-z][a-z0-9_-]{0,31}$`, is unique, and is the value of the instance's `option transport`; `udp` is always there and is not declared. `mode` is one of the modes of the core's relay (`contract.RELAY_MODES`): `proton-tls`, `proton-tcp`, `udp2tcp`. `hop_modes`, optional: the ids of the provider's hop modes the transport carries, a non-empty array of unique ones; absent, it carries them all. A service that picks the exit by the UDP port at the entry cannot do so over a framing that has no port, and names the others here. | The user chooses one per instance; the default is `udp`, and a provider without `transports` offers nothing else. For another one the core asks `peer()` for it and needs `relay` in the answer (§9), points the kernel's peer at a relay on the router's loopback, and keeps the server's own address beside it: the endpoint guard, the uplink, the leak check, a rotation and the status go by that one. An instance set to a transport its provider does not offer, or to a hop mode its transport does not carry, is not runnable, and `peer()` is not called for it. It never falls back to `udp` or to another hop mode. The relay is the program of the optional package `burrow-relay`, one supervised process per instance, running as its own user and bound to the device of the instance's uplink; it is ready before the tunnel comes up and is stopped after the tunnel went down. Without the package, or while the relay does not run, the instance stays down and says why. This is asked again before every start and while the tunnel is up: a provider that stops offering the transport, takes the hop mode off it, or runs it in another `mode`, stops the instances that are on it. |
| `features` | array of ids | Server feature tags this provider may put in `Server.features` (`p2p`, `streaming`, `free`, `owned`, …). | Filter chips and badges in the server list, labelled by the plugin. The core never acts on a feature. Anything that changes behaviour must be a hop mode or a capability. |
| `options` | array of option declarations | Provider-specific UCI options (§11). | The core reads, type-checks and passes them as `ctx.options`. The plugin renders them in "provider settings". |

## 5. The context object (`ctx`)

The core builds a **fresh `ctx` for every call**. It is the provider's only
channel to the outside. rpcd, the daemon and the apply worker each build their
own, so nothing a provider leaves on a `ctx` object survives to the next call:
what must persist goes into the secret stores. The test double
`burrow/tests/contract/ctx.uc` builds contexts the same way, fresh per call
over one shared backing (stores, clock, log).

**Which calls get which context.**

Every call is made for one **account**: a `config account` section of
`/etc/config/burrow`, named by the user, of which a router may have several
per provider. `ctx.account` is its id; its secrets, locks and options are the
ones the call sees.

| context | `ctx.instance` | calls |
|---|---|---|
| account | `null` | `session_status`, `login`, `logout`, `maintain`, `account_info`, `fetch_servers`, `list_devices`, `remove_device`, every `rpc` method |
| instance | the instance name | `register_key`, `unregister_key`, `peer` |

An instance context is also an account context: the instance's account.
`fetch_servers` of a provider list (`servers_scope: 'provider'`) runs in the
context of the account the core fetches the list with (§7).

A provider may refuse a call in the wrong context with `invalid_input` (the
fake provider does, so the suite has to get this right).

| member | type | meaning |
|---|---|---|
| `ctx.contract_version` | int | The core's contract version. |
| `ctx.provider` | string | The provider id. |
| `ctx.account` | string | The id of the account this call is for (`^[a-z][a-z0-9]{1,15}[0-9]{1,5}$`, e.g. `proton2`). An identifier only: the provider never keys anything of its own on it, since its stores are already the account's. |
| `ctx.instance` | string or null | The instance this call is about, or `null` for an account call (table above). |
| `ctx.settings` | object or null, read-only | The core's settings of that instance (`name`, `hop_mode`, `locations`, …), null in an account context. Informational only. The provider must not make the core's policy decisions with them. |
| `ctx.options` | object, read-only | The validated provider options (§11), keyed by name **without** the `<id>_` prefix and already typed (bool, int or string). |
| `ctx.http(req)` | function → response | The only network access (below). |
| `ctx.secrets` | store | Root-only secret storage, account scope (below). |
| `ctx.instance_secrets` | store or null | The same, scoped to `ctx.instance`. Null when `ctx.instance` is null. |
| `ctx.lock(name, max_age, fn)` | function | Runs `fn()` under an exclusive cross-process lock named `<name>`, one per account. The lock is held for as long as its holder runs and let go when it ends, however it ends, whatever its age. `max_age` counts only for a lock file burrow 0.1.x left at the lock's name: one younger than `max_age` seconds makes the lock busy. Waits up to 30 s, then returns `{ ok: false, error: { code: 'busy', … } }` instead of calling `fn`. During an upgrade from 0.1.x, an old operation still running and a new one can overlap until the package's postinst has stopped the old ones. |
| `ctx.log(msg)` | function | One syslog line, tagged `burrow` and the provider id. The core strips control characters, caps the length and **redacts every string that was ever in the account's secret file (all scopes) and every value of a login payload**, as seen by the process. Redaction is decided by that provenance, and it is remembered for the life of the process: a token that a logout deleted or a refresh replaced stays redacted afterwards. Only strings of fewer than 4 characters are exempt, because they cannot carry a credential and cutting them out would shred ordinary words. Even so, never log secrets. |
| `ctx.progress(info)` | function | Optional progress of a long `fetch_servers`, e.g. `{ stage: 'download', loaded: 1250, total: 7000 }`. It lands in the provider's fetch-status file the UI polls. Only scalar fields are kept (strings single-line, at most 128 characters). |
| `ctx.now()` | function → int | The clock in epoch seconds. Use it instead of `time()`, so tests can move it. |
| `ctx.owner()` | function → `{ boot_id, pid, starttime }` | The process making this call: the boot it runs in, its pid and that process's start time. For a provider that records who holds a request of its own in flight, so that another process can tell a live holder from one that is gone. Not secret. |
| `ctx.owner_alive(owner)` | function → bool | Whether a process recorded by `ctx.owner()` still runs: the same boot, and its pid held by the process that started at the recorded time. A reboot or an exited process makes it false. When the router offers no boot id it answers true, so a holder is never declared dead on a guess: keep a deadline of your own as well. The rule is the one the core keeps for its own reservations. |
| `ctx.account_registrations()` | function → array or null | Which device ids this account's instances of this provider hold registrations for: `[ { instance, id } ]`, sorted by instance, `id` null for a registration that names none. Read from the core's registration store, read only, no network; nothing else of a registration is given. `[]` when there are none, **null when the store cannot be read** or holds an entry whose owner cannot be told (one of another shape, a registration without a valid provider or account, or, for an account, a record of this provider from before accounts): never read that as "none", refuse what depends on it. An instance whose repair mark may still put back an earlier registration of another device is listed with that device as well, since its interface may still hold it. Available in account and instance contexts. For a provider whose devices are exclusive (§4) the core enforces what this shows; the provider uses it to tell the user which devices are free. In the contract tests (§18) the context answers it from the registrations the suite records. |
| `ctx.random(nbytes)` | function → string or null | `nbytes` (1 to 256) bytes from the kernel's random generator, as a string, or null when the count is not one or none can be had. For identities that must not repeat across callers (a session identity, a request id): ucode's `math.rand` is seeded from the clock alone, so two processes started in the same millisecond draw the same numbers. A provider that gets null goes without, rather than falling back to `math.rand`. Not for keys: those come from `ctx.exec`'s tools. |
| `ctx.exec(argv, stdin)` | function → `{ code, stdout, error? }` | Runs a **local** tool for computation the core does not provide. No shell interprets anything the provider passes: the command line is one of the fixed lists below, each word quoted, and `stdin` (at most 256 KiB) reaches the tool from a 0600 file on the run directory (tmpfs), deleted when the tool exits; `stdout` comes back byte for byte. This is a **runtime boundary the core enforces**. Only these exact argument lists run (`contract.EXEC_ALLOW`, checked by `contract.validate_exec()` on every call): `openssl genpkey -algorithm ED25519` (new key, PEM on stdout) · `openssl pkey -pubout` (PEM private on stdin → PEM public) · `openssl pkey -outform DER` (PEM private → PKCS#8 DER; the seed is its last 32 bytes) · `openssl pkey -inform DER -pubout` (DER rebuilt from the seed → PEM public) · `openssl dgst -sha512 -binary` (seed → SHA-512) · `wg genkey` · `wg pubkey`. Every form reads stdin and writes stdout, so no file can be read or written: openssl's `-in`, `-out`, `-config`, `-engine`, `-pass file:` and its positional file arguments are refused, and so is any other order or extra flag. The tool is named bare (no path). Base64 and byte slicing are done in ucode, which is why `openssl enc` is not on the list. A refused command does not run and answers `code: 126` with the reason in `error`. Shells, `uci`, `ubus`, `ip`, `wg set` and anything that writes configuration or uses the network are therefore impossible. Secrets go through `stdin`, **never through `argv`** (argv is visible to every user in `ps`), and the suite fails a provider that puts one there. A pipeline such as Proton's `openssl … \| openssl dgst` becomes chained calls, each step's `stdout` passed to the next as `stdin`. Extending the allow-list is a contract change (§14). |

**`ctx.http(req)`**

- Request: `{ method, url, headers?, body?, form?, timeout?, large?, max_size? }`.
  - `url` must be `https://`.
  - `body` is an object, sent as JSON with `Content-Type: application/json`.
  - `form` is an object of non-empty field names and **string** values (an
    empty value is allowed), sent as
    `application/x-www-form-urlencoded` (what an OAuth token endpoint takes).
    The core encodes it byte by byte: the unreserved characters of RFC 3986
    stay, every other byte becomes `%XX`, a space included (`%20`, never `+`).
    The fields keep their order. A request carries `body` or `form`, not both;
    either is staged in the same 0600 file, never on a command line, and the
    256 KiB limit applies to the encoded form. Form values are redacted from
    the log like login payload values (§5 `ctx.log`).
  - `timeout` is in seconds: default 60, capped at 180. It bounds the whole
    call, retries included (below).
  - `large` selects the response mode (below). `max_size` (bytes) lowers the
    cap of a large response; it cannot raise it above 32 MiB.
- Response: `{ status, headers, body, json, error? }`.
  - `status` is the HTTP status, or **0 when no complete response arrived**
    (DNS, connect, TLS, timeout, size cap). `error` then says which. A
    transfer curl reports as failed is status 0 even when a status line had
    already arrived (a timeout or a broken connection mid-body, a size cap
    hit after the headers): the partial body is discarded, never handed over.
  - A connection that failed is tried again by the core, three attempts in
    all, 1 s and then 3 s apart, while the `timeout` leaves at least 5 s for
    another: for any method when the request provably never reached the
    server (the host did not resolve, the connection was refused, the TLS
    handshake failed), and only for a GET when it may have (a timeout, an
    empty reply, a connection broken off). Never once a status arrived: an
    HTTP error or a rate limit is the provider's to handle. Each retry is
    logged once, as information; a call that still fails says
    "… after N attempts". Nothing is retried while the core holds its
    accounts lock, nor while burrow is stopping. The time is kept on the
    monotonic clock and taken again before every attempt, the first
    included: curl gets what is left of `timeout`, or of the deadline of
    the operation the call is part of, rounded up to a whole second (one at
    least, so a one-second request is made), and once that is spent no
    attempt starts and the call says it timed out. Should the router offer
    no monotonic clock at all (neither ucode's nor the kernel's uptime), a
    call is made once and never tried again.
  - An uplink that cannot reach the API (an operator blocking its name or
    its addresses) is gone around: a call whose connection failed in a way
    that provably sent nothing (the cases above, a certificate that did not
    verify, and for a GET also those that may have) is made once through an
    up tunnel of the **same provider** before it is tried again as above —
    curl bound to the tunnel's device (named as an interface only, so a
    device gone by then fails the attempt rather than being looked up as a
    host), the API's name resolved through that tunnel (DNS over HTTPS to
    1.1.1.1 or 8.8.8.8 by address), so neither the call nor its lookup
    leaves through the uplink. The same rule holds after each attempt
    through a tunnel: one that may have reached the server without an
    answer ends the call with its failure, unless the call is a GET, so a
    POST is never made a second time by another path. The request, its headers
    and TLS verification are the same; one information line says the call
    went through the tunnel. Once a call had to, the provider's next calls
    try the tunnel first and the uplink again after an hour. With no tunnel
    of the provider up, nothing changes. The provider does nothing for it.
  - `headers` names are lower-case.
  - `body` is the response text.
  - `json`: see the two modes.
- **Normal mode** (`large` absent or false): the body is read through a pipe,
  capped at **1 MiB** (a longer response is status 0, "ask for it with
  `large`"), and parsed: `json` is the parsed body, or null when it is not
  JSON.
- **Large mode** (`large: true`), for bodies that are big or that must not be
  parsed whole: curl streams the body to a file on tmpfs, refusing more than
  `max_size` (default and ceiling 32 MiB) itself, so an oversized download
  never lands. The core then reads the file **once** into `body` (one
  allocation, no pipe concatenation), deletes it, and hands the text over
  **raw: `json` is always `null`** and the core never calls `json()` on it.
  The provider parses `body` itself, incrementally when the size calls for it.
  Error bodies arrive the same way. They are small, so the provider may
  `json()` them.

  This is Proton's `/vpn/logicals` path, carried over unchanged. Today
  `api_call({ out_file, max_filesize })` streams the 13 MB body to a tmpfs
  file, `cache.uc` reads it back with one `readfile()`, and `normalize_body()`
  splits the text on the `"Name"` key and parses one logical at a time. The
  peak is the body plus one logical plus the growing normalized list, instead
  of about 14 times the body for a whole parse, which is what got the service
  OOM-killed on small routers. With `large: true` the provider gets the same
  text and runs the same walk. A core that parsed the body first would bring
  the peak back before the provider could avoid it, which is why large mode
  has no `json`. The ctx test double behaves the same way, so a provider that
  reads `json` in large mode fails the suite.
- What the core guarantees:
  - Nothing of a request appears in a command line: curl reads its options,
    **the URL included**, from a config file and the body from a second
    file. Both are 0600 on the run directory (tmpfs) and deleted when curl
    exits. They are files and not pipes because a pipe would have to be
    filled before curl starts and holds as little as one page, so a larger
    input would block forever with nothing running to drain it.
  - A URL with userinfo (`user:password@host`) is refused: credentials go
    in headers.
  - A header name must be a token (letters, digits, dashes) on one line. A
    header value, or the URL, containing CR, LF, `"`, a backslash or NUL is
    refused (status 0), so a value cannot inject curl options: curl's config
    parser reads a new line as a new option, unescapes backslash sequences
    and stops at NUL.
  - A request body is at most 256 KiB; a larger one is refused with status 0.
  - TLS is always verified, and redirects are not followed.
  - The core adds only a neutral `User-Agent: burrow/<version>` unless the
    request sets its own.

**Secret stores (`ctx.secrets`, `ctx.instance_secrets`)**

- Interface: `get(key)`, `set(key, value)`, `delete(key)`. Values are
  JSON-shaped.
- The core keeps them per account in `/etc/burrow/accounts/<account>.json`,
  mode 0600 from the moment the file is created, directory 0700
  (`BURROW_STATE_DIR` relocates it for tests). One file holds both scopes:
  `{ "provider": { … }, "instances": { "<instance>": { … } } }`. It is never
  stored in UCI and never shown in LuCI.
- A missing file is an empty store. A file that exists but cannot be read
  or parsed is left exactly as it is: `get` answers null, `set` and
  `delete` return false, and the log says why. Reading it as empty and
  writing back would replace every other scope's secrets with the one value
  being set. A write that cannot complete (a full tmpfs, a file-size limit)
  also returns false and leaves the previous file in place.
- Each `set`/`delete` is an atomic write under the core's own lock.
  Read-modify-write sequences that span an HTTP call (refresh-token rotation)
  need `ctx.lock`.
- Account scope holds the account: tokens, session, account number.
  **`logout` must leave the account scope empty.** Another account of the
  same provider has a file of its own and is never touched.
- Instance scope (`ctx.instance_secrets`, only in an instance context) holds
  what belongs to one instance's key, e.g. Proton's Ed25519 seed. It survives logout because keys outlive sessions. The core
  deletes it after `unregister_key` when the instance's key is discarded.
- The core keeps non-secret registration metadata (§8.2) in its own state.
  The provider does not have to store it.

## 6. Authentication

A session belongs to **one account**: each `config account` section signs
in on its own and is shared by the instances that name it. Two accounts of
one provider (a free and a paid Proton account, two WireGuard services) are
two sessions in two stores; the provider sees only the one its `ctx` is
for.

### 6.1 `session_status(ctx)` → status

`{ logged_in: bool, account?: string, expires_at?: int, action?: id, session_epoch?: int, pending_action?: id }`

- **Local only: no network request.** The UI polls it every few seconds. The
  suite checks this.
- `expires_at`: when the session ends and the user must sign in again. Once
  `ctx.now()` passes it, `logged_in` must be false. This is the session, not
  the account's paid time: Mullvad's account expiry belongs in
  `account_info`.
- `action`: what the UI should prompt for. The core knows `login` (show the
  login form) and `second_factor` (resume a pending login). Any other id
  (e.g. `account_expired`) is rendered by the plugin.
- `session_epoch`: optional, a non-negative integer the provider raises with
  every new sign-in. The core uses it to tell a session it has finished
  setting up from a new one.
- `pending_action`: optional, only for `login: 'device_code'`. A sign-in
  waiting in the background (`'device_pending'`), **whether or not a session
  is already working**: a new sign-in started before the old one runs out
  shows here while `logged_in` stays true.

### 6.2 `login(ctx, payload)` → result

The payload is relayed unchanged from the plugin's form. The payload for each
login type:

| `login` | payload(s) | notes |
|---|---|---|
| `token` | `{ token }` | One step (Nord: the access token from the dashboard). |
| `account_number` | `{ account_number }` | One step (Mullvad: 16 digits). |
| `browser_srp` | 1. `{ step: 'info', username }` → `next: { step: 'proof', data: { modulus, server_ephemeral, salt, srp_session, version } }` 2. `{ step: 'proof', username, srp_session, client_ephemeral, client_proof }` → `ok` or `next: { step: 'totp' }`, either with `data: { server_proof }` 3. `{ step: 'totp', code }` → `ok` | The password never leaves the browser. The plugin computes the proof and checks `server_proof`. |
| `device_code` | `{ step: 'start' }`, `{ step: 'poll' }`, `{ step: 'resume' }`, `{ step: 'cancel' }` | OAuth 2.0 device authorization (RFC 8628). `start` answers `next: { step: 'confirm', data: { user_code, verification_uri, verification_uri_complete?, expires_at, interval } }`: the code and where the user confirms it. `poll` answers `ok` once the code is confirmed, the same `next` while it is not, `bad_credentials` when it expired or was refused (start again). `resume` hands the pending `confirm` back without a request (a closed dialog reopened). `cancel` drops the pending sign-in and answers `not_logged_in`. The device code itself never leaves the router. `maintain()` polls a pending code too, so a sign-in completes when the page was closed. |
| `none` | — | `login` returns `{ ok: true }` and does nothing. |

- Any type may answer `next` (e.g. a second factor). The plugin then sends
  `{ step: next.step, … }`.
- While a step is pending, `session_status` reports `logged_in: false` with
  `action: 'second_factor'`.
- A successful result may carry `account` (display string) and `data` (for
  the plugin).
- Errors:
  - `bad_credentials`: the payload was refused.
  - `second_factor`: a wrong code. The pending session stays, so the user can
    retype it.
  - `client_rejected`: version gate, captcha.
  - `rate_limited`, `network`, `provider`: see §10.

### 6.3 `logout(ctx)` → result

Best-effort server-side revocation, then the local session is forgotten
**whatever the API said**. Afterwards the account scope of `ctx.secrets` is
empty. Before calling it, the core takes down every instance of that
account; another account's instances are not touched. Registrations are not
removed: they outlive the session.

### 6.4 `maintain(ctx, opts?)` → result (optional)

Called by the daemon on its tick (about once a minute) and before
`fetch_servers` / `register_key`. It refreshes whatever needs refreshing
(access tokens, rotating refresh tokens) and **must be cheap when nothing is
due**.

- `opts` is optional. `{ force: true }` asks for a refresh now, whether or
  not one is due (the user's "refresh session" button). Without a session a
  forced call answers `not_logged_in`; an unforced one is a no-op `ok`.

- On a definitive refusal, the provider drops the session and returns
  `session_expired`.
- Network trouble returns `network` and leaves the session alone.

### 6.5 `account_info(ctx)` → `{ ok, account }` (optional)

Online, on demand, for the account line of the status card and the Providers tab:
`account: { name?, plan?, tier?, expires_at?, devices_used?, devices_max? }`.
With no session it returns `not_logged_in`.

For a provider with a `device_limit`, the core also asks it when an instance
is created on an account or moved to one: `devices_used` (all the account's
devices, other routers and phones included) plus the router's instances on
that account that hold no device there yet must be below `devices_max`, or
the change is refused with `device_limit`. A `devices_max` of 0 means the
account has no maximum of its own; one that is absent or not a positive
integer is the `device_limit`. The count is asked before the core takes its
lock and checked under it, and belongs to what the router had on the account
while it was asked (which instances hold a device there, which wait for one).
When that changes during the request or before the check (an instance
registers, is deleted or moved), the count is asked again, three times at
most for one create or move; one that does not settle leaves the decision to
the router's own instances. The check is advisory: the provider refuses a
registration past its limit itself, so the core never refuses on a count its
own changes made stale. An instance that already holds a device on the
account is never refused. When `account_info` fails or gives no `devices_used`, the core
counts the router's instances on the account against `device_limit`, as it
always has.

A tiered provider (§4) reports `tier`, an integer 0..99: the highest
`Server.tier` the plan includes. The core reads it after a sign-in, when it
fetches a provider list with the account, and at most once per
`cache_refresh_interval` otherwise (a failed read included), and keeps the
last valid answer of the current sign-in. A failed call, or an answer without
a valid `tier`, changes nothing: a known plan is never widened by an error.
An answer belongs to the sign-in it was asked under: one that arrives after a
sign-out or a new sign-in is dropped, and a new sign-in starts without a tier
until its own is read.

## 7. Servers

### `fetch_servers(ctx)` → `{ ok: true, servers: [Server] }`

- Called by the cache-update worker, never inside an rpcd request. May take
  up to a few minutes.
- It may report progress with `ctx.progress`. This is optional and the suite
  does not require it; without it the UI shows only "running".
- Returns the **whole** list, normalized. The core validates it
  (`validate_servers`), groups it into the country/city tree, stores it, serves
  it to the UI and selects from it.
- Whose list it is follows `capabilities.servers_scope` (§4). A provider list
  is one cache file for all the provider's accounts. The core fetches it with
  one of them: among the signed-in accounts (any account when the list needs
  no session), the one of the highest tier known, ties to the lowest id. For
  a tiered provider the list records the tier it was fetched with; when a
  signed-in account's tier is higher, the list is fetched again with that
  account at once. An account list (`'account'`) is one cache file per
  account, fetched in that account's context.
- On failure, the core keeps the previous cache: a stale list still lets
  rotation work.
- The provider drops servers that are offline or unusable for WireGuard.
- The provider keeps no raw response once it has normalized it. Large bodies
  (Proton's is about 13 MB) should be parsed incrementally where possible.
  The provider never holds the parsed body and the normalized list in full at
  the same time.

### The normalized `Server`

| field | type | required | meaning |
|---|---|---|---|
| `id` | string `^[A-Za-z0-9][A-Za-z0-9#._:+-]{0,63}$` | yes | Stable and unique within the list. It is what `option fixed_server` pins and what rotation excludes. Proton: the logical name (`NL#85`). Nord: the hostname. Mullvad: the relay hostname. |
| `name` | string ≤128 | yes | Display name. |
| `country` | `^[a-z]{2}$` | yes | ISO 3166 alpha-2, lower case, of the **exit** (the visible IP). The provider maps non-ISO codes (Proton `UK` → `gb`). |
| `city` | string ≤128 | yes | Display name of the exit city (may be empty). |
| `city_code` | `<country>-<slug>`, `^[a-z]{2}-[a-z0-9]+(-[a-z0-9]+)*$` | yes | Location code used by `list locations`. It starts with `country`. |
| `entry_country` | `^[a-z]{2}$` | no | For `'fixed'` multi-hop servers: where the tunnel enters (Secure Core `ch`, Double VPN's first country). |
| `load` | int 0..100 or null | no | Current load in percent. Null when the service publishes none (Mullvad). |
| `score` | number | no | Provider ranking hint, lower is better (Proton `Score`). Informational: core selection is uniform random within the filters. |
| `hop_modes` | array of declared hop-mode ids, non-empty | yes | Which modes this server serves. Proton and Nord servers serve exactly one. A Mullvad relay serves both `standard` and `multihop`. |
| `ipv6` | bool | yes | Whether the server forwards IPv6 through the tunnel. It must agree with `capabilities.ipv6`. |
| `latitude`, `longitude` | numbers, degrees: -90..90 and -180..180 | no | Where the server is: both or neither. The core keeps one position per `city_code` (the first server of a city that gives one), so the servers of one city give the same; the contract suite checks that. It selects the entry of an `entry: 'select'` mode near the router by it (§15). Mullvad: its city's `latitude`/`longitude` from `/app/v1/relays`. Proton and Nord do not give it: their entries are fixed by the server, so nothing would read it. |
| `features` | array of declared feature ids | no | Tags for the UI (§4). |
| `aliases` | array of ids | no | Other names that should match a pin, e.g. Proton per-server domains. They must not collide with another server's `id`. |
| `tier` | int 0..99 | for a tiered provider (§4) | The lowest plan tier that may use this server (0: every plan). An account is offered, and the core selects, pins and enters through, only servers with `tier <= ` the account's tier (§6.5). In a tiered list a server without a valid `tier` is invalid and dropped. Proton: `logical.Tier`. |
| `endpoints` | array of 1..16 `{ host, host6?, port, public_key, hop_port? }` | yes | How to reach the server. `host` is an **IPv4 or IPv6 literal, never a name**: the underlay gate, the endpoint guard and the uplink reconcile all key on the address, and a name would need a DNS lookup outside the tunnel. `host6` is an optional IPv6 entry address. `port` is the port a single-hop peer uses. `public_key` is the server's WireGuard key. `hop_port` is the port on an entry server that forwards to this server when it is the exit of an `entry: 'select'` mode (Mullvad's per-relay `multihop_port`). Proton: one endpoint per physical server of a logical. |
| `endpoints` of a process-tunnel provider | array of 1..16 `{ host, port, server_name }` | yes | `host` is an **IPv4** literal (a process tunnel is reached over IPv4), `port` the port the engine connects to, `server_name` the host name its TLS certificate carries. `public_key`, `host6` and `hop_port` do not belong here. |
| `raw` | object, ≤1 KiB as JSON | no | Provider-private data (e.g. a selection hint of the service's own). Stored for every server, so keep it small. The core and UI ignore it, and `peer()` must not need it for anything §9 checks. |

All text fields are single-line and at most 128 characters. They travel over
ubus (1 MiB frames) and into the tmpfs cache.

## 8. Keys

### 8.1 Three ways a key comes to exist

| style | provider | `key_source` | what `register_key` gets and returns |
|---|---|---|---|
| **Device registration**: the client makes a key and registers its public half. Limited slots. | Mullvad | `core` | gets `{ public_key }`; returns addresses and a device id |
| **Certificate registration**: the provider's own key type, from which the WireGuard key is derived. Expires and is renewed. | Proton | `provider` | gets `null`; generates an Ed25519 key (via `ctx.exec` openssl), keeps the seed in `ctx.instance_secrets`, registers it, derives the X25519 key, returns `private_key`, addresses, serial, `expires_at`, `refresh_at` |
| **Assigned key**: the service hands out the private key. | Nord | `provider` | gets `null`; fetches the account's key; returns `private_key` and the fixed address |

The key is **per instance, not per server**. One registration works on every
server of the provider. Rotation and the apply loop only change the peer,
never the key. This is why `peer()` must be offline (§9) and why the core
never calls `register_key` while choosing a server.

### 8.2 `register_key(ctx, key, prev, opts?)` → `{ ok: true, registration, changed? }`

- `key`: `{ public_key }` when `key_source` is `core`, otherwise `null`. The
  core keeps the private half and never passes it to the provider.
- `prev`: the registration the core stored for this instance, or `null` for a
  first registration. With `prev`, the call is a **renewal**: re-register the
  same key (Proton `Renew`), upload a rotated key to the same device
  (Mullvad `PUT …/pubkey`), or fetch the assigned key again (Nord). It must
  not take another device slot.
- `ctx.instance` names the instance and `ctx.account` its account. Neither
  is sent to the service: an instance's name is the router's own business.
- `opts`: optional, set by the core only; a provider that does not need it
  ignores it, and the core may leave it out.
  - `{ force: true }` asks for a renewal from the service now, whatever a
    cache would say (the core suspects the credential it has); a provider
    that keeps a cache must not answer such a call from it.
  - `{ force: true, new_app_id: true }` additionally asks a provider whose
    service identifies the client by an id of its own (a client-generated
    application id, shared by the account's instances) to replace that id
    and obtain new credentials with it. The core sends it only on evidence
    that the current credentials were refused (the engine reported an
    authentication failure), never for an endpoint that merely does not
    answer; the provider may limit how often it honours it (once a day per
    account) and otherwise treats the call as a plain forced renewal. A
    provider without such an id ignores the flag. Process tunnels only.
  - `changed` (optional, boolean) in the answer says whether what the
    service handed out differs from what was there before. The core does not
    rely on it: it compares the `credentials()` revision itself.
- **Process tunnels.** For a provider whose `capabilities.tunnel` is of kind
  `process`, `key` is always `null` and the call means "make sure this
  instance can connect": typically, that the account's credentials exist and
  are fresh. The registration then carries **no** `private_key`,
  `public_key`, `addresses` or `dns`: there is no key, and the core allocates
  the address the TUN carries. It carries `id?`, `name?`, `expires_at` and
  `refresh_at`, by which the core schedules the renewal as for any key.

**Registration**:

| field | type | required | meaning |
|---|---|---|---|
| `private_key` | WireGuard key | iff `key_source == 'provider'` | The interface's private key. The core writes it to `/etc/config/network` on the interface, as today, and strips it from everything it stores. |
| `public_key` | WireGuard key | no | Informational. |
| `addresses` | array of `address/prefix`, non-empty, at least one IPv4 | yes | The tunnel addresses for the interface: Proton's fixed `10.2.0.2/32` + `fd54:…:2/128`, Nord's `10.5.0.2/16`, Mullvad's per-device `/32` + `/128`. **The core persists them.** Mullvad does not return them again when listing devices. |
| `dns` | `{ v4: [..], v6?: [..] }` | when a `dns` variant has `from_registration` | Resolvers bound to this registration. |
| `id` | string | iff `exclusive_devices` | Provider handle: certificate serial, device id. Used by `unregister_key` and for matching devices to instances. With `exclusive_devices` it names the device, and the core compares it (below). |
| `name` | string | no | Device name as the service shows it. |
| `expires_at` | int | no | When the registration stops working. |
| `refresh_at` | int, ≤ `expires_at` | no | When the provider wants it renewed (Proton `RefreshTime`). |

The core stores the registration (minus `private_key`) per instance in its
root-only state. It schedules a renewal at `refresh_at`, or a margin before
`expires_at` when only that is given, and shows the expiry in the status. The
core decides the order: Proton's rule *register before persisting the key* is
now core policy for every provider. A failed registration never leaves an
orphaned key on the interface.

**Exclusive devices** (`capabilities.exclusive_devices`). When the core
records a registration, under the lock of its registration store, it refuses
one whose `id` another instance of the same provider and account already
holds: `invalid_input` "device … is already used by instance …". The
registration is then given up (`unregister_key`), as any that cannot be
stored, and nothing is written to the interface. An entry whose owner the
store cannot tell (see `ctx.account_registrations()`, §5) refuses it too
(`provider`): an unknown owner is never taken for another one. The record
is marked as made under this policy, so the core keeps to it when the
provider can no longer be loaded (§8.3). Two processes recording the
same device at once end with one record. The instance's own record does not
count against it, so a renewal passes. Further:
- A renewal (`prev` given) must answer `prev.id`. One that answers another
  device is refused (`provider`); the previous registration and the
  interface stay.
- An instance whose registration is still recorded while its key is no longer
  on the interface (a clear that did not finish) is registered again only on
  the device it holds. A registration naming another device is given up and
  answered `busy` "finish clearing this instance first": clearing it again
  completes the clear, and the next apply registers the new device.
- So the core's records, and any repair mark of an unfinished write, only
  ever name the device an instance held.
- A repair mark left from before the provider declared the capability may
  still name another device to come back. The repair gives it back only
  while no other instance holds it, checked under the store's lock;
  otherwise it answers `busy` and the mark stays until the instance is
  cleared.

### 8.3 `unregister_key(ctx, registration)` → result

- Called when an instance is deleted or its credentials are cleared, and
  before the core discards a key.
- **Idempotent**: an already-removed registration is `ok`.
- When the service cannot remove it, answer
  `{ ok: true, retained: true, message }`. The core logs the message and
  shows it. Example: Proton's token cannot revoke a certificate, so the
  provider shortens it to minutes.
- With nothing to remove, it is a no-op (Nord).
- A failure is logged, and the registration is forgotten all the same: it
  does not block the deletion.
- **Exclusive devices** (§4): before it forgets the registration, the core
  takes the tunnel down and removes the key, the addresses and the peer from
  the interface, committing that and reloading netifd, each step checked. A
  step that fails keeps the registration (its device stays taken) and the
  clear or delete answers the error, to be tried again; so does a forget the
  store cannot write. A delete removes the instance's configuration last, so
  one that stopped on the way is finished by the next. The same holds for a
  registration recorded under this policy whose provider cannot be loaded
  any more (its package removed or broken): the policy is read from the
  record. The device's own
  removal is the provider's (`unregister_key` may well retain it).

### 8.4 Device limit

When `capabilities.device_limit` is set:

- `list_devices(ctx)` (the context's account) → `{ ok, devices: [ { id, name, created_at? } ] }`.
  These are the account's registrations, including other devices (phones,
  other routers). The core marks which belong to which instance by matching
  `id` against its stored registrations.
- `remove_device(ctx, id)` (the context's account) → result. Frees a slot. The UI
  offers it after a `device_limit` error. For a provider whose devices are
  exclusive (§4) the core calls it only while no apply runs: it holds the
  apply lock for the call (tried without waiting) besides the write lock of
  every changing rpc method. While an apply runs the call is answered `busy`
  "an apply is running" without reaching the provider, and while it runs no
  apply starts. A device becomes an instance's only in an apply, so the
  provider can decide on the account's registrations as it reads them.
- `register_key` on a full account → `error.code = 'device_limit'`.
- The suite checks that a renewal (`prev` given) leaves the account's device
  set exactly as it was (same ids, same count), on a normal account and on a
  full one. It also checks that two instances get two registrations and that
  unregistering one leaves the other in place.

## 9. Peer

### `peer(ctx, server, hop_mode, entry, transport?)` → `{ ok: true, peer }`

**Offline and cheap.** Rotation and apply call it for every candidate. It
makes no network request (the suite checks this), uses only the arguments,
`ctx.options`, constants and the provider's own secret stores, and never
registers anything. A secret a peer needs, such as an imported
configuration's preshared key, is read from `ctx.secrets` here: it never
goes into a `Server` record, because the server list is not secret.

- `server`: a `Server` from the cache.
- `hop_mode`: a declared id that `server.hop_modes` lists. Otherwise the
  answer is `invalid_input`. It never maps silently onto another mode.
- `entry`: for `'select'` modes, the entry server the core chose (a different
  server that also carries the mode, filtered by the instance's entry
  locations). For other modes it is `null`, and a non-null entry is
  `invalid_input`.
- `transport`: the id of the instance's transport, one the provider declares
  in `capabilities.transports` (§4); any other is `invalid_input`, and so is
  one whose `hop_modes` do not name `hop_mode`. Over plain UDP the argument is
  not passed at all, so a provider without transports is called as if there
  were none.

**Peer** (exactly these fields; anything else is refused):

| field | type | required | meaning |
|---|---|---|---|
| `endpoint_host` | IPv4/IPv6 literal | yes | See the correspondence rule below. |
| `endpoint_port` | int 1..65535 | yes | See below. |
| `public_key` | WireGuard key | yes | See below. |
| `allowed_ips` | array of prefixes, non-empty | yes | Normally `0.0.0.0/0` and `::/0`. `::/0` is kept even without tunnel IPv6, so IPv6 cannot leak around the tunnel (Nord today). |
| `preshared_key` | WireGuard key | no | |
| `persistent_keepalive` | int | no | Default 25. 0 turns keepalives off; not with `relay`, where 0 is the default as well: the relay connects only when a packet arrives. |
| `relay` | `{ host, port }`, exactly | when `transport` was passed, and only then | Where the core's relay connects to for this server: the IPv4 address, never a name nor the loopback, and the port. The other fields are the ordinary ones, `endpoint_host` and `endpoint_port` included, and follow the correspondence rule. An answer without it is refused, and nothing is written. |

The core writes the peer section and stamps the interface with normalized
values: `burrow_server` = `server.id`, country and city codes, and
`burrow_ipv6` = `server.ipv6 && hop_mode.ipv6`. It never stores a provider's
raw feature bitmask.

**Correspondence rule.** A peer leads to the servers it was asked for, with
host, port and key taken together from the records, never mixed or invented:

- Which endpoint of a server is used is the provider's choice (Proton
  picks one at random, to spread users over a logical's physical servers),
  but host, port and key always come from that one endpoint.
- `entry: 'none'` or `'fixed'`: there is **one endpoint E of `server`** with
  `endpoint_host` ∈ {E.host, E.host6}, `endpoint_port` = E.port and
  `public_key` = E.public_key, when every provider option is at its declared
  default. A provider option may legitimately change the port (Mullvad lets
  the user pick one from its port ranges). Then only the port differs, and
  only in the way the option says.
- `entry: 'select'`: `endpoint_host` is a host of one endpoint of `entry`,
  and there is **one endpoint X of the exit `server`** with
  `public_key` = X.public_key and `endpoint_port` = X.hop_port.

The suite checks both forms with the declared option defaults.

Single-peer constructions for every mode we know:

- Proton Secure Core: the server's own entry IP, port and key. The
  partner-country entry is part of the logical server (`entry: 'fixed'`).
- Nord Double VPN: the Double VPN server's own IP, port and key (`'fixed'`).
- Mullvad multihop: the **entry** relay's IP, the **exit** relay's
  `hop_port` (its `multihop_port`), and the **exit** relay's key
  (`'select'`).

A construction that needs two peers on one interface (Mullvad's own app
nests WireGuard) is outside contract version 1.

### 9.1 Process tunnels: `tunnel()` and `credentials()`

A provider whose `capabilities.tunnel` is `{ kind: 'process', engine }` has
no peer. The core runs the named engine on a TUN it owns, and renders the
engine's configuration from two answers:

**`tunnel(ctx, server, hop_mode, entry)` → `{ ok: true, tunnel }`.** The
rules of `peer()`: offline and cheap (rotation asks for one per candidate),
an instance context, `hop_mode` one the server carries (`invalid_input`
otherwise), `entry` always `null` (a process tunnel has one hop). The tunnel
is **non-secret**, because the core writes it to UCI:

| field | type | meaning |
|---|---|---|
| `endpoint_host` | IPv4 literal | One endpoint E of `server`: `E.host`. |
| `endpoint_port` | int 1..65535 | `E.port`. |
| `server_name` | host name | `E.server_name`: what the engine checks the TLS certificate against. |
| `options` | object | The engine's own options, from the provider's options. Only those the engine declares (`contract.ENGINES[<engine>].options`), with their types; everything else in the engine's configuration (routes, DNS, the kill switch, the device) is the core's. |

Anything else on a tunnel is refused, a WireGuard key included. Host, port
and TLS name always come from the same endpoint, as for a peer.

**`credentials(ctx)` → `{ ok: true, credentials: { username, password, revision } }`.**
Offline, an instance context, read from the provider's secret stores. The
core puts `username` and `password` into the engine's configuration file on
tmpfs (root-only, never UCI, never a command line) and keeps neither.
`revision` is short, opaque and **not secret**: it must change exactly when
`username` or `password` changes, and must not contain either. The core
keeps it, and restarts the engine when it changes. Without a session the
answer is `not_logged_in`; before the credentials exist, `provider`.

## 10. Error model

`error = { code, message, retry_after? }`.

- `message` is one line of at most 512 characters, meant for the user. Show
  the provider's own text verbatim when there is one, and add advice after
  it, never instead of it. Proton lesson: guessing at codes once cost a
  locked-out user three days.
- `retry_after`: seconds, when the service said how long to wait.

| code | meaning | core reaction |
|---|---|---|
| `not_logged_in` | No session at all. | UI shows the login form. Nothing is retried. |
| `session_expired` | The service refused the session (401 after a failed refresh, `INVALID_ACCOUNT`, revoked token). The provider has already dropped it. | Status → logged out with action `login`. The daemon stops refreshing. Instances keep their keys and keep running as long as the tunnel works. |
| `bad_credentials` | The login payload was refused. | Login form error, no retry. |
| `second_factor` | A wrong second-factor code. The pending session stays. | Login form asks again. |
| `rate_limited` | Too many requests (429, Cloudflare page, Proton anti-abuse). | No retry before `retry_after` (or the core's back-off). The UI pauses its login button. |
| `network` | No response, a timeout, or a 5xx: transient. | **Never logs out, never discards a key.** Retried on the next tick. |
| `device_limit` | No free device slot. | The UI opens the device list. |
| `account_inactive` | The account exists but cannot connect (unpaid, expired). | Status shows it. No retry loop. |
| `client_rejected` | The service refuses this client (Proton version gate 5003, captcha 9001). | Shown verbatim with provider advice, e.g. the `<id>_app_version` option. |
| `invalid_input` | The core passed something the provider cannot use (wrong hop mode, missing key). | Logged as a core bug. |
| `unsupported` | The provider does not do this. | Feature hidden. |
| `busy` | A `ctx.lock` is held elsewhere. | Retried shortly. |
| `provider` | Anything else. | Shown verbatim. |

The suite checks the mapping for no response (`network`), 5xx (`network`),
429 (`rate_limited`, with `retry_after`), a refused session
(`session_expired`, and afterwards logged out), a full account
(`device_limit`), and refused credentials (`bad_credentials`). It also checks
that a session survives `network` and `rate_limited`.

## 11. Provider options in UCI

- **Declared, not discovered.** A provider lists its options in
  `capabilities.options`:
  `{ name, scope: 'account'|'instance', type: 'string'|'bool'|'int'|'enum', default, values? (enum), min?/max? (int), pattern? (string, a regexp) }`.
  Version 1's `globals` scope is refused: an option the whole provider
  shared is now one per account.
  `default` is required, because it is the fallback for an invalid value.
  It must pass the declaration's own rules: inside `min`/`max`, one of
  `values`, matching `pattern` (an empty string default is allowed for a
  string). `validate_capabilities()` refuses one that does not, because a
  fallback that is itself invalid would hand the provider exactly what the
  check was meant to keep out.
- **Naming.** In `/etc/config/burrow` the option is `<id>_<name>`:
  `option proton_app_version 'linux-vpn-gui@6.2.0'`. Scope `account` options
  live in the account's `config account` section, so two accounts of one
  provider can differ. Scope `instance` options live in the `config instance`
  section. The name is declared **without** the prefix, and
  the core adds it, so a provider can only reach its own options.
- **Who validates.**
  1. The core reads the value and checks type, `values`, `min`/`max` and
     `pattern`. It rejects multi-line values before any pattern test,
     because of REG_NEWLINE. An invalid value falls back to `default`, with
     one log line.
  2. The provider's optional `validate_options(opts)` returns a list of
     problems for rules the declaration cannot express. Those also fall back
     and are logged: a problem whose text starts with an option's name sends
     that option back to its default, and a problem that names no declared
     option sends every option back, because nothing says which one is wrong.
  3. The LuCI plugin validates the same rules in the form.
- **No secrets.** An option cannot be marked secret. Secrets live in
  `ctx.secrets` (`validate_capabilities` refuses `secret: true`).
- **Core options stay core.** `hop_mode` and `vpn_dns` are core options whose
  value space comes from capabilities. `locations`, `fixed_server`, `mtu`,
  routing, rotation and similar have no provider prefix and mean the same for
  every provider. So does `transport`: `udp`, or an id from
  `capabilities.transports`. A value that is neither makes the instance not
  runnable, and a tunnel still up on another transport is taken down and kept
  from starting at a boot, until an apply or until the option is set back to
  the transport that tunnel was made for.
  Changing the account to one that does not offer the transport, or not for
  the instance's hop mode, asks for a confirmation, as for a hop mode.

## 12. Provider rpc methods

Some UI needs have no contract function, such as Proton's client-version
picker. A provider can export
`rpc: { <name>: { access: 'read'|'write', call: function(ctx, args) → result } }`.

- The core exposes two rpcd methods, `provider_rpc { account, method, args }`
  for `access: 'read'` methods and `provider_rpc_write { … }` for
  `access: 'write'` ones. rpcd's ACL grants whole ubus methods, so one method
  per access level is what lets the read half of the LuCI ACL reach read
  methods only; each relay refuses a method of the other access level.
- `account` may be left out when `instance` names an instance; its account
  is used then. `provider` instead of `account` names the provider's one
  account, and is refused when it has several.
- Calls run in that account's context and follow every rule here: the result
  envelope, no UCI, `ctx` only.
- A write method may ask for the apply lock with
  `{ access: 'write', apply_lock: true, call }`: the core's relay takes
  `APPLY_LOCK` without waiting for it, as rpcd's `remove_device` does for a
  provider of exclusive devices (§4). While an apply holds the lock the
  method answers `busy` before the provider is called, and while the method
  holds it no apply starts. It is for a method which changes what an apply
  may bind, as one which makes a device usable again. `apply_lock` is
  `true` or `false`; `false`, like leaving it out, runs the method without
  the lock, and a read method may not ask for it.

Anything the core must *act* on cannot be an rpc method. It needs a contract
function, and therefore a contract change.

## 13. The LuCI plugin

A provider's web interface is a plugin of `luci-app-burrow`. The app's one
page (`view/burrow/overview.js`) owns everything that is the same for every
provider; the plugin owns what only the provider knows how to say or do in
the browser.

### 13.1 Location and loading

- Each provider ships its plugin in its own package, under
  `providers/<id>/htdocs/luci-static/resources/burrow/provider/<id>.js`,
  installed as `/www/luci-static/resources/burrow/provider/<id>.js`. Helper
  files go under `burrow/provider/<id>/` next to it (Proton: `srp.js` and
  `vendor/bcrypt.js`). The files are inert without LuCI, so the provider
  package does not depend on it.
- The page asks rpcd `providers` for the installed providers and loads each
  plugin with `L.require('burrow.provider.<id>')`. A plugin that is missing,
  or whose `contract_version` differs from the provider module's (and the
  page's), is not used: the rows of that provider's accounts on the
  Providers tab say why, and those accounts are not offered when an
  instance is created. A plugin written for contract 1 is refused this way,
  not run with its options in the wrong place.

### 13.2 Members

The plugin is a `baseclass.extend({ … })`. LuCI's loader makes one instance
per page, and the page makes one object from it per account
(`Object.create`), so what a plugin keeps on `this` (form fields, a fetched
list, a save in progress) belongs to one account's row. The same plugin
serves every account of its provider; nothing it keeps reaches another
account's row.

| member | required | purpose |
|---|---|---|
| `contract_version` | yes | Must equal the provider module's `contract_version` and the page's. |
| `id`, `label` | yes | The provider id and the translated service name. The name appears where the service must be named: beside an account's label when the label does not name it, in the Add account dialog's provider choice, in the account choice. |
| `hopModes` | yes | `{ <id>: { label, description?, statusNote? } }` for every declared hop mode. `description` is shown under the hop-mode selector; `statusNote` on the status card of an instance in that mode. |
| `transports` | with `capabilities.transports` | `{ <id>: { label, limit? } }` for every declared transport; `udp` is the page's own and has no entry. `label` names it in the Transport field, on the status card and in the question before an instance changes its account. `limit` is one sentence on why a hop mode missing from the transport's `hop_modes` cannot use it and what to choose instead (Mullvad: multihop picks the exit by its UDP port); without it the page says that the two do not work together. |
| `features` | yes | `{ <id>: { label, badge? } }` for every declared feature. `label` names the feature's filter in the server picker, `badge` its tag on a server row. |
| `dns` | yes | `{ <id>: label }` for every DNS variant. The page appends the variant's addresses. |
| `renderLogin(api)` | when `login` is not `'none'` | Returns the form for the current step (below). |
| `submitLogin(api)` | when `login` is not `'none'` | Runs the steps that need no input from the user and answers with one outcome (below). |
| `renderSettings(api)` | no | The account-settings block (below), once per account, shown in the detail of the account's row and saved there. For the provider's `account` options. |
| `renderInstanceSettings(api)` | no | The block of the provider's `instance` options (Mullvad: the port), shown in the selected instance's form while that instance uses an account of the provider, and saved with it (below). A plugin with `instance` options implements it: `renderSettings` never reaches them. |
| `summary(api)` | no | For a provider whose `login` is `'none'`: the short state of an account's row on the Providers tab and of its entry in the account choice, a string (WireGuard: "2 files imported"), or nothing while it is not known. Without it the row says "no sign-in needed". A plugin whose summary changes calls `api.repaintRow()`. |
| `rowAction(api)` | no | For a provider whose `login` is `'none'`: `{ label, handler }`, one button on the account's row (WireGuard: Import). The handler runs with the page as `this`; `api.openDetails()` opens the row's detail, where the settings block is. A new account of such a provider opens on its row with the keyboard on this action. |
| `describeServer(server, api)` | no | Extra text or nodes for a server row (Proton: the entry country of a Secure Core server). `api.countryLabel(code)` gives the localized country name. |
| `renderAccount(info, api)` | no | The plan line from `account_info` (a string or a node), shown on the status card and in the detail of the account's row (Mullvad: the paid time). Without it the page shows the plan and `devices_max`. |
| `statusAction(action, api)` | no | For a `session_status.action` the page does not know: `{ label, detail?, explain?, handler? }`. The handler runs with the page as `this`; a failure it meets is reported through `api.notice`. The page adds Sign out next to it (§13.3). |
| `signOutNote` | no | A sentence about what signing out leaves in place at the provider (Nord: the token stays valid until it is revoked in the dashboard). Shown in the detail of a signed-in account's row, in the sign-out confirmation and after a sign-out. |
| `instanceDialog(kind, api, info)` | no | What the plugin of the account an instance leaves adds to the question before the instance is deleted (`kind` `'delete'`) or moved to another account (`'move'`). `info` is `{ instance, registration }`, the registration copied from the status the page shows; `api` is the account's (§13.5), made when the question is drawn and bound to that account whatever the instance's section says afterwards. It answers null, and the question stays as it is, or `{ text?, atProvider?, box?, done? }`: `text` a line under the question; `atProvider` a sentence in place of the delete question's clause that the key registration is removed at the provider; `box` `{ label, checked, on?, off?, confirm? }`, a checkbox ticked when `checked`, with `on` and `off` the line under it while it is ticked or not and `confirm` the confirm button's label while it is ticked; `done(checked)` runs once, only after the core answered the delete or the move with `ok: true`. A hook that throws counts as null. AirVPN: the box that removes the instance's device from the account. |
| `instanceSaved(api, info)` | no | Called with `info` `{ instance }` after the instance form's save and apply and after `api.reregister()` (§13.5) have finished: the instance's registration may have come, gone or changed. AirVPN drops its cached device list, and reads it again at once only while the account's device list is open; otherwise the next look reads it. |

Labels a plugin leaves out fall back to the id, so a forgotten one leaves a
usable page. Server features a provider did not declare are never shown or
offered as a filter.

### 13.3 What the page builds from capabilities

- **Accounts:** everything a provider does for the user is done for one of
  the accounts the user added (`config account`, rpcd `accounts`):
  its session, its server list as its plan sees it, its calls. One router may
  hold several accounts of one provider. The page always names the account
  in its calls; an answer for an account no longer listed is dropped.
- **Instances:** creating one asks for its account, from the accounts that
  can be used (their provider is loaded and has a plugin, and they are not
  being removed), each with its state. With no account added the dialog
  offers to add one instead. An instance without an account (one kept from
  an earlier version, say) picks one in its form and saves it; with exactly one
  usable account, that one is the form's choice from the start. An instance
  that has an account moves to another through `set_instance_account`: the
  page asks for a preview, says in sentences what is kept, dropped and
  changed (the pin always goes; locations the new account does not offer;
  the hop mode, IPv6 and DNS where the new account differs, each needing a
  yes), and sends the change with those answers. A change that stops part of
  the way is finished from the instance's status card.
- **Two tabs:** Instances (the status, the instances and the form) and
  Providers. The open tab is named in the address (`#instances`,
  `#providers`) and remembered by the browser.
- **The Providers tab:** the accounts the user added, one row each, driven
  by `session_state` (`logged_in`, `expires_at`, `action`) and, for a
  provider whose `login` is `'none'`, by the plugin's `summary` and
  `rowAction`. A row is the account's label (with the service's name beside
  it when the label does not name it) with a light, its state in a few
  words, how many instances use it and its actions (Sign in, Enter code,
  Sign in again, the plugin's `statusAction`; Update server list and Sign
  out when signed in). An expander opens the detail: the explanation, the
  plan line (`renderAccount`), the instances, Rename and Remove, and the
  settings block. The rows are ordered by state, not by provider: those
  that instances use, then those ready to use (signed in, or without a
  sign-in), then the rest, by label within each group. Under the rows,
  "+ Add account": the provider, a label (the service's name, then
  "<name> 2"), then the sign-in at once. Nothing in the page names a
  provider; any number of accounts is laid out the same way.
  `second_factor` resumes the sign-in at that step.
- **Removing an account** asks first, and is refused while instances use
  it: the dialog names them, each with the way to its form. A removal that
  stopped part of the way leaves the account held; its row then offers only
  Retry removal. An account whose provider package is gone shows as
  unavailable, with Remove on its row.
- **On the Instances tab:** an account that an instance uses and that needs
  the user (not signed in, second factor, an expired session, an action, a
  missing plugin, a removal that did not finish) gets one warning line with
  a button to its row.
- **A session the provider keeps but cannot use:** `logged_in` false with an
  `action` other than `login` and `second_factor` (Mullvad's
  `account_expired`) means the provider still holds the session. The row
  shows the plugin's `statusAction` for it (or the sign-in prompt when the
  plugin renders none) and **always also Sign out**, so the user can leave
  that session and sign in with another account of the service. A plugin
  does not draw its own Sign out.
- **Hop modes:** a segmented control of the declared modes, the first being
  the default. An `entry: 'select'` mode adds an entry-location choice.
- **Transport:** a selection in the instance's form, UDP first and then the
  declared `transports` in their order, each by the plugin's `label`. Without
  declared ones there is no such field, unless the instance has a stored
  transport other than UDP: that one is listed too, so that it can be changed;
  it cannot be saved while the provider does not offer it. A process tunnel
  has no such field. The hop mode comes first: a transport whose `hop_modes`
  leave out the chosen one cannot be picked. One that is chosen already stays
  chosen, with the plugin's `limit` (or the page's own sentence) at the field,
  and nothing is saved until either of the two is changed.
- **IPv6:** `'none'` offers `ipv6_mode` Block and Off only; `'per_server'`
  adds Automatic, the per-server badge, the "IPv6 only" picker filter and the
  `require_ipv6` option; `'all'` adds Automatic only. A hop mode whose `ipv6`
  is false disables the filter and the requirement with the mode's label in
  the reason.
- **Features:** a filter checkbox per declared feature in the server picker,
  and a badge per declared feature on a server row. The filters are kept per
  provider, and only declared features are evaluated.
- **Pooled servers** (`pooled`): the location picker counts the cities of a
  country and gives a city no count, the server-list lines count
  locations, the Selection offers no Specific server (an instance with one
  pinned shows it and can switch back to its locations), and rotation reads
  as moving between the chosen locations; with one location it is off and
  says why.
- **Servers and locations** are always an account's: the provider's list as
  that account's plan sees it, or the account's own list (`servers_scope:
  'account'`, WireGuard). Update server list refreshes the account's list;
  while another list downloads, the page says it waits.
- **DNS:** `off` plus every declared variant, with its addresses.
- **The MTU a provider expects** (`mtu`): the MTU row says that an empty
  field means that value and shows it as the placeholder; **Use recommended**
  offers the lower of the WAN MTU less 80 (never below 1280) and it. Without
  the capability the row is as it is for every provider that has none.
- Everything else (locations, servers, routing, kill switch, rotation,
  watchdog, status, MTU, server-list refresh) is the page's.

### 13.4 Sign-in

The page owns the dialog and the pacing of attempts; the plugin owns the
form and the steps. `api` for both calls:

| field | meaning |
|---|---|
| `provider` | The provider id. |
| `account` | `{ id, label }` of the account being signed in. The plugin object is that account's. |
| `step` | `''` at the start, the `next.step` the plugin last answered, or `'second_factor'` when a pending sign-in is resumed from the account's row. |
| `data` | That step's `data`, if any. |
| `state` | A scratch object of the plugin's that survives closing and reopening the dialog (Proton keeps the username there). It is cleared after a successful sign-in. |
| `login(payload)` | Relays `payload` to rpcd `login` for the account unchanged and resolves with its answer: `{ ok, data? }`, `{ ok: false, next }` or `{ ok: false, error, code, retry_after? }`. It rejects only when the call itself fails. |
| `submit()` | What Enter in a field should call. |
| `nodes(v)` | Wraps a child so that text is never parsed as markup. |

`submitLogin(api)` resolves with one outcome:

| outcome | the page |
|---|---|
| `{ ok: true }` | closes the dialog, reloads the session, the account and the server list |
| `{ next: { step, data? } }` | redraws the dialog with `renderLogin` at that step |
| `{ error, local?, retry_after? }` | shows `error` and keeps the step. Unless `local` (nothing left the browser), Continue pauses for 5 seconds, or `retry_after` seconds when that is longer. |

A rejection or a throw is a failure, and an attempt that ends without an
outcome is settled by the page with a generic failure, so Continue can never
stay disabled. The page ignores an answer that belongs to an attempt the user
has already moved past. The password of a `browser_srp` provider never leaves
the browser: the plugin turns it into a proof and relays only that.

### 13.5 Provider settings

Two blocks, each `{ node, validate?, collect?, reset? }`, for the two
scopes of a provider's options (§11):

- `renderSettings(api)` is called once per account. `node` is shown in the
  detail of the account's row on the Providers tab, whatever the
  provider's `login`, and is kept across repaints. It has a Save and a
  Discard of its own in that detail, shown once a control reported an edit
  with `api.markDirty(name)`. Save calls `validate()` (a message refuses
  the save and is shown in the row) and `collect()`, then commits: it writes
  this account's options only, validates and reconnects no instance, and
  the option takes effect when the backend next reads it. Here `set()`
  fills a draft of the row's own, never LuCI's uci model or the browser's
  uci session, whose save sends everything staged in it. The row's Save
  sends the draft to rpcd `set_provider_options { account, values }`: the
  core checks every name against the provider's declared `account` options
  and every value against its declaration and the provider's
  `validate_options()`, writes only those options and commits the config
  itself on the account's section, under its own lock, and answers
  `{ ok, options }` or an error
  naming the `option`. A refused or failed save leaves nothing anywhere to
  take back, and Save shows why. `get()` reads the saved values. While a
  save runs the row's buttons are out of reach. When it
  succeeds the page calls `reset(keep)`, `keep` naming the options edited
  while it ran: those keep their newer value and the row stays unsaved.
  Discard calls `reset([])`. The instance form neither collects nor resets
  this block. Its `api` reaches the account's `account` options; an
  `instance` option is out of its reach (`get` answers nothing, `set` does
  nothing and returns false).
- `renderInstanceSettings(api)` is called whenever the instance form is
  built, while the selected instance uses an account of the provider.
  `node` is shown in that form in a section named after the provider. `validate()` runs with
  the form's own checks before Save and reconnect, `collect()` when the form
  is written into uci; Discard rebuilds the form, and with it the block.
  Its `api` reaches the `instance` options of the selected instance only,
  and `markDirty()` marks the form. The block is part of that form, so its
  fields are the form's rows: `api.row(label, nodes, description, forId)`
  builds one in LuCI's two-column markup (`cbi-value`), the title naming the
  control whose `id` is `forId`, and a plugin builds every field of the block
  with it rather than with markup of its own.

`reset(keep)` puts every option's control back on uci except the options
named in `keep`, an array, and takes what uci holds as the saved value from
then on (a control that offers the saved value keeps offering it). `api`
(both blocks):

| field | meaning |
|---|---|
| `get(name)`, `set(name, value)` | Read and write the option `<id>_<name>` in the section its declaration's `scope` names: the account's for `renderSettings`, the selected instance for `renderInstanceSettings`, and only while that instance uses an account of this provider. An option of the other scope, an undeclared one, or one of another provider's instance, is out of reach: `get` answers nothing, and `set` writes nothing, returns false and says so in the browser's console. An empty value removes the option. |
| `account` | `{ id, label }` of the account the block is for: the row's for `renderSettings`, the selected instance's for `renderInstanceSettings`. |
| `valid(name, value)` | The option's declaration applied to `value`: type, `values`, `min`/`max`, `pattern` (§11). |
| `rpc(method, args)`, `rpcWrite(method, args)` | rpcd `provider_rpc` and `provider_rpc_write` for `account` (§12). |
| `devices()`, `removeDevice(id)`, `refreshSession()` | rpcd `devices`, `remove_device` and `refresh_session` for `account`. A plugin never calls rpcd with its provider's id: the account is what the call is for. |
| `markDirty(name?)` | `renderSettings`: offers the row's Save and Discard. `renderInstanceSettings`: marks the instance form edited. `name` is the option whose control changed. |
| `row(label, nodes, description, forId)` | `renderInstanceSettings` only: one row of the instance form, the same markup as the form's own fields (above). |
| `registration()` | `renderInstanceSettings` only: a copy of the selected instance's registration as its status shows it (the core's record: what is connected, not what the form chose), or null. |
| `reregister(values)` | `renderInstanceSettings` only: for an `instance` option the provider can apply only with a new registration (AirVPN's device). Before anything is written it refuses while the form has unsaved edits, when the instance no longer uses the account, and when the registered device the router reports differs from the one the page showed: whether there is a registration, and its device `id` (another window changed it). A renewal of the same device that changed its key, addresses or renewal time is not told apart. Then it writes the options, clears the registration (`clear_credentials`, which takes the tunnel down) and applies the instance in full; a clear that does not answer `ok: true` puts the old values back and applies nothing. It resolves with `{ ok }` or `{ ok: false, error }` and says either in a notice, then rebuilds the form and calls `instanceSaved`. |
| `onScreen(node)` | Whether `node` is inside the tab shown, in a window the user can see: what a plugin's own timer asks before it asks the router again. |
| `openDetails()`, `repaintRow()` | Open the detail of the account's row; redraw the row after something `summary` reads has changed. |
| `uci`, `option(name)`, `section(name)`, `declaration(name)`, `notice(…)`, `nodes(v)` | LuCI's uci model and small helpers. |

### 13.6 What the plugin never sees

Endpoints, keys and `raw`: server rows sent to the page omit them, and the
plugin gets the same rows.

### 13.7 Translations

The page's strings are in `luci-app-burrow/po/templates/burrow.pot`. A
plugin's strings stay with the plugin, in its provider package:
`providers/<id>/po/templates/burrow-<id>.pot`, scanned from the provider's
`htdocs`. LuCI's catalog loader reads every `*.<lang>.lmo` in
`/usr/lib/lua/luci/i18n`, whichever package installed it, so a provider
package that ships `burrow-<id>.<lang>.lmo` translates its plugin on the
app's page. No translation exists yet, so no catalog is built; the first one
adds the `po2lmo` step to the provider's Makefile, with luci-base's host tools
as a build-only dependency.

## 14. Versioning

- `CONTRACT_VERSION` in `contract.uc` is a single integer. Both a provider
  module and a LuCI plugin declare the version they were written for. The
  core loads a provider only if it matches exactly. A provider that fails
  `validate_provider()` is not loaded at all: its instances show "provider
  unavailable", and the reason goes to the log.
- **Bump the version** for any change a provider written against the old
  version could trip over: a new required function or capability, a
  narrowed value space, a changed meaning or return shape.
- **Do not bump it** for a purely additive optional field or function. A
  provider that does not know it does not set it, and the core treats it as
  absent.
- **How a change is made:** one pull request changes this document,
  `contract.uc`, the suite, every provider in the repository and the plugins
  together, bumps the version when the rules above say so, and adds a line
  to the changelog below. A change that a provider needs and the core does
  not yet support is a contract change, not a provider workaround.

| version | change |
|---|---|
| 1 | First version. |
| 2 | Accounts: several per provider, each with its own session, stores and locks; `ctx.account`. Option scope `globals` becomes `account`, read from the account's section. Optional `capabilities.servers_scope` (a list per provider or per account) and `capabilities.tiered` with `Server.tier` and `account_info`'s `tier`. rpc and plugin calls name the account; the plugin `api` gains `account`, `devices()`, `removeDevice()`, `refreshSession()`. |
| 2 | Optional `Server.latitude` and `Server.longitude` (§7). Additive: a provider that does not set them is unchanged, so the version stays. |
| 2 | Optional `capabilities.tunnel` with process tunnels: `tunnel()` and `credentials()` in place of `peer()`, the engine registry, process endpoints `{ host, port, server_name }`, registrations without key or addresses (§4, §7, §8.2, §9.1). Login type `device_code` (§6.2), `session_status.session_epoch` and `pending_action` (§6.1), `register_key` `opts` and `changed` (§8.2), `ctx.http` `form` (§5). Additive: a provider that sets none of them is unchanged, and one that does is refused by an older core (no `peer()`, an unknown login type), so the version stays. |
| 2 | `ctx.owner()` and `ctx.owner_alive(owner)` (§5). Additive: a provider that does not call them is unchanged, so the version stays. |
| 2 | `ctx.random(nbytes)` (§5). Additive: a provider that does not call it is unchanged, so the version stays. |
| 2 | Optional `capabilities.pooled` (§4): a server that stands for its location, one per city. Additive: a provider that does not set it is unchanged, so the version stays. |
| 2 | Optional `capabilities.mtu` (§4): the MTU a WireGuard provider's service expects, which an instance with no `mtu` of its own runs with. Additive: a provider that does not set it is unchanged, so the version stays. An older core ignores it (the instance then runs with the system default), so a provider that depends on it names the core version it needs. |
| 2 | Optional `capabilities.exclusive_devices` (§4) and `ctx.account_registrations()` (§5): a device serves one instance at a time, enforced when a registration is recorded (§8.2), on clear and delete (§8.3) and around `remove_device` (§8.4); a registration of such a provider names its device. Additive: a provider that does not set it is unchanged, so the version stays. An older core ignores the capability and has no `ctx.account_registrations()`, so a provider that depends on them names the core version it needs. |
| 2 | Optional plugin members `instanceDialog` and `instanceSaved` (§13.2) and the plugin `api`'s `registration()`, `reregister()` and `onScreen()` (§13.5). Additive: a plugin without the members sees the questions and the save as before, so the version stays. An older page neither calls the members nor offers the `api` fields. |
| 2 | Optional `apply_lock` on an rpc entry (§12): a write method which sets it to `true` runs under `APPLY_LOCK`, taken without waiting, so it answers `busy` while an apply runs and no apply starts while it runs. Additive: a provider that does not set it is unchanged, so the version stays. An older core ignores the field and runs the method without the lock, so a provider that relies on it names the core version it needs. |
| 2 | Optional `capabilities.transports` (§4) with `peer()`'s `transport` argument and the `relay` of its answer (§9): a WireGuard tunnel over something other than plain UDP, through a relay of the core's. Additive: a provider that does not set it is called and answers as before, so the version stays. An older core ignores the capability and runs every instance over UDP, so a provider that depends on it names the core version it needs. |

## 15. What the core guarantees

These are core obligations, written down so that the core builds them and
the Nord and Mullvad providers can rely on them without a core change:

- One cache file, fetch status and lock **per list key**: a provider's list,
  shared by its accounts, or, for a provider with
  `capabilities.servers_scope: 'account'`, one per account (§4, §7).
  Instances of different providers, and of accounts with lists of their own,
  run side by side.
- Selection filters on `Server.hop_modes`, `country`/`city_code`, `id`/`aliases`
  (pins), `Server.ipv6 && hop_mode.ipv6` (IPv6 requirement) and, for a
  `tiered` provider, `Server.tier <= account tier` (§7): the plan a server
  belongs to is a filter like the others, applied to the connect, to rotation,
  to pins and to entry selection alike. Every hop mode is a separate fleet.
- Entry selection for `'select'` hop modes. The entry is a different server
  that carries the mode and that the plan includes. With entry locations, it
  is one of them. Without, it is near the router: the router's position is
  the principal city of its time zone (`system.@system[0].zonename`, from the
  IANA table in `burrow.zones`), and the entry is drawn from the city nearest
  to it by the servers' positions, or from another city at most 500 km
  further from the router than that one. With no position for the router or none in the list, any server
  may be the entry. In every case it is never in the exit's country while
  another country is left; when none is, the entry is there and the status
  says so (`entry_detail.same_country`). The draw is uniform over the servers
  that qualify. This is needed by Mullvad and unused by Proton and Nord.
  **The core builds it.**
- The IPv6 policy (`ipv6_mode`, `require_ipv6`) is derived from
  `capabilities.ipv6` and the hop-mode descriptors. No hop-mode name is
  hard-coded. The old "only `standard` can carry IPv6" rule becomes the
  per-mode `ipv6` flag.
- Tunnel addresses come from the registration. Routing skips the instance's
  own address prefixes instead of a hard-coded `10.2.0.0/16` / `10.5.0.0/16`.
- DNS addresses come from `capabilities.dns` / the registration. The UI shows
  the actual addresses.
- `peer()` is called per candidate. `register_key` is called once per
  instance plus renewals, never per server.
- Register before persisting. Unregister on delete and clear. The private key
  the core registers stays on the interface in `/etc/config/network`, and
  nowhere else in the core's state (registrations strip it); a provider whose
  key comes from its own store (`key_source: 'provider'`, §16.4) keeps it
  there as well.
- Redaction of every known secret in logs, and the `ctx.http` sink guards.
- `validate_sources()` on every provider-owned file before loading the
  provider (a guard against mistakes, §2), and `validate_exec()` on every
  `ctx.exec` call (a runtime boundary, §5).
- Brand-free core identifiers: config `burrow`, stamps `burrow_*`, log tag
  `burrow`, firewall rule names without a service name.

## 16. Fit check

Each provider is walked through every contract function: what it returns or
does, what does not fit, and the decision. Proton and Nord are checked
against the code of their current standalone packages (Proton 0.7.8, Nord 1.5.1).
Mullvad is checked against its live API and its open-source app. AirVPN is
described as built and was checked on a router against its live service;
what that check has not confirmed yet is marked.

### 16.1 Proton VPN

| function | what Proton does |
|---|---|
| identity | `id: 'proton'`, `name: 'Proton VPN'` |
| capabilities | `login: 'browser_srp'`; `hop_modes: [standard (none, ipv6 true), secure_core (fixed, ipv6 false), tor (none, ipv6 false)]`; `ipv6: 'per_server'` (Features bit 16); `dns: [standard: 10.2.0.1 / fd54:20a4:d33b:b10c:0:2:0:1]`; `device_limit: null`; `key_source: 'provider'`; `servers_need_login: true`; `features: [p2p, streaming, free]`; `tiered: true` (`Server.tier` from `logical.Tier`); `options: [app_version (account, string, default '' = the version built into the package, pattern ^linux-vpn-[a-z0-9-]+@N.N.N$)]` |
| session_status | From the stored session (`session_expires_at`, `twofa`). It replaces the `no_session/needs_2fa/expired/active` states: `logged_in` plus `action` `login` / `second_factor`. |
| login | The three SRP steps above. 8002 → `bad_credentials`. A wrong TOTP → `second_factor`. 5002/5003/2064 and 9001 → `client_rejected` with Proton's text plus today's advice. |
| logout | `DELETE /auth` best effort, then forget the session. |
| maintain | `{ force: true }` refreshes at once (today's rpcd `refresh_session`); otherwise the access-token refresh, under `ctx.lock('session', 90, …)` with a re-read under the lock (single-use refresh token). 400/401/422 → `session_expired`; 0/5xx → `network`. |
| account_info | `/vpn` → `plan`, `devices_max` (MaxConnect), `devices_used` (certificates still valid), and `tier` (MaxTier), which servers the plan includes. |
| fetch_servers | `/vpn/logicals` (authenticated, about 13 MB) with `large: true` and `max_size` 24 MiB (today's cap). The raw `body` goes through today's `normalize_body()` walk unchanged (§5). One `Server` per logical: `id` = Name, `aliases` = physical Domains, `endpoints` = `Servers[]` with Status ≠ 0 (EntryIP, X25519PublicKey, 51820), `country` = ExitCountry, `entry_country` = EntryCountry, `hop_modes` from bits 1/2, `ipv6` from bit 16, `features` from bits 4/8 and Tier 0. |
| register_key | `key = null`. Ed25519 via `ctx.exec(openssl)`, WG key = SHA-512(seed)[0:32], seed → `ctx.instance_secrets` once the API has accepted the key. `POST /vpn/v1/certificate` → `{ private_key, addresses: [10.2.0.2/32, fd54:20a4:d33b:b10c:0:2:0:2/128], id: SerialNumber, expires_at, refresh_at: RefreshTime }`; without a RefreshTime, `refresh_at` is 65 days before `expires_at` (today's renewal after 300 of 365 days). With `prev`: rebuild the PEM from the seed, `Renew: true`, then a best-effort delete of the superseded serial. |
| unregister_key | Tombstone (renew to 10 minutes) → `{ ok: true, retained: true, message }`. Without a seed, it looks the key up via the certificate listing. |
| list/remove_device | Not required (no enforced limit known). The certificate listing can back an optional `list_devices` later. |
| peer | A random endpoint of the logical: its EntryIP, port 51820 and X25519 key together, `allowed_ips` both families. As today, where each physical server was a relay of its own and selection picked among them at random. |
| rpc | `client_versions` (read): today's version picker. `app_version` (read): the built-in and the configured value, without a network request, for the picker's labels. |
| plugin | SRP and bcrypt in the browser, the version picker, Secure Core `entry_country → country`, the `free` badge. |

What did not fit, and the decision:

- **Raw `Features` bitmask in network UCI and in the browser** → normalized
  `Server.ipv6`/`features`. The core stamps `burrow_ipv6`.
- **"IPv6 only in Standard"** (a fleet statistic turned into code) → the
  per-mode `ipv6` flag.
- **Fixed addresses and DNS in core constants** → registration `addresses`
  and `capabilities.dns`.
- **Openssl through `sh -c` pipelines, with the seed in argv**
  (`sh -c … sh <seed>`, a `mktemp` file) → chained `ctx.exec` calls on the
  allow-list: `openssl genpkey` to stdout, `openssl pkey` with the key on
  stdin, `openssl dgst -sha512 -binary` on the decoded seed. Base64 and
  `head -c`/`tail -c` are done in ucode (`b64enc`/`b64dec`/`substr`), and the
  seed travels on stdin only. This is a rewrite of three helpers in the Proton provider.
- **Legacy seed-in-UCI repair** (the Proton package's repair of installs
  that kept the seed itself on the interface reads and writes network UCI)
  → not carried over. burrow does not import an existing
  installation of the Proton package, so a seed kept in UCI never reaches
  it, and the provider never reads UCI.
- **NetShield** (DNS filtering bound to the certificate's `Features`, not to
  the resolver address) is not exposed today. If it is added, it becomes a
  provider option consumed by `register_key`, with a renewal to apply it. No
  contract change.
- **Tier** is shown but not enforced today. It stays a `free` feature tag.
  The provider does not filter the list.

### 16.2 NordVPN

Implemented as `burrow-nord` (`providers/nord`), with no core or contract
change.

| function | what Nord does |
|---|---|
| identity | `id: 'nord'`, `name: 'NordVPN'` |
| capabilities | `login: 'token'`; `hop_modes: [single (none, ipv6 false), multihop (fixed, ipv6 false), onion (none, ipv6 false)]`. These ids are the Nord package's own `hop_mode` values. `ipv6: 'none'`; `dns: [standard: 103.86.96.100, 103.86.99.100; threat: 103.86.96.96, 103.86.99.99]` (also today's `vpn_dns` values); `device_limit: null`; `key_source: 'provider'`; `servers_need_login: false`; `features: []`; `options: []`. No `maintain` and no `account_info`: a static token has nothing to refresh, and the API has no account line to show. |
| session_status | `logged_in` = a token is stored. No expiry. |
| login | `{ token }` (64 hex; surrounding whitespace from a paste is trimmed, the case is kept). A malformed token is `bad_credentials` without a request. `GET /v1/users/services/credentials` with Basic `token:<t>` verifies it; 401/403 → `bad_credentials`. **Change:** the token is kept in `ctx.secrets`, root-only (today it is used once and discarded), so new instances and key refreshes work without asking for it again. The same answer carries the account's OpenVPN service username and password: they are never kept. |
| logout | Forget the token. Nothing to revoke on the service: the token stays valid until the user revokes it in the dashboard. The sign-out is the delete: when the secret store cannot delete the token (unreadable, unwritable or locked), the result is a `provider` failure, not `ok`, because the session is not over. |
| fetch_servers | Public, paged (250 per page) with the `wireguard_udp` filter, `ctx.progress` per page. Each page is fetched in **large mode** and parsed on its own: a page of 250 full server records can exceed the 1 MiB normal-mode cap. A list that ends on a full page is confirmed by one empty page. `id` = hostname (today's pins keep working). **Change:** `endpoints[].host` = `station` (the IP) instead of the hostname, because the core's underlay and guard need an IP; a server without an IPv4 `station` is dropped, as is one without a WireGuard key or a country, or whose `status`, when the record carries one, is anything but `online` (a record without a status is kept). Hop mode from today's hostname/name patterns. `entry_country` for Double VPN from the hostname (`de-nl12`), as an ISO code: hostnames name the United Kingdom `uk` (the list's own location codes say `GB`), so that one prefix is mapped to `gb`; every other prefix the hostnames use is ISO already. A Double VPN server known only by its name (`Germany - Netherlands #12`) gets it from the country names the whole list uses. City codes are built as before (`cc-<city, letters and digits>`), so saved location choices keep matching. `load`. `ipv6: false`. The list is public, fetched without a token: a 401/403 on it is a `provider` error in its own words, not a session failure. |
| register_key | `key = null` (a key from the core is `invalid_input`). Credentials → `nordlynx_private_key` → `{ private_key, addresses: ['10.5.0.2/16'] }`, no expiry. The same key for every instance and every renewal. 401/403 → `session_expired`, and the stored token is forgotten so the UI asks for a new one; when the secret store cannot delete it, the error message and the log say that it is still stored. Cloudflare's rate-limit page (429, or 403 with "error 1015") → `rate_limited`, with `Retry-After` when sent. |
| unregister_key | No-op `{ ok: true }`. |
| peer | `station:51820`, the technology's public key, `allowed_ips` both families (`::/0` blackholes IPv6 into the tunnel, as today). |
| plugin | Shipped as `providers/nord/htdocs/luci-static/resources/burrow/provider/nord.js`: the token field (masked, its 64 hex characters checked before anything is sent), the Standard, Double VPN and Onion over VPN labels with their descriptions and the Tor status note, the DNS labels, the sign-out note about the dashboard, and a Double VPN server row's "via <country>". Nord declares no options, so no settings block. |

What did not fit, and the decision:

- **No session** → a stored token is the session.
- **Assigned key** → `key_source: 'provider'`.
- **`10.5.0.0/16` hard-coded in core routing** → derived from the
  registration.
- **`block_ipv6`** → the core's `ipv6_mode` (`block`/`off`). `auto` is hidden
  because `ipv6` is `'none'`.
- **Groups (P2P, Obfuscated, Dedicated IP)** are not used today. They can
  become `features` or hop modes later without a contract change.
- **A token pattern in core redaction** → generic redaction of stored
  secrets and login payload values.
- **The list's filter in the URL** (`filters[servers_technologies][identifier]`)
  needs curl's globbing off; `ctx.http` already runs curl with `-g`.

What the implementation showed: nothing in the core or the contract had to
change. Nord gains core features it lacked: the underlay gate and the
endpoint guard (they need the station IP it now uses), the uplink reconcile,
the WAN default-route heal, the watchdog, owed activations, the registration
store, and the per-instance serialization. Rotation within a hop mode,
handshake verification, multiple instances, steering and the kill switch,
which the Nord package had, are the core's and reach Nord unchanged. IPv6
tunnelling, `require_ipv6`, device slots and session refresh do not apply.

### 16.3 Mullvad

Checked on 2026-11-29. "Verified live" means seen in a real response.
"Verified in source" means read in `mullvad/mullvadvpn-app` at commit
`a28986ada17e1bd49220cee4e7807748e550e2f2`. "Documented" means read on
mullvad.net. Everything else is marked **unverified**. The trimmed relay
samples are in `burrow/tests/fixtures/mullvad_relays_sample.json` (app API)
and `mullvad_www_relays_sample.json` (www API).
`burrow/tests/test_mullvad_sample.uc` asserts every claim of the "verified
live" kind below and maps the sample onto contract servers, peers and a
registration with the contract's own validators.

| function | what Mullvad does |
|---|---|
| identity | `id: 'mullvad'`, `name: 'Mullvad VPN'` |
| capabilities | `login: 'account_number'`; `hop_modes: [standard (none, ipv6 true), multihop (select, ipv6 true)]`; `ipv6: 'all'`; `dns: [standard: 10.64.0.1 / fc00:bbbb:bbbb:bb01::1, plus blocking variants 100.64.0.<mask>, IPv4 only]`; `device_limit: 5`; `key_source: 'core'`; `servers_need_login: false`; `features: [owned]`; `options: [port (instance, int)]` |
| session_status | `logged_in` = an account number is stored. The access token is refreshed by `maintain`. The account's paid expiry is not a session expiry: it goes to `account_info` and `action: 'account_expired'`. |
| login | `POST https://api.mullvad.net/auth/v1/token { account_number }` → `{ access_token, expiry }` (source). An invalid account → `400 {"code":"INVALID_ACCOUNT","error":"Bad account number"}` (**verified live**, one call) → `bad_credentials`. |
| maintain | Renew the access token before `expiry`. `INVALID_ACCESS_TOKEN` → fetch a new one and retry once (source). `INVALID_ACCOUNT` → `session_expired`. |
| account_info | `GET /accounts/v1/accounts/me` → `{ id, expiry }` (source). |
| fetch_servers | `GET /app/v1/relays` (public: **verified live**: 200, about 680 KB, ETag, 304 on `If-None-Match`) merged by hostname with `GET /www/relays/wireguard/` (public, **verified live**) for `multihop_port`. Inactive relays are dropped. `id` = hostname, `country` = location prefix, `city_code` = location key (already `cc-city`), `city`, `latitude` and `longitude` from `locations`, `load: null`, `ipv6: true`, `endpoints: [{ host: ipv4_addr_in, host6: ipv6_addr_in, port: 51820, public_key, hop_port: multihop_port }]`, `features` from `owned`; no `raw` (the selection `weight` is not kept). |
| register_key | `POST /accounts/v1/devices { pubkey, hijack_dns: false }` → 201 `{ id, name, pubkey, ipv4_address, ipv6_address, … }` (source) → `{ id, name, addresses: [ipv4_address, ipv6_address] }`. With `prev`: `PUT /accounts/v1/devices/{id}/pubkey { pubkey }` → 200 (source). `MAX_DEVICES_REACHED` → `device_limit` (code in source). 429 → `rate_limited` (source treats 429 as throttling). |
| unregister_key | `DELETE /accounts/v1/devices/{id}` → 204. `DEVICE_NOT_FOUND`/404 → `ok` (source). |
| list/remove_device | `GET /accounts/v1/devices` → `{ id, name, pubkey, created, … }`, **without addresses** (source). That is why the core persists the registration's addresses. `remove_device` = `DELETE`. |
| peer | standard: `ipv4_addr_in` (or `ipv6_addr_in`), `ctx.options.port` (default 51820; the relay list's `port_ranges` are `[[53,53],[123,123],[4000,33433],[33565,51820],[52001,60000]]`, **verified live**), relay key. multihop: the **entry** relay's IP, the **exit** relay's `hop_port` (= `multihop_port`), the **exit** relay's key (documented in Mullvad's WireGuard guide; the guide's own example matches today's live data). |
| plugin | Account-number field, device list with free/used slots, entry-location picker for multihop, DNS blocking labels. |

Mullvad facts:

- **Verified live** (relay list fetched on 2026-11-29):
  - 559 WireGuard relays, 530 active, 50 countries, 91 cities.
  - Every relay has `ipv6_addr_in`.
  - No load field.
  - No per-relay port in the app API. `multihop_port` exists only in the www
    API: unique per relay, 3002–3622.
  - Gateways `10.64.0.1` / `fc00:bbbb:bbbb:bb01::1`.
  - `weight` is present (0–500).
  - The www and app lists agree on keys, addresses and activity (0
    differences).
- **Verified in source:**
  - The token, device, account and error-code endpoints and shapes above.
  - The app now downloads the list via `trl/v1` (Sigsum-signed). The body is
    byte-identical to `app/v1/relays` (**verified live**: the digest is its
    sha256).
  - `weight` is a selection weight, not load.
  - The blocking DNS masks: ads 1, trackers 2, malware 4, adult 8,
    gambling 16, social 32.
- **Documented:** five devices per account (mullvad.net pricing and terms of
  service). A router and everything behind it counts as one device.
- **Unverified:**
  - The HTTP status of `MAX_DEVICES_REACHED`.
  - A successful token response and the token lifetime.
  - The CIDR prefixes of device addresses (assumed `/32` and `/128`).
  - Rate limits and `Retry-After`.
  - That multihop via `multihop_port` forwards traffic today (not tested end
    to end).
  - That the resolvers answer.
  - That `app/v1/relays` and the www API stay available (the app no longer
    uses them).

The Mullvad provider must verify these with a real account before relying
on them.

What did not fit, and the decision:

- **Multihop picks two relays.** The draft had no way to express this.
  Decision: hop-mode `entry: 'select'`, with the entry passed to `peer()`.
  The core builds entry selection.
- **Mullvad's app builds multihop as two nested peers.** This does not fit a
  single-peer `Peer`. Decision: use the documented single-peer
  `multihop_port` method. Nested multihop is out of scope for version 1.
- **No load** → `load` is optional.
- **`weight`** → not kept. The core's selection is uniform random. Ignoring
  Mullvad's weights is an accepted deviation (`include_in_country` is true
  everywhere today).
- **Per-device addresses, not returned by the list** → registration
  `addresses`, persisted by the core.
- **Account expiry vs session expiry** → kept apart (§6.1).
- **DAITA, quantum-resistant tunnels, obfuscation** (Shadowsocks, QUIC, LWO)
  need Mullvad's own client. They are not supported, and the README must say
  so.
- **Relay-list signatures (Sigsum)** are not verified by burrow. The list
  comes over TLS from `api.mullvad.net`, as for the other providers.

#### As built (`providers/mullvad`)

The provider passes the contract suite unchanged; no core or contract change
was needed. Rechecked live on 2026-11-29, the day it was written:

- `app/v1/relays`: 559 WireGuard relays, 493 active at that moment, every one
  with an IPv6 ingress address; the gateways and the port ranges as above.
  The www list: 559 relays, `multihop_port` on every one (3002–3622, unique);
  keys, addresses and activity agree with the app list (0 differences).
- Error bodies: an unknown account number is `400 {"code":"INVALID_ACCOUNT",
  "error":"Bad account number"}`; a wrong access token is `401
  {"detail":"Incorrect authentication credentials.","code":
  "INVALID_ACCESS_TOKEN"}`; a missing one is `401 {…,"code":
  "NOT_AUTHENTICATED"}`. The text is in `error` or in `detail`.
- The app source is still at `a28986ad`; the paths, bodies and expected
  statuses of the account calls are taken from it (`mullvad-api/src/
  {access,device,lib}.rs`), and the blocking-resolver masks from
  `mullvad-daemon/src/dns.rs`.

Decisions the implementation made:

- **Session.** The 16-digit account number is the session, kept with the
  access token and its expiry in the secret store; the token is fetched
  again a minute before it runs out, and once more when the API refuses it
  (`INVALID_ACCESS_TOKEN`), as the app does. An account the API refuses
  (`INVALID_ACCOUNT`) ends the session (`session_expired`). Login, logout,
  the token refresh and the storing of the paid time run under one lock
  (`session`), none of them inside another; the refresh and the paid-time
  store also commit only while the account they asked Mullvad for is still
  the session, so a sign-in that took the lock over from a dead holder is
  never overwritten with the old account's token, paid time or forgotten,
  and a paid time that arrives after a sign-in is answered `busy`, not as
  the new account's.
- **The store's answers count.** Every write and delete of the session is
  checked: a sign-out, a sign-in, a token refresh or a read of the paid time
  that the store refuses is a `provider` failure saying so, never a success
  that durable state contradicts. When the store keeps a session the API
  refused, the result says the session could not be removed instead of
  `session_expired`.
- **Paid time.** Read at sign-in and by `maintain()` every six hours (and on
  a forced refresh). Once it has passed, `session_status` answers
  `{ logged_in: false, action: 'account_expired' }`; the plugin offers to
  check again (and says why when the check fails), and the page adds Sign
  out (§13.3). `account_info` answers `expires_at`, `devices_used` and
  `devices_max: 5`.
- **Renewal keeps the device.** The core renews with the key it holds, so a
  renewal with an unchanged key only checks that the device is still there
  and still holds that key (`GET …/devices/{id}`, its `pubkey`); a device
  that holds another key (replaced elsewhere, or the router restored from an
  old backup) gets this key back on the same device (`PUT …/pubkey`), as
  does a different key. A device removed elsewhere (`404`/`DEVICE_NOT_FOUND`)
  is registered anew, taking the slot it had freed.
- **Device keys are not rotated (out of scope for now).** The core renews a
  `key_source: 'core'` registration with the key it already holds, and the
  provider never generates a key of its own: the key is kept until the
  instance is cleared. Mullvad's app rotates its key every 30 days by its own
  policy; doing the same needs the core to make a new keypair on renewal,
  which is a separate change.
- **Devices on the page.** The plugin lists the account's devices on demand
  and marks the ones this router's instances use (from their
  registrations). Only another device can be removed there, and only while
  that is known for every instance: a record counts only when it is whole —
  a named instance whose registration says it holds none, or names a device.
  A record without registration state, a Mullvad registration without an id,
  or an unnamed instance is a failed lookup, like a refused or missing list:
  the list is shown without Remove, with the reason, and ownership is asked
  again right before a removal is sent, by the same rule.
- **Device limit.** `MAX_DEVICES_REACHED` is `device_limit`, whatever HTTP
  status carries it; the message is Mullvad's, followed by what to do.
- **Relays.** A relay without an IPv4 and an IPv6 address literal, without a
  key, or with a location that is malformed or missing from the list's
  `locations` is dropped (`capabilities.ipv6` is
  `'all'`). Without the www list the relays still come, for the standard
  mode only, and the log says multihop is unavailable until the next
  refresh. A location without a usable position (numbers on the globe)
  keeps its relays, without one.
- **Multihop entry.** The app, left on any entry, takes the relays nearest
  to the exit by haversine distance (only the nearest, the exit itself left
  out) and draws one by weight
  (`mullvad-relay-selector/src/relay_selector/mod.rs`,
  `select_from_multihop_partitions`, at `1ef67515`); the same city as the
  exit is allowed and preferred. Its default entry is not "any" but a
  country: Sweden, replaced once at install by the country the user's
  address is in. burrow enters near the router instead, and never in the
  exit's country while another is left (§15). Either rule keeps the detour
  short; the second keeps the two hops out of one jurisdiction, which an
  entry in the exit's own city does not.
- **Port.** The `port` option (instance, default 51820) moves a standard
  peer to any port of the five ranges; `validate_options` refuses the
  others. Multihop always uses the exit relay's `multihop_port`.
- **DNS.** `standard` is the gateway pair; nine content-blocking variants are
  offered (ads, trackers, malware, ads+trackers, ads+trackers+malware,
  adult, gambling, social media, all), IPv4 only.
- **Not supported**, as said in the package description: DAITA,
  quantum-resistant tunnels, Shadowsocks, QUIC and LWO obfuscation.

Still unverified without an account (the implementation's assumption in
brackets): a successful token response and its lifetime (any 2xx with
`access_token` and an RFC 3339 `expiry`; without a usable expiry the token is
kept ten minutes); the device create status (201, 200 accepted) and the
address form (`address/prefix`; a bare address gets `/32` or `/128`); that a
`GET` of one device answers 200; that `PUT …/pubkey` with a new key keeps the
device id; the status of `MAX_DEVICES_REACHED` (keyed on the code); `DELETE`
answering 204 (200 and 404 accepted); `accounts/me` answering `expiry`; rate
limits and `Retry-After`; that multihop forwards end to end; that the
resolvers answer.

### 16.4 Generic WireGuard

Implemented as `burrow-wireguard` (`providers/wireguard`), with no core
change. Its contract suite needed the two optional fixture fields of §18,
`prepare` and `local_servers`: its server list is made of what the user
imported, not fetched from a service.

| function | what it does |
|---|---|
| identity | `id: 'wireguard'`, `name: 'WireGuard'` |
| capabilities | `login: 'none'`; `hop_modes: [standard (none, ipv6 true)]`; `ipv6: 'per_server'`; `dns: [{ id: 'config', from_registration: true }]`; `device_limit: null`; `key_source: 'provider'`; `servers_need_login: false`; `servers_scope: 'account'`; `features: []`; `options: []`. |
| rpc | `import` (write): `{ name, country, city?, text }`, the text of a standard WireGuard configuration file, at most 64 KiB, at most 16 peers. The file is read in full and refused with a message naming the line and key (never a value) when burrow cannot use it. Hooks (`PostUp` and the like), `MTU`, `ListenPort`, `FwMark`, `Table`, `SaveConfig` and DNS search domains are ignored and reported; a hook is never run. At most 32 files; a name that exists is replaced. `remove` (write): `{ name }`. `list` (read): names, places, peer counts and the interface addresses, never a key. |
| where imports live | The account scope of the secret store (`/etc/burrow/accounts/<account>.json`, 0600), never UCI: a file carries a private key and possibly preshared keys. The import and `fetch_servers` run in account contexts, which have no instance scope. One account holds one identity; another identity, or another service, is another WireGuard account (`servers_scope: 'account'`: each keeps its own list). |
| session_status, login, logout | Always logged in; `login` does nothing. `logout` forgets every import of the account, since the account scope must be empty afterwards. The page offers no sign-out for a `login: 'none'` provider. |
| fetch_servers | One `Server` per imported `[Peer]`, `id` `<name>.<n>`, read from the secret store with no network. The exit `country` comes from the import form (a file does not say it); without a city, the file's name stands in, so each file is a location of its own. `load: null`. `ipv6` when the peer's AllowedIPs take all of IPv6 (`::/0`, or its two halves) and the identity has an IPv6 address. |
| register_key | `key = null`. The imported `[Interface]`: `{ private_key, addresses, dns? }`, the same for every instance of the account, with `refresh_at` a day ahead; a renewal then returns the identity imported at that time — the same key, unless it was replaced in the meantime. Records the instance as holding the identity (`issued`). The identity, not the file list, is what counts: it stays in the store after its last file is removed as long as any instance holds a registration, so a renewal succeeds with `list.configs` empty. Only when no identity is stored — nothing imported, or every registration given back — is it a `provider` error asking for an import. |
| unregister_key | Forgets that the instance holds the identity (`issued`), which is what lets another identity be imported; `{ ok: true }` when there was nothing to forget. |
| peer | The record's endpoint and key; the preshared key and keepalive of the imported peer, read from the secret store; `allowed_ips` both families, whatever the file says. A server no longer imported (a list not yet refreshed) is `invalid_input`, with the advice to refresh. |
| plugin | No sign-in. A settings section with the list of imported files (remove asks first) and an import form (pick a file or paste it, name, country, city). After an import or a removal it asks the user to refresh the server list. |

What did not fit, and the decision:

- **A file's endpoint as a host name.** The contract needs an IP literal,
  and the provider has no resolver (`resolv` is not allowed, `ctx.http` is
  HTTPS only); a lookup through a public resolver over HTTPS would hand the
  user's VPN endpoint to a third party. Decision: refused at import, with
  the advice to put the address in the file.
- **Several identities.** The core keeps a server list of each WireGuard
  account's own (`servers_scope: 'account'`, §4) and selects from it by hop
  mode, location, pins and IPv6 only (§15), so a server imported with another
  key into the same account would be selected for an instance and fail.
  Decision: one `[Interface]` identity (private key, addresses and DNS) per
  account, shared by every instance that uses the account. Another identity,
  or another service, is another WireGuard account; several accounts give
  several identities, with no contract change. Within one account a file with
  another identity is refused while any other file is imported (the only file
  may be replaced under its own name), and also while an instance still holds
  the old identity — unless the import carries `replace_identity: true`, the
  confirmed override the plugin offers, after which the instances that held
  the old one get the new one at their next renewal (within a day).
  Rotation spans every imported peer of the account, and every instance of
  the account shares the key, as with Nord.
- **`MTU`** has the core's own `mtu` option; the file's value is reported as
  ignored.
- **A list that changes on import.** There is no call for a plugin to
  refresh the server list; the plugin asks the user to use the page's
  refresh. An optional `api.refreshServers()` would be an additive change.

### 16.5 A process-tunnel provider: AdGuard VPN

AdGuard VPN has no WireGuard. Its clients reach a location's endpoint with
the TrustTunnel protocol (HTTP/2 or HTTP/3 over TLS), authenticated with the
account's VPN token and short-lived proxy credentials; the open
TrustTunnel client is the engine (`tunnel: { kind: 'process', engine:
'trusttunnel' }`).

- **Sign-in:** OAuth device authorization (`device_code`). The router polls
  the token endpoint, form-encoded with a Basic client header (`ctx.http`
  `form`); no refresh token is issued, so the session has an `expires_at`.
- **Servers:** locations, one endpoint each, `{ host: IPv4, port: 443,
  server_name }`; premium locations as a tier (`tiered`). Each is a pool
  AdGuard balances behind its address, one per city (`pooled`): choosing a
  server is choosing its city.
- **`register_key`:** keeps the account's proxy credentials fresh (they last
  days, not months); `refresh_at` before they expire; `force` asks the
  service again.
- **`credentials`:** the VPN token and the proxy credentials, with a
  revision that follows both.
- **`tunnel`:** the location's endpoint and the protocol option.
- **Does not fit:** a device limit the router could inspect or free (none is
  published), tunnel IPv6 (`ipv6: 'none'`).

### 16.6 AirVPN

Implemented as `burrow-airvpn` (`providers/airvpn`). The service has no
device registration of the kind Mullvad has: its account holds devices,
each with a WireGuard key, addresses and a preshared key that AirVPN makes,
and its Config Generator hands out a device's configuration for a server.
An instance is bound to one device the user chooses. That needed three
optional additions to the core, which no other provider uses:
`capabilities.mtu`, `capabilities.exclusive_devices` with
`ctx.account_registrations()`, and `apply_lock` on an rpc entry (§4, §5,
§12), and the page's plugin hooks (§13.2, §13.5). The package names
`burrow` 0.4.0 as the core it needs (`CORE_MIN_VERSION`), and on a core
without `ctx.account_registrations()` every call that depends on it answers
`unsupported`.

| function | what AirVPN does |
|---|---|
| identity | `id: 'airvpn'`, `name: 'AirVPN'` |
| capabilities | `login: 'token'`; `hop_modes: [standard (none, ipv6 true)]`; `ipv6: 'all'`; `dns: [standard (from_registration), fixed: 10.4.0.1 / fde6:7a:7d20:4::1]`; `device_limit: null`; `key_source: 'provider'`; `servers_need_login: false`; `features: []`; `mtu: 1320`; `exclusive_devices: true`; `options: [device, device_made (instance, string, ^[A-Za-z0-9_-]{1,64}$, default ''), entry (instance, enum 1/3, default 1), port (instance, enum 1637/47107/51820, default 1637)]` |
| session_status | `logged_in` = an API key of the right shape is stored. Once the stored expiry of the plan (`expires_at`) has passed: `{ logged_in: false, action: 'account_expired' }`. `account` is the login. |
| login | `{ token }`, trimmed: 16 to 128 letters or digits, or `bad_credentials` without a request. `GET /api/userinfo/` with the key in the `API-KEY` header; an error text with `authoriz` in it, or `no user`, is `bad_credentials`. The key, the login, the expiry and the time of the check are stored under the lock `session`. |
| logout | Forgets the session, the request cooldown and the device panel's hints: the account scope is left empty. Nothing is asked of AirVPN. A store that refuses is a `provider` failure. |
| maintain | Reads `userinfo` again when six hours have passed since the last check, or at once with `force`. The answer is stored only while the session is still the one that was checked, else `busy`. |
| account_info | `userinfo` → `name` (the login), `plan` (`Premium` or `Free`), `expires_at`, and `session_count`, `"<n> of 5"` from the sessions list, a field the plugin reads; when the device list answers, `devices_used` (the devices not `deleted`) and `devices_max: 10`. |
| fetch_servers | `GET /api/status/`, public. A row is kept when its health is `ok` or `warning`, its `public_name` is a usable id, it has a two-letter country code and a city, and both entries (`ip_v4_in1`/`ip_v6_in1`, `ip_v4_in3`/`ip_v6_in3`) have an IPv4 and an IPv6 address. `id` = `name` = `public_name` (`Achernar`); `city_code` = `<country>-<city slug>-<FNV-1a of the city's exact name, 8 hex digits>`, so a code never depends on other rows; two locations whose codes would collide are both dropped. `load` from `currentload`. Every server: `hop_modes: ['standard']`, `ipv6: true`, `endpoints` = entry 1 then entry 3, port 1637, the one server public key AirVPN's WireGuard servers share. |
| register_key | `key = null`. The device is `ctx.options.device` for a first registration, `prev.id` for a renewal: a saved choice that was not applied changes nothing. Before any request: a device another instance of the account holds (`ctx.account_registrations()`) is `invalid_input`. Then the device list: a device gone or `deleted`, or named `burrow-removing-…` is `invalid_input`, one still in `create` is `busy`, one whose name another device of the account also has is `invalid_input` (the generator takes a name, not an id). Then the generator for the device's name and the pinned server, or the first server of the status list: `protocols=wireguard_1_udp_1637`, `system=other`, `wireguard_mtu=1320`, `wireguard_persistent_keepalive=15`. The answer must be one `[Interface]` and one `[Peer]`, read strictly, and is kept only when it is the chosen device's: its peer key is the servers' key, `wg pubkey` of its private key is the device's `wireguard_public_key`, its first address is the device's `wireguard_ipv4`, and, when the device lists a non-empty `wireguard_ipv6`, its second address is that one (a device without one is accepted on its IPv4 address alone); otherwise `busy` "AirVPN sent another device's configuration". Registration: `{ private_key, public_key, addresses, dns, id, name, refresh_at }`, `refresh_at` a week ahead. The preshared key is kept per device id in the instance scope at the first registration; a renewal must find the same one there and never writes it (`provider`, "use Change device to set it up again", when it is missing or changed). An unforced renewal that does not end committed is retried no sooner than 5 minutes later, the wait doubling up to 6 hours; `register_key(ctx, null, prev, { force: true })` passes the wait (the core's own renewals pass no `force`). |
| unregister_key | Deletes nothing: `{ ok: true, retained: true, message }`, the message naming the device that stays on the account. |
| list_devices / remove_device | `list_devices`: the devices not `deleted`, `{ id, name }`. `remove_device(id)` runs under the core's apply lock (§8.4): a device an instance of the account holds is refused without a request, one in `create` after the list is read. The device is first renamed to `burrow-removing-` and the first 48 characters of its id, the rename is confirmed by reading the list again, and only then is the deletion asked for. The proof that no deletion has been asked for (the hint `delete_not_sent`) is written before the marking name and taken away before the deletion is sent; it comes back only when that very attempt had it and AirVPN refused outright. A lost answer to the deletion is `provider` "AirVPN did not confirm the removal"; a device no longer listed answers `{ ok: true, removed: false }`. |
| peer | Offline, from the committed registration (`ctx.account_registrations()`): the server's endpoint for `options.entry` (1 or 3), `options.port` (51820 only on entry 3), the servers' key, `allowed_ips` both families, the preshared key kept for the device the instance holds, keepalive 15. Before a registration it is `invalid_input` and asks for an apply first. |
| validate_options | Port 51820 with entry 1 is refused. |
| rpc | `devices_detail` (read): `{ id, name, status, name_unique, used_by, removing, restorable }` per device, `used_by` an instance of the account or null, `restorable` only with the proof above. `create_device { name? }` (write): one `add`, then one `modify` to the name: without `name`, `burrow-` and six hex digits from `ctx.random`; with it (the instance form sends `burrow-<instance>`), that name, refused unless it is 1 to 64 printable ASCII characters without surrounding spaces and without the marking prefix, and made unique on the account with `-2`, `-3` … (cut to fit 64), or `_2`, `_3` … where the hyphen would give the marking prefix; refused at 10 devices; a lost answer is `provider` and is never sent again; `{ ok, id, name, renamed }`. `rename_device { id, name }` (write): 1 to 64 printable ASCII characters, not while `create`, not a marked device, not a name another device has, not a name with the marking prefix. `restore_device { id }` (write, `apply_lock: true`): only a marked device with the proof; it gets its earlier name back, or a new one of burrow's when another device has that name now or the kept name is missing or not a usable name. |
| plugin | Shipped as `providers/airvpn/htdocs/luci-static/resources/burrow/provider/airvpn.js`: the API key field (masked, its shape checked before anything is sent, emptied once the router has answered), the account line (plan, expiry, connections in use), **Check again** for `account_expired`, the device list in the account's detail (Add a device, Reload, Rename device, Remove device, Restore), the instance's device, entry and port, **Change device** through `api.reregister()`, and the delete and move dialogs' box through `instanceDialog`. While a device is being created it reads `devices_detail` every 10 seconds, at most 18 times, one loop per account in a page, and stops at `ready`, at the first failed read, on `rate_limited` and when nothing that waits for the device is on screen. |

The transport: every call goes through `ctx.http` to `https://airvpn.org/api/`
with `format=json`, the key in the `API-KEY` header and never in a URL or a
body. A device action is one POST form (`action`, `id`, `name`), never
retried. An error is HTTP 200 with an `error` text, or a `result` other
than `ok`. A rate limit (HTTP 429, or an error text that says so) stores a
cooldown in the account scope. `Retry-After` is honoured only as decimal
seconds from 1 to 3600; anything else (no header, a larger number, an HTTP
date, an error text) stores 600 seconds, and a stored cooldown is never
shortened. Until it passes, every call with a stored key answers
`rate_limited` before any request. The answer to the 429 itself carries the
service's own figure in `retry_after`, which the page may show, so the hint
shown and the stored wait can differ. A key AirVPN refuses is forgotten unless
the session changed meanwhile (`busy`). AirVPN's text is cleaned of the API
key and of anything shaped like a WireGuard key before it is used; the
generator's, the registration's and the device actions' refusals are
burrow's own words, with the class and the retry hint kept.

What did not fit, and the decision:

- **The generator answers an unknown device name with another device's
  configuration** (seen live: the account's Default device). Decision: the
  configuration is kept only when its key and addresses prove it is the
  chosen device's, and a device whose name is not unique cannot be bound.
- **A device is one tunnel.** Two instances on one device would take each
  other's place. Decision: `exclusive_devices`, enforced by the core when it
  records a registration, on clear and delete, and around `remove_device`
  (§8.2–§8.4).
- **A deletion cannot be taken back, and its answer can be lost.**
  Decision: removal in two steps, the marking name first; a device carrying
  it is never bound, and Restore is offered only while this router can prove
  that no deletion was sent. The proof lives in this router's account scope:
  a deletion asked for elsewhere (the Client Area, burrow on another router
  on the same account) is not seen, and a sign-out forgets the proof.
- **The devices are the user's.** Decision: nothing is created, renamed or
  deleted by a registration, a renewal or their removal (`unregister_key`
  retains); every change of a device is one request the user asked for, in
  the panel or in the delete and move dialogs.
- **The five simultaneous connections** of an account are shown, not
  enforced, and `device_limit` stays null: the core's check counts instances
  against device slots, while an AirVPN device is chosen by the user, not
  taken by an instance on its own. The panel keeps to the cap of 10 when it
  adds a device.
- **Port forwarding, OpenVPN and obfuscation** are not supported, and the
  package description says so; the device's key is never rotated by burrow.
- **One AirVPN account added to burrow twice** (two account sections with
  one API key) is not supported: the two scopes do not see each other's
  registrations, so each could bind the same device.

Confirmed live, on an OpenWrt 24.10 router with burrow 0.4.0: sign-in with
an API key, and a wrong key answered with HTTP 200 and
`{"error":"Not authorized"}` (`bad_credentials`); the account and device
list shapes; the device actions as POST forms of `action`, `id` and `name`
to `/api/devices/`: an `add` from the panel answered the new id, the device
went from `create` to `ready` while the page read the list, and the
`modify` gave it its `burrow-` name; a `delete` of a ready, unused device
removed it from the account; the cap of 10 devices (the Client Area's
Devices page counts "1 of 10"); the generator's plain-text answer and its
fallback for an unknown name, and that a generated configuration's key and
addresses are the device's; a tunnel through that configuration on two
servers, with the device's IPv4 and IPv6 addresses and IPv6 traffic through
it; the configuration's resolvers and `fixed`'s `10.4.0.1` and
`fde6:7a:7d20:4::1`, each answering A and AAAA queries through the tunnel;
moving an instance from AirVPN to another provider and back.

Not yet confirmed, as the code assumes it (each in one place, `shapes.uc`
or `api.uc`): what a rate limit answers, and `Retry-After`; entry 3, and
port 51820 there only; AirVPN's own limit on a device name (64 characters
is burrow's); the shape of an API key (16 to 128 letters or digits); how
long a deletion stays queued, the `deleted` status, and the text of a
deletion for an id that is gone (answered as not found); that every server
carries IPv6 (two were tried); that `warning` servers take connections.

## 17. Feature mapping

| concept | Proton | Nord | Mullvad | in the contract |
|---|---|---|---|---|
| single hop | `standard` | `single` | `standard` | hop mode, `entry: 'none'` |
| double hop | Secure Core: the logical encodes a partner-country entry (`EntryCountry`) | Double VPN: the server encodes both countries | multihop: the user picks entry and exit; entry IP + exit `multihop_port` | `'fixed'` / `'fixed'` / `'select'`; `Server.entry_country` for fixed |
| Tor | Tor servers (bit 2) | Onion over VPN | — | its own hop mode, `entry: 'none'`. Never chosen implicitly, because servers carry only their own mode |
| tunnel IPv6 | per server (bit 16), adaptive `ipv6_mode auto/block/off` + `require_ipv6` | none (`block_ipv6`) | every relay | `capabilities.ipv6` = `per_server` / `none` / `all`, and the per-mode `ipv6` flag |
| IPv6 in multi-hop modes | none (0/122 Secure Core, 0/7 Tor have bit 16) | — | yes | hop-mode `ipv6` |
| P2P | bit 4 | group (not used today) | — | feature `p2p` |
| streaming | bit 8 | — | — | feature `streaming` |
| free tier | Tier 0 | — | — | feature `free` |
| owned hardware | — | — | `owned` | feature `owned` |
| in-tunnel DNS | 10.2.0.1, fd54:20a4:d33b:b10c:0:2:0:1 | standard 103.86.96.100/103.86.99.100, threat protection 103.86.96.96/103.86.99.99 | 10.64.0.1, fc00:bbbb:bbbb:bb01::1; blocking 100.64.0.1–63 (IPv4) | `capabilities.dns` variants |
| DNS filtering bound to the key | NetShield (certificate `Features`, not exposed) | — | — | a provider option read by `register_key` |
| tunnel address | fixed 10.2.0.2/32 + fd54:…:2/128 | fixed 10.5.0.2/16 (IPv4 only) | per device v4 + v6 | `Registration.addresses` |
| key origin | derived from an Ed25519 seed | assigned by the API | made by the client | `key_source` |
| key lifetime | certificate up to 365 d, `RefreshTime` | none (one key per account, the same for every device) | until removed (the app rotates every 1–30 days by policy) | `expires_at`, `refresh_at` |
| device limit | plan `max_connect` (not enforced on WG certificates as far as known) | — | 5 | `device_limit`, `list_devices`, `remove_device` |
| sign-in | SRP + bcrypt in the browser, TOTP | access token | account number | `login` type + `next` steps |
| session | 30 d refresh token, rotating, access token refreshed | static token | account number → access token | `session_status`, `maintain` |
| server list | authenticated, about 13 MB | public, paged (250 per page, each page in large mode) | public, about 680 KB + www list | `servers_need_login`, `large`, `ctx.progress` |
| load | `Load` % | `load` % | — | `Server.load` (nullable) |
| ranking | `Score` (lower is better) | — | `weight` (selection weight) | `Server.score`; Mullvad's weight not kept |
| port | 51820 | 51820 | any in `port_ranges`; multihop: per-relay `multihop_port` | `endpoints[].port`, `endpoints[].hop_port`, `Peer.endpoint_port`, provider option |
| client version gate | `x-pm-appversion` | — | — | option `proton_app_version` + rpc `client_versions` |
| obfuscation / DAITA / PQ | Stealth (transport `tls`) | Obfuscated servers (not used) | Shadowsocks, QUIC, LWO, DAITA, PQ (not supported) | — (out of scope) |
| port forwarding | NAT-PMP (`PortForwarding: false` today) | — | — (removed by Mullvad) | — |

## 18. Contract tests

A provider's test file runs the shared suite with its own fixture:

```ucode
const suite = loadfile(HERE + '/contract/suite.uc')();      // burrow/tests/contract
let res = suite.run('/path/to/burrow/provider/<id>.uc', fixture);   // always a path (below)
exit(res.fails ? 1 : 0);
```

`burrow/tests/test_contract_fake.uc` runs the suite against a small
WireGuard provider, `burrow/tests/test_contract_fake_process.uc` against a
small process-tunnel provider that signs in with a device code; between
them every branch of the suite runs.

The fixture (its shape is documented at the top of `suite.uc`) provides:

- a scripted API world built from recorded traffic, with the test clock. It
  answers in the scenarios `ok`, `network_down`, `server_error`,
  `rate_limited`, `session_expired` and `device_limit`, and it enforces the
  device limit itself;
- the login payloads: the start, the correct answer to each `next` step, a
  refused start, and wrong answers to named steps, each with its expected
  error code (a wrong TOTP is `second_factor`, a wrong SRP proof is
  `bad_credentials`);
- keypairs (one more than the device limit; three for a provider of
  exclusive devices whose keys the core makes, since the suite then
  registers a third instance, below);
- the strings that must never leak;
- optionally, `prepare(api)`: the provider state every section starts from,
  put in place through the provider's own rpc methods. The suite runs it at
  the start of every fresh environment, with `api.rpc(name, args)` and
  `api.rpcWrite(name, args)` calling the provider's read and write methods
  in that environment's account context. A method of the other access
  level is refused, as the core's relay refuses it. A provider whose list is
  made of what the user imported needs this: a fresh store holds no server;
- optionally, `local_servers: true`, for a provider whose server list comes
  from its own stored state rather than from its service (§16.4);
- optionally, options per instance: `options` may be a function of the
  instance's name instead of one object (asked for `null` in the account's
  own context). A provider whose instances must differ, each using a device
  of its own, needs it; `validate_options()` is then checked for each of
  the two instances the keys section registers;
- optionally, `peer_needs_registration: true`, for a provider whose
  `peer()` is bound to the instance's registration (a device carrying a
  preshared key of its own, §8.2). The peer section then signs in and
  registers its instance before it asks for the peer, and checks that
  before any registration `peer()` is refused with `invalid_input` and
  makes no request. `registration_options(defaults)` is optional with it:
  the options that registration runs with, the declared defaults and
  whatever picks a device for the instance. The declared defaults
  themselves stay what they are.

Every call gets a fresh context of the documented kind (§5) over shared
storage. `ctx.account_registrations()` answers from what the suite records
of `register_key()`, by the core's rules: an answer counts only when it is
a valid result (`validate_result`) carrying a valid registration, and for a
provider of exclusive devices (§4) only when it names the device the
instance already holds. A renewal of another device fails such a provider
on every renewal, whatever the device limit, as the core refuses it (§8.2).
After `unregister_key()` the record is forgotten whatever the provider
answered: the core's unregister is best effort (§8.3), and only a store that
cannot be written keeps it. For a provider of exclusive devices the keys
section then registers a third instance (`third`, with
`fixture.options('third')` when the options are per instance): it must get a
device of its own, whether that is the one the first instance released or a
new one — the provider's to say, since `unregister_key()` may have deleted
the old device. A fixture whose devices are the user's to pick names the
released device for `third` to cover the same device reused. The test
double reads the record by the core's rules
(`burrow/tests/test_contract_ctx.uc` runs the double and the core's context
over one store), so a provider that refuses a device another instance holds
is tested without seeding any secret.

The suite checks:

- the module (`validate_provider`) and the options;
- the session before login;
- a refused login, a full login through every `next` step, expiry by the
  clock, and logout clearing the provider secrets;
- each fixture-named wrong step answered with its code, and after a
  `second_factor` the pending login still completes;
- that `fetch_servers` goes through `ctx.http`, that every server is
  normalized, and the login requirement. With `local_servers`,
  `fetch_servers` must make no network request instead;
- that every declared hop mode is carried by a server and accepted by an
  offline `peer()` that obeys the correspondence rule (§9). For a provider
  whose peer needs a registration: that `peer()` before any registration is
  refused with `invalid_input`, without a request. Every `peer()` call of
  the section is held to that, the refusals included;
- that `validate_options()` accepts the options of each instance, when the
  fixture gives them per instance;
- for a provider with `transports` (§4): that `peer()` answers every hop mode
  over each of them that carries it, offline, with a valid `relay` and with host, port and key
  by the correspondence rule, as for a plain call;
  that it answers none when no transport was asked for; and that it refuses
  an undeclared transport, and a hop mode the transport does not carry, with
  `invalid_input`;
- that undeclared and uncarried modes, a `'select'` mode without an entry,
  and an entry for a mode that takes none are all refused;
- registration and renewal with an unchanged device set (also on a full
  account), two instances with separate registrations, the device list,
  idempotent unregister, the device limit and freeing a slot. Every
  `register_key()` answer must be a valid result; for a provider of
  exclusive devices every renewal must keep the device the instance holds,
  and after `unregister_key()` the instance holds no device and another
  instance can register one of its own;
- the error model. With `local_servers`, `fetch_servers` must keep
  succeeding, without a request, under no response, a 5xx and a 429: a
  dead WAN cannot take a local list away. A provider without login has no
  other call that reaches the network then;
- that a refused session is reported and forgotten;
- `account_info` and the rpc envelope;
- that the module was given **by path**. The suite refuses a module
  object, because one loaded elsewhere could hold a cursor or connection
  taken where no tripwire was watching. The suite reads the entry file and
  every file under the provider's directory, runs `validate_sources()` on
  them, and loads the module itself under the tripwires;
- that **no provider call and not the module load opens a UCI cursor or a
  ubus connection at all**. A tripwire around every call catches it, so a
  write that is deleted again is still seen, and a connection that is closed
  again too;
- that `ctx.exec` was asked to run nothing outside the allow-list, and that
  no secret appears in any exec argv;
- that no secret appears in the log of any context, error paths included, or
  in an error message. "Secret" covers the fixture's list plus everything
  the provider ever put in its secret stores, even if it was deleted later.

The fake provider (`burrow/tests/fixtures/fake_provider.uc`) is the
reference: small, complete, and broken on purpose in mutation runs to prove
each check bites. `fake_provider_limit1.uc` runs the same suite
on a one-device account, the edge case of every capacity check. There, a
second instance must be refused with `device_limit`. Three fakes stand on
the paths the suite takes only when the fixture says so:
`fake_provider_regpeer.uc`, whose peer is bound to the instance's device;
`fake_provider_devices.uc`, whose instances each pick a device of their own
and keep it when they unregister (`retained`);
`fake_provider_bound.uc`, which is both; and `fake_provider_exclusive.uc`,
the plain fake declaring exclusive devices: it makes a device per
registration and deletes it on unregister, so the instance after it gets a
new one. The device and peer-bound fakes carry switches, named at their
tops, that make them answer the way a provider must not (a peer that
reaches the network on one kind of call, a renewal of another device, a
success that carries an error, an `unregister_key()` that fails): a run
with a switch set is how the suite is shown to do what the core does with
such an answer.

What the runtime checks cannot see is a route with no mock to observe, such
as writing a file through `fs` or calling `system()`. The static source check
covers that as a guard against mistakes in reviewed first-party code (§2). It
does not promise to stop code written to evade it, and neither does this
suite. The `ctx.exec` allow-list, by contrast, is enforced at run time in the
double exactly as the core enforces it.

## 19. Changes from the initial design

Each change from the initial design, and why:

1. **`ctx` first in every function** (the draft passed `inst`). The provider
   needs HTTP, secret storage, locks, a clock and logging, and these must be
   the core's, so it can guarantee secrecy and redaction and tests can
   replace them.
2. **One result envelope** with a closed error-code list, and `next` for
   multi-step login. Proton (SRP + TOTP) cannot sign in with a
   single-call `login`, and the core can only react uniformly to codes it
   knows.
3. **`hop_modes` became descriptors** `{ id, entry, ipv6 }`. Mullvad
   multihop needs a second server (`entry: 'select'`). Proton's "IPv6 only
   in standard" needed a home that is not a hard-coded name.
4. **`per_server_ipv6` → `ipv6: none|per_server|all`.** Nord has no IPv6 at
   all and Mullvad has it everywhere. A boolean cannot tell those apart, and
   the UI needs to.
5. **`in_tunnel_dns` → `dns` variants**, with `from_registration`. Nord has
   two resolver sets and Mullvad several blocking variants, and an imported
   `.conf` carries its own.
6. **New capabilities `key_source`, `servers_need_login`, `features`,
   `options`.** Nord's key is assigned, Proton's is derived; only Proton's
   list needs a session; the UI needs filter tags without bitmasks; provider
   settings needed a declared home.
7. **`register_key(inst, pubkey)` → `register_key(ctx, key|null, prev)`**,
   and the registration gained `private_key`, `public_key`, `id`, `name`,
   `refresh_at` (`expires` → `expires_at`). This covers renewal (Proton),
   key rotation on the same device (Mullvad), assigned keys (Nord) and
   device handles for removal.
8. **`unregister_key` returns a result with `retained`.** Proton cannot
   revoke a certificate, Nord has nothing to revoke, and Mullvad must free a
   slot.
9. **`peer(inst, server, hop_mode)` → `peer(ctx, server, hop_mode, entry)`**,
   with `endpoint_host`/`endpoint_port` instead of `endpoint` and an optional
   `persistent_keepalive`. The peer must be offline and its endpoint an IP
   literal. The entry is needed for Mullvad. A `host:port` string is
   ambiguous for IPv6, and the core's underlay needs the address on its own.
10. **`Server`:** `city_slug` → `city_code` (`cc-slug`, the form the location
    set and Mullvad already use); `load` nullable (Mullvad has none); new
    `entry_country`, `features`, `aliases` (old Proton pins by domain); the
    endpoint `host` must be an IP, plus optional `host6` and `hop_port` (the
    exit-side port of a `'select'` hop, so the suite can check the whole
    peer against the records); `raw` bounded to 1 KiB.
11. **New functions:** `maintain` (Proton refresh, Mullvad token),
    `account_info` (today's Proton `account` rpc; Mullvad expiry),
    `list_devices`/`remove_device` (required with a device limit),
    `validate_options`, the `rpc` table (Proton's version picker).
12. **`session_status` → `{ logged_in, account?, expires_at?, action? }`**
    (`expires` → `expires_at`, plus `action`), and it must be local.
13. **`contract_version`** on the module and the plugin, checked at load.
14. **`fetch_servers` returns `{ ok, servers }`** (the draft returned a bare
    array) so it can fail with a code, and it may report progress.
15. **`ctx.http` has a raw-only large mode** (`json` always null). The draft
    had no HTTP helper at all, and a helper that parsed every response
    would bring back the memory peak Proton's incremental logicals parser
    exists to avoid.
16. **Process tunnels.** A service without WireGuard (AdGuard VPN) is reached
    through a userspace engine. Rather than a second contract, the tunnel
    became a capability: `peer()` stays for WireGuard, `tunnel()` and
    `credentials()` describe the engine's endpoint and secrets, and the core
    keeps routing, the kill switch and DNS for both kinds.
17. **Device-code sign-in and form bodies.** OAuth device authorization is
    how a router without a browser signs in; its token endpoint takes
    form-encoded bodies, so `ctx.http` encodes forms itself instead of a
    provider building the bytes.
