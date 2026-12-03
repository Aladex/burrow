# How it works

**English** · [Русский](architecture.ru.md) · [Deutsch](architecture.de.md) · [← README](../README.md)

## Packages

burrow ships as one core, one package per provider and one LuCI app, so the
VPN service is useful without a web interface and the page stays a thin
frontend:

- **`burrow`** — the core. ucode + procd + an rpcd/ubus object. Everything that
  is the same for every service: instances, the WireGuard interface and peer,
  server selection and rotation, the watchdog, handshake verification, the
  server-list cache, routing, the kill switch, IPv6 policy, the DNS override,
  key registrations and their renewal, and the secret stores. Works from the
  command line and over ubus with no LuCI installed.
- **`burrow-<id>`** — one per service: `burrow-proton`, `burrow-nord`,
  `burrow-mullvad`, `burrow-wireguard`. A provider is a translator between
  its service's API and the shapes the core understands: sign-in, the server
  list, the key, the peer for a server. It never touches UCI, files or the
  network except through the context the core hands it, and it ships its own
  LuCI plugin (the sign-in form, labels, settings) as plain files under the
  web root, inert without LuCI.
- **`luci-app-burrow`** — the LuCI page. A JavaScript view that calls the ubus
  object and builds its form from what the providers declare; it knows no
  provider by name. Each provider's plugin supplies what only that provider
  can say or do in the browser.

The boundary is written down as the [provider contract](provider-contract.md),
and it exists as code too: `contract.uc` validates every provider module
before the core loads it, and a test suite every provider must pass.

## Processes

- **`burrow-service`**, the daemon under procd, ticks every 30 seconds
  ([Command line](cli.md#services-and-logs)): session upkeep for each account
  an instance uses (and, for a provider whose plans differ, the account's
  plan read again at most once per `cache_refresh_interval`), all of it in
  one upkeep worker; the server-list refresh (each list in use when its
  interval has elapsed since it was fetched; on a start, which every config
  change causes, only a list that is missing, unreadable or older than
  that), the due lists in one worker; key renewals, the rotation clock and
  the watchdog, per instance; and one pass over the tunnels' own path. Each
  job runs in a short-lived child so a slow one never stalls the loop.
- **`burrow-apply`**, **`burrow-rotate`**, **`burrow-cache-update`** are
  one-shot workers the daemon or the page spawn; the rpcd `apply` method runs
  the same code in line for scripts.
- **`burrow-uplink`** is run by `/etc/hotplug.d/iface/95-burrow` on every
  interface event, detached, and makes the same pass the daemon makes.
- **rpcd** answers the `burrow` object; the page polls `status` every five
  seconds. rpcd answers one call at a time, which is why the page starts long
  applies with `apply_start` and watches `apply_status` instead of waiting.

Every operation on an instance (apply, rotation, renewal, teardown, the
routing reconcile) takes that instance's lock from its first step to its last,
so two of them never interleave; the rotation, the cache refresh and the uplink
pass have locks of their own. A refresh holds two locks: the list's own for
the whole refresh (a second refresh of the same list is skipped, never queued
behind it) and, then, the router's one refresh slot, waited for, so one list
is downloaded and built at a time. The instance lock, the rotation lock, the
accounts lock, the rpc write lock and the two cache locks name the process
holding them and are only judged stale when that process is gone (a lock file
that names no process that can be checked is judged by age, after 900
seconds); the others (uplink pass, apply, the registration and secret-store
locks, a provider's own `ctx.lock`) are reclaimed by age, so a process killed
without releasing one cannot block the next one for good.

## Where state lives

| Path | What | Kept across sysupgrade |
|---|---|---|
| `/etc/config/burrow` | the settings, no secrets | yes (conffile) |
| `/etc/burrow/accounts/<account>.json` | an account's secrets: session, tokens, account number, and per instance what belongs to its key (Proton's Ed25519 seed). For a `burrow-wireguard` account, the imported `[Interface]` identity — private key, addresses, DNS — and every imported peer's preshared key; mode 0600, directory 0700 | yes (`/lib/upgrade/keep.d/burrow`) |
| `/etc/burrow/accounts/<account>.meta` | the plan tier last read for an account of a provider whose plans differ (Proton), no secrets | yes |
| `/etc/burrow/accounts/deleted` | the ids of deleted accounts, never given out again | yes |
| `/etc/burrow/registrations.json` | the core's record of each instance's key registration: addresses, DNS, serial or device id, expiry, renewal time | yes |
| `/etc/config/network` | the WireGuard interface (`private_key`, addresses) and its peer; the routing rules, the endpoint guard, `tunlink` | with the rest of the config |
| `/etc/config/firewall`, `/etc/config/dhcp`, `/etc/iproute2/rt_tables` | the objects of managed routing and IPv6 `auto`, stamped | with the rest of the config |
| `/tmp/burrow/burrow_servers_<id>.json`, `/tmp/burrow/burrow_servers_acct_<account>.json` | one server list per provider, shared by its accounts, or per account for a provider whose list is the account's own (`burrow-wireguard`); `cache_dir` when set | no, rebuilt |
| `/tmp/burrow/` | the package's private directory (root's, `0700`): fetch progress, apply progress, rotation and watchdog timers, park records, reloads still owed, locks | no |

`/etc/burrow` is removed with the package. Secrets never go into UCI, so they
stay out of config diffs and of backups other than sysupgrade's own.

## Sign-in

Four kinds, declared by the provider:

| Kind | Provider | What happens |
|---|---|---|
| `browser_srp` | Proton VPN | The browser runs SRP-6a (and bcrypt for the account's SRP version) with native `BigInt`, because the router's ucode cannot do 2048-bit modular exponentiation, and the router only relays the HTTP steps. The password never reaches the router. A two-factor code, when the account has one, is a second step. Afterwards the router keeps the session alive on its own (a 30-day horizon, rotating refresh tokens) |
| `token` | NordVPN | The access token from the dashboard is checked once against the service and kept root-only as the session. It is what fetches the account's key for every instance |
| `account_number` | Mullvad | The account number is exchanged for an access token the daemon renews; the number is the session. Paid time left is the account's, not the session's, and is reported as such |
| `none` | `burrow-wireguard` | No sign-in: nothing to sign in to. An account is still added, of the `wireguard` provider, and the `.conf` is imported into it through a write method of the provider |

Sign-ins belong to accounts: a router may hold several accounts of one
provider (a free and a paid one, two WireGuard services), each signed in on
its own, and every instance uses one of them. A provider's accounts share one
server list, fetched with the highest plan among them; each account is
offered only the servers its own plan includes. A `burrow-wireguard` account
keeps a list of its own: what was imported into it.

## Keys

The key belongs to the instance, not to the server: it is registered once and
renewed in place, and apply and rotation only ever change the peer, which the
provider builds offline for each candidate. Who makes the key is the
provider's to say:

- **Proton VPN**: an Ed25519 key is generated on the router through the
  core's `openssl` calls; its public half is registered as a Proton
  certificate and the WireGuard key is derived from the seed. The seed lives
  in the instance's secret store; a certificate lives up to a year and is
  renewed at Proton's `RefreshTime`. A certificate cannot be revoked with the
  session a VPN client holds, so a deleted instance's certificate is renewed
  down to the shortest life the API grants (ten minutes) instead: a renewal
  supersedes the previous registration, and what is left expires on its own.
- **NordVPN**: the service assigns the account's NordLynx private key, the same
  for every device and server, with the fixed address `10.5.0.2/16`. There is
  nothing to renew and nothing to unregister.
- **Mullvad**: the core makes the WireGuard keypair (`wg genkey`) and registers
  the public half as a device of the account; the answer carries the device's
  addresses. An account holds five devices, so every instance takes one, and
  deleting an instance deletes its device.
- **WireGuard** (`burrow-wireguard`): the key is the imported file's
  `PrivateKey`, the same for every instance of the account, with one
  `[Interface]` per account: each WireGuard account holds one imported
  identity and the list of its files, and another identity is another
  account. Nothing is registered at a service; a renewal returns the identity
  that is imported at the time — the same key, unless it was replaced in the
  meantime ([Usage](usage.md#wireguard-configurations)), in which case the
  new key, addresses and DNS reach the interface at that renewal.

For every provider the order is the same: register first, record it, then put
the key on the interface; a failed registration never leaves an orphaned key.
The private key stays on the interface in `/etc/config/network`, as every other
WireGuard key on OpenWrt does, and nowhere else in the core's own state: the
registration record strips it. The one exception is `burrow-wireguard`, whose
key comes from the user's file: that provider keeps the imported `PrivateKey`
(and the peers' preshared keys) in its root-only state file
`/etc/burrow/accounts/<account>.json`, because that is where every renewal reads it
back from. The core decides when a key is renewed (at the `refresh_at` the
provider gave, or else a margin before the expiry) and shows the deadline in
the status.

## Security

- The **Proton password never reaches the router**: SRP proves knowledge of it
  without sending it, and the proof is computed in the browser.
- If LuCI is served over plain HTTP, the page that computes that proof arrives
  over an unauthenticated channel; anyone on the LAN could substitute it.
  Serving LuCI over HTTPS (`luci-ssl`) is strongly recommended.
- **Tokens are root-only.** A provider's secrets live in `/etc/burrow`, mode
  0600, never in UCI, never in a status reply. The router never sends the
  browser the NordVPN token after sign-in, the account number, or any private
  key.
- **Logs are redacted.** Every string that was ever in a provider's secret
  file, and every value of a login payload, is stripped from what a provider
  logs, for the life of the process, even after a logout deleted it.
- **A provider is bounded at run time.** It reaches the network only through
  the core's `ctx.http` (TLS verified, no redirects, nothing of a request in a
  command line, bodies capped) and runs local tools only through `ctx.exec`,
  which admits a fixed list of `openssl` and `wg` argument lists, each word
  quoted, secrets on stdin only. A static check refuses a provider module that
  imports `fs`, `uci`, `ubus` or calls `system()`. The checks guard against
  mistakes in first-party code; they are not a sandbox for third-party code.
- **The LuCI ACL has two halves.** Read sessions reach the read methods only;
  a provider's own methods are exposed as `provider_rpc` (read) and
  `provider_rpc_write` (write), and each relay refuses a method of the other
  access level.
- **Only stamped objects are touched.** Routing and firewall changes carry
  `burrow_managed` and the interface they belong to; anything unstamped is
  yours and stays.
- **What the page is not sent.** The server rows of a `servers` reply omit
  the endpoint and key fields and the provider's raw record, the `locations`
  tree carries names and counts only, and no status or list reply returns a
  stored private key. What the page does see is the current tunnel's endpoint
  (in `status`, shown on the status card) and, for a WireGuard import, the
  key-bearing file text itself: the browser reads it and sends it once to the
  `import` method, then clears the field.

## Limits

- WireGuard only: no OpenVPN, no IKEv2, no Stealth, no obfuscated servers.
- One hop mode per instance, each a separate fleet; a Tor exit or a Secure
  Core server is never chosen by accident and no mode falls back to another.
- Mullvad's nested multihop (two peers on one interface) is outside the
  contract; burrow uses the documented single-peer form (the entry relay's
  address, the exit relay's `multihop_port` and key).
- DAITA, quantum-resistant tunnels and obfuscation need the provider's own
  client.
