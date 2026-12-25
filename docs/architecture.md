# How it works

**English** · [Русский](architecture.ru.md) · [Deutsch](architecture.de.md) · [← README](../README.md)

## Packages

burrow ships as one core, one package per provider, one LuCI app and an
optional relay, so the VPN service is useful without a web interface and the
page stays a thin frontend:

- **`burrow`** — the core. ucode + procd + an rpcd/ubus object. Everything that
  is the same for every service: instances and their tunnels (the two kinds
  below), server selection and rotation, the watchdog, the check that a new
  tunnel carries traffic, the server-list cache, routing, the kill switch,
  IPv6 policy, the VPN DNS, key registrations and credentials and their
  renewal, and the secret stores. Works from the command line and over ubus
  with no LuCI installed.
- **`burrow-<id>`** — one per service: `burrow-proton`, `burrow-nord`,
  `burrow-mullvad`, `burrow-airvpn`, `burrow-wireguard`, `burrow-adguard`. A provider is a
  translator between its service's API and the shapes the core understands:
  sign-in, the server list, the key or the credentials, the tunnel for a
  server. It never touches UCI, files or the
  network except through the context the core hands it, and it ships its own
  LuCI plugin (the sign-in form, labels, settings) as plain files under the
  web root, inert without LuCI.
- **`luci-app-burrow`** — the LuCI page. A JavaScript view that calls the ubus
  object and builds its form from what the providers declare; it knows no
  provider by name. Each provider's plugin supplies what only that provider
  can say or do in the browser.
- **`burrow-relay`** — optional: a Go program that carries the packets of a
  WireGuard interface over TCP or TLS, for the instances that ask for such a
  [transport](usage.md#transport-wireguard-over-tcp-or-tls). Compiled for each
  architecture, and GPL-3.0-or-later, unlike the rest; burrow only starts it and
  shares no code with it.

The boundary is written down as the [provider contract](provider-contract.md),
and it exists as code too: `contract.uc` validates every provider module
before the core loads it, and a test suite every provider must pass.

## Two kinds of tunnel

A provider declares which kind of tunnel its service needs, and the core runs
it; the provider never starts a process or touches an interface itself.

- **WireGuard** (Proton VPN, NordVPN, Mullvad, AirVPN, imported `.conf`
  files): a
  netifd interface `proto wireguard` and its peer. The kernel carries the
  traffic; liveness is the WireGuard handshake.
- **A process tunnel** (AdGuard VPN): a userspace engine, the open TrustTunnel
  client from the package `trusttunnel-client`, on a TUN device that burrow
  owns. The provider renders nothing executable: it returns the endpoint and
  the account's credentials, and the core's engine driver writes the engine's
  configuration with the safety settings forced (the engine's own kill switch
  on, no exclusions, no DNS of its own). The engine runs:
  - as the unprivileged user `burrowtun`, with no capabilities, on a TUN
    owned by that user;
  - under procd, as an instance of the service `burrow-engines`;
  - confined by burrow's own firewall table `inet burrow`, whose egress filter
    lets packets of that user out only to its endpoint, through the uplink it
    was started on.

  burrow never reads the engine's exit code or its own health check: liveness
  is a probe burrow sends through the tunnel itself.

**The protected profile.** A process tunnel runs only as steered routing with
its guards in place, so that its networks never reach the internet any other
way, not even while the engine starts, stops, reconnects or crashes:

- the networks it carries are the ones ticked under **Steered networks**,
  each admitted first (a LAN-side network on a device of its own, not part of
  any uplink's stack: the uplink's bridge, VLAN parent or Wi-Fi station is
  refused);
- a routing table of its own, the kill switch on and IPv6 blocked, whatever
  the stored options say;
- the guards (the steering rule, a `prohibit` rule behind it for IPv4 and
  IPv6, a blackhole floor in the table, a forward chain that lets a guarded
  network forward into its tunnel and to the router's own LAN-side networks,
  an Ethernet uplink's own private link network among them, but nothing else out
  through an uplink, and, with a DNS variant, its DNS
  redirected into the tunnel unless a redirect of yours takes it first, see
  [Traffic routing](routing.md#adguard-vpn-the-process-tunnel))
  are loaded and confirmed before anything connects, and stay until the
  instance is disabled or deleted.

**One writer.** `burrow-publish` (`/usr/libexec/burrow-publish`) is the only
program that loads `inet burrow` and tells procd which engines to run. Every
change goes through it in one order: the networks admitted, the table
rendered and loaded as one batch, then the engines. At boot
`/etc/init.d/burrow-tunnel` (START 19, before the firewall and the network)
runs it once from the committed configuration, so the guards are in the
kernel before any network comes up. On a router without process tunnels it
loads nothing.

**Flow offloading.** With software or hardware flow offloading on, flows
offloaded before a network was guarded keep their cached path until the
flowtable is rebuilt. So when a network is activated, burrow reads the
connection table: if a flow of that network is offloaded, it reloads the
firewall once, which rebuilds the flowtable, and waits until no offloaded flow
of that network is left; only then may it forward into its tunnel. A flow
between the network and another local network that the guard lets it reach
(a stream to a LAN host, say) is not waited for, and needs no reload: burrow
asks the kernel where each direction of such a flow is routed, and leaves it
alone only when both stay on the local networks, as the guard admits them.
Such a flow was offloaded before burrow's own routing of the network was
there, so the main table must route the network's side the same way too,
and no routing rule may have decided it that the kernel's answer does not
show now: one behind burrow's steering rule and ahead of main, or one ahead
of it that selects by a mark the firewall puts on each packet or by the
TOS. When either does not hold (the LAN's route in a table of its own, an
owner's rule at priority 30000), fw4 is reloaded once and the flow,
offloaded again through the guard, is not waited for after that.
At boot no flow is offloaded yet, and nothing is reloaded. During that reload, normally
under two seconds, packets of flows offloaded before it keep their old path:
that is the remaining window. When the reload is refused or an offloaded flow
stays, the window stays open for those flows: the network forwards nothing
new, the status says its protection is not activated, and the reload is
tried again, after 30 seconds at first, then further apart, at most once an
hour once the cause has lasted an hour.
Vendor accelerators outside nftables flowtables (out-of-tree NSS or SFE
stacks) are not detected and not covered.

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
- **`burrow-relay`**, one for each instance with a transport other than UDP,
  run by procd (service `burrow-relays`) as the user `burrowrelay` with no
  capabilities and `no_new_privs`. The kernel's WireGuard sends to its port on
  the loopback; it takes the datagrams to the server over one connection, bound
  to the uplink's device, and brings the replies back. In the TLS transport the
  server's certificate is not checked: TLS is there to look like HTTPS, and
  WireGuard inside it authenticates the server and encrypts.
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
| `/etc/burrow/accounts/<account>.json` | an account's secrets: session, tokens, account number, API key, and per instance what belongs to its key (Proton's Ed25519 seed, the preshared key of an AirVPN device). For a `burrow-wireguard` account, the imported `[Interface]` identity — private key, addresses, DNS — and every imported peer's preshared key; mode 0600, directory 0700 | yes (`/lib/upgrade/keep.d/burrow`) |
| `/etc/burrow/accounts/<account>.meta` | the plan tier last read for an account of a provider whose plans differ (Proton), no secrets | yes |
| `/etc/burrow/accounts/deleted` | the ids of deleted accounts, never given out again | yes |
| `/etc/burrow/registrations.json` | the core's record of each instance's key registration: addresses, DNS, serial or device id, expiry, renewal time | yes |
| `/etc/config/network` | a WireGuard instance's interface (`private_key`, addresses) and its peer (with an AirVPN device's `preshared_key`); a process instance's interface and its `burrowtun_<interface>` section (endpoint and stamps, no secrets); the routing rules, the guards' rules and blackhole routes, the endpoint guard, `tunlink` | with the rest of the config |
| `/etc/burrow/tunnels.json` | which engines burrow started and owns, so that one is never lost track of across a crash or a reboot | yes |
| `/etc/burrow/nft/` | a copy of the last `inet burrow` batch, for diagnosis only; boot renders from the configuration | yes |
| `/tmp/burrow-tunnel/` | the process tunnels' run directory: what was published (`pubstate.json`), each instance's intent and probe record, the engines' configurations (readable by `burrowtun`, written by root only) | no |
| nft table `inet burrow` | the process tunnels' guards, the DNS redirect and the engine egress filter, loaded by `burrow-publish` | rebuilt at boot from the config |
| `/etc/config/firewall`, `/etc/config/dhcp`, `/etc/iproute2/rt_tables` | the objects of managed routing and IPv6 `auto`, stamped | with the rest of the config |
| `/tmp/burrow/burrow_servers_<id>.json`, `/tmp/burrow/burrow_servers_acct_<account>.json` | one server list per provider, shared by its accounts, or per account for a provider whose list is the account's own (`burrow-wireguard`); `cache_dir` when set | no, rebuilt |
| `/tmp/burrow/` | the package's private directory (root's, `0700`): fetch progress, apply progress, rotation and watchdog timers, park records, reloads still owed, locks | no |

`/etc/burrow` is removed with the package. Secrets never go into UCI, so they
stay out of config diffs and of backups other than sysupgrade's own.

## Sign-in

Five kinds, declared by the provider:

| Kind | Provider | What happens |
|---|---|---|
| `browser_srp` | Proton VPN | The browser runs SRP-6a (and bcrypt for the account's SRP version) with native `BigInt`, because the router's ucode cannot do 2048-bit modular exponentiation, and the router only relays the HTTP steps. The password never reaches the router. A two-factor code, when the account has one, is a second step. Afterwards the router keeps the session alive on its own (a 30-day horizon, rotating refresh tokens) |
| `token` | NordVPN, AirVPN | NordVPN: the access token from the dashboard is checked once against the service and kept root-only as the session. It is what fetches the account's key for every instance. AirVPN: the API key from the Client Area, checked once by reading the account's details and kept root-only as the session. It is what lists the account's devices and fetches their configurations; the daemon reads the account again every six hours, and a plan that has run out is reported as such |
| `account_number` | Mullvad | The account number is exchanged for an access token the daemon renews; the number is the session. Paid time left is the account's, not the session's, and is reported as such |
| `device_code` | AdGuard VPN | The router asks AdGuard for a code; the page shows it with a link to AdGuard's sign-in page, where you confirm it with your AdGuard account. The router polls until the code is confirmed (the page or, once it is closed, the daemon) and keeps the access token AdGuard gives, root-only. The password is never entered on the router. There is no refresh token: the session lasts as long as AdGuard's token does |
| `none` | `burrow-wireguard` | No sign-in: nothing to sign in to. An account is still added, of the `wireguard` provider, and the `.conf` is imported into it through a write method of the provider |

Sign-ins belong to accounts: a router may hold several accounts of one
provider (a free and a paid one, two WireGuard services), each signed in on
its own, and every instance uses one of them. A provider's accounts share one
server list, fetched with the highest plan among them; each account is
offered only the servers its own plan includes. A `burrow-wireguard` account
keeps a list of its own: what was imported into it.

## Keys and credentials

For a WireGuard instance the key belongs to the instance, not to the server: it is registered once and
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
- **AirVPN**: the service makes the key. Each device of the account has
  its own WireGuard key, addresses and preshared key, and an instance uses
  the one device you choose or create for it. burrow asks AirVPN's
  configuration generator for that device's configuration and keeps it only
  when it is that device's: its public key and its IPv4 address must be the
  ones the device list gives for the device, and its IPv6 address too when
  the list gives the device one, because the generator answers a
  name it does not know with another device's configuration. The preshared
  key goes to the instance's secret store, the private key to the
  interface. One device serves one instance at a time: the core refuses to
  record a device another instance holds, and a device being removed or
  still being created is not used. Every week burrow fetches the
  configuration again and checks that the preshared key is the same; when
  AirVPN has changed it, the status says to set the device up again with
  **Change device**. Deleting an instance, or clearing its credentials,
  keeps the device on the account; it goes only when you remove it (see
  [Usage](usage.md#airvpn-devices)).
- **AdGuard VPN** has no key. An account holds a `vpn_token` and a pair of
  proxy credentials valid for a week, fetched per account and shared by its
  instances; burrow fetches a new pair two days before the old one expires.
  The engine's configuration carries the pair; it is written root-owned and
  readable by the engine user only, and deleted when its engine stops.

For every WireGuard provider the order is the same: register first, record it, then put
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
  browser the NordVPN token or the AirVPN API key after sign-in, the account
  number, or any private key. The AirVPN API key travels only in the
  `API-KEY` header of a request to AirVPN, never in a URL.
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
- **An engine is confined.** A process tunnel's engine runs as `burrowtun`
  with no capabilities, its configuration and run directory are root's, and
  `inet burrow` lets that user's packets out only to the endpoint. The core
  checks that no other account of the router can act as the owner of a
  directory it keeps engine files under (see
  [Installation](installation.md#a-root-filesystem-not-owned-by-root)).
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

- Protocols are the providers': WireGuard for Proton VPN, NordVPN, Mullvad,
  AirVPN and imported files, TrustTunnel (HTTP/2 or HTTP/3 over TLS) for
  AdGuard VPN. No
  OpenVPN, no IKEv2, no obfuscated servers. WireGuard goes over UDP, or, for
  Proton VPN (Stealth, TCP) and Mullvad (TCP, Standard only), over a
  [transport](usage.md#transport-wireguard-over-tcp-or-tls).
- A process tunnel (AdGuard VPN), in this first version:
  - steered routing only, never the whole LAN (`auto_routing`), and never a
    network that carries the uplink or shares its device or bridge;
  - no IPv6 inside the tunnel: it is blocked for the networks it carries;
  - with a DNS variant and no DNS redirect of yours, the router's local
    names (`*.lan`) do not resolve for the steered networks: their DNS goes
    into the tunnel;
  - uplinks: Ethernet (also under VLANs, bridges and bonds), PPPoE, LTE
    modems, DS-Lite, MAP-E and IPIP work; 6in4/6rd, 464XLAT, L2TP, PPTP and
    another tunnel as the uplink (no chaining through a WireGuard instance)
    do not, and the status names the uplink; with an IPv6-only uplink the
    status says there is no route to the server;
  - mwan3 is not detected and not tested: when its policy sends the engine's
    connection out through another WAN than the one it was started on, the
    egress filter drops it and the tunnel does not connect, with no reason
    naming mwan3;
  - one location is a city of the service, behind which AdGuard balances its
    servers; a specific server cannot be chosen;
  - flow offloading: the one-reload window above; vendor accelerators outside
    nftables are not covered.
- One hop mode per instance, each a separate fleet; a Tor exit or a Secure
  Core server is never chosen by accident and no mode falls back to another.
- Mullvad's nested multihop (two peers on one interface) is outside the
  contract; burrow uses the documented single-peer form (the entry relay's
  address, the exit relay's `multihop_port` and key).
- DAITA, quantum-resistant tunnels and Mullvad's other kinds of obfuscation
  (Shadowsocks, QUIC, LWO) need the provider's own client; AmneziaWG is not
  supported.
- AirVPN:
  - no port forwarding, and the device's key is not rotated;
  - the MTU is 1320 unless the instance sets one of its own;
  - AirVPN counts five connections at once on an account; the account's row
    shows how many are in use, and burrow does not check it before it
    connects;
  - an account holds at most ten devices, AirVPN's maximum; at ten,
    **Add a device** is disabled;
  - burrow knows the devices this router's instances use, and nothing
    else: a device that another router or an app connects with is listed as
    not used, and an instance on it takes the other's place. Choose one
    nothing else uses;
  - one AirVPN account is added to burrow once. Two accounts on the page
    with the same API key do not see each other's instances, so each could
    give the same device to an instance.
