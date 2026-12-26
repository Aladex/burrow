# Configuration (`/etc/config/burrow`)

**English** · [Русский](configuration.ru.md) · [Deutsch](configuration.de.md) · [← README](../README.md)

Everything below is reachable from the page, most of it under *Advanced
settings*:

![Advanced settings](screenshots/advanced.png)

One `config account` section per service account you sign in with, one
`config instance` section per tunnel, and one `config globals 'globals'`
section with the options every instance shares. A fresh install ships only
`globals`: each instance is one you add, with **Add instance** on the page or
`create_instance` ([Command line](cli.md)), and no instance name is special.
Secrets are never stored here: an account's
session and tokens live in a root-only file under `/etc/burrow/accounts`, the
key registrations in another one under `/etc/burrow`, and a WireGuard
instance's private key on its network interface in `/etc/config/network`.
An AirVPN instance's preshared key is kept in its account's file under
`/etc/burrow/accounts` and written to the instance's peer. An AdGuard VPN
instance has no key; its account's credentials stay under
`/etc/burrow/accounts`.

```sh
config account 'proton1'
	option provider 'proton'
	option label 'Home'
	option n '1'
	option proton_app_version ''      # a provider option: <provider>_<option>

config instance 'home'
	option account 'proton1'            # no default: not runnable until set
	option enabled '1'
	option interface 'pv_home'
	option hop_mode 'standard'
	list locations 'ch'
	list locations 'nl-amsterdam'
	option rotation_enabled '0'
	option rotation_interval '360'
	option auto_routing '1'
	option ipv6_mode 'block'
	option vpn_dns 'off'

config globals 'globals'
	option cache_dir ''
	option cache_refresh_interval '21600'
	option config_version '4'
```

## Accounts

An account is added on the page or with `ubus call burrow create_account`
([Command line](cli.md)), which picks its id: the provider's id and the next
number, `proton1`, `proton2`, never one given out before. Several accounts of
one provider sign in separately and each has its own session, settings and
instances. A router holds at most eight accounts.

| Option | Meaning |
|---|---|
| `provider` | The id of an installed provider package (`proton`, `nord`, `mullvad`, `airvpn`, `wireguard`, `adguard`) |
| `label` | The name the page shows. Trimmed first; then 1 to 32 characters, counted as a person reads them, on one line, with no control characters. No two accounts may have exactly the same name after trimming. The case is kept, so `Home` and `home` are two names |
| `n` | The number in the id; written by burrow |

Provider options with the scope `account` live in the account's section.

Besides the accounts themselves burrow keeps one `config accounts 'accounts'`
section with a single option, `seq`: the highest account number given out so
far, counted on the whole router and not per provider, so that a new account
never takes a number given out before, even after the account that used it
was deleted. burrow writes it on every `create_account`. It is not an
account option and there is nothing to edit there; a `seq` that is not a
number is ignored and rebuilt from the numbers in use, with a log line.

## Instance options

| Option | Default | Meaning |
|---|---|---|
| `account` | — | The account this instance uses: the id of a `config account` section. There is no default; until it is set the instance is not runnable, and burrow says so instead of guessing. An `option provider` left from an earlier version is ignored, and the status asks for an account |
| `account_pending` | — | Internal: the target of a change of account that did not finish (`set_instance_account`), the new account's id. While it is set burrow starts nothing for the instance and keeps its kill switch and IPv6 block; burrow removes it when the change finishes ([Command line](cli.md)). Do not edit |
| `enabled` | `0` | Master switch. An instance added on a WireGuard account starts enabled; one added on an AdGuard VPN account, or without an account, starts disabled, and its first connect enables it. A connect turns it on, **Disable** turns it off |
| `tunnel` | — | Internal: `process` on an instance whose tunnel is a process (AdGuard VPN), written by burrow when the instance is added or moved to such an account and removed when it moves back. At boot burrow knows such an instance by it before its interface is written. Do not edit |
| `interface` | `pv_<name>` | The instance's managed network interface, 1 to 15 characters. **Add instance** writes `pv_<name>`; that is also the name an instance without the option owns |
| `routing_table` | — | Custom routing table (`ip4table`/`ip6table` on the interface); empty means the main table. Steered routing needs one: the page fills in the interface name when you tick steered networks with it empty. A table of your own with your own routes or rules is detected as manual routing and left alone ([Traffic routing](routing.md)). An AdGuard VPN instance needs a table no other instance uses and not one of the kernel's own (`main`, `local`, `default`); a move to AdGuard VPN with it empty sets the interface name |
| `mtu` | — | Interface MTU, 1280 to 1500. Empty: automatic for a WireGuard instance: WAN MTU − 80, at least 1280 and at most 1420, or at most what the provider's service expects when the provider declares it (AirVPN: 1320). With several uplinks the smallest WAN MTU counts. burrow writes the value to the interface at every connect and server change, not when the WAN changes in between; this option stays empty. While the WAN MTU cannot be read, the last one read is used; if there is none, the provider's value or 1420. For an AdGuard VPN instance empty means 1280 |
| `hop_mode` | the provider's first | One of the provider's connection kinds: Proton `standard`, `secure_core`, `tor`; NordVPN `single`, `multihop`, `onion`; Mullvad `standard`, `multihop`; AirVPN `standard`; WireGuard `standard`; AdGuard VPN `standard`. A mode the provider does not offer makes the instance not runnable; it never falls back to another |
| `transport` | `udp` | How WireGuard reaches the server: `udp` (the same as not set) or a transport the provider declares: Proton `tls` (Stealth) and `tcp`, Mullvad `tcp` (`standard` only). Anything but `udp` needs `burrow-relay` ([Transport](usage.md#transport-wireguard-over-tcp-or-tls)). A transport the provider does not offer, or one that does not carry the hop mode, keeps the instance down; it never falls back to UDP. A change takes effect at the next `apply`, and until then the tunnel is kept down |
| `locations` (list) | — | Countries (`ch`) and/or cities (`nl-amsterdam`) to connect and rotate across. Empty: the `country_code`/`city_code` pair below is used. For AdGuard VPN a location is a city of the service: one gateway, behind which AdGuard balances its servers, so the codes are cities and rotation moves between them. An AirVPN city code ends in a short hash of the city's name as AirVPN writes it (`ch-zurich-59dab0ce`), so the code stays the same whatever else the list holds |
| `entry_locations` (list) | — | For a hop mode whose entry burrow picks (Mullvad multihop): where the tunnel may enter, in the same codes. Empty: automatic, near this router (by `system.@system[0].zonename`): a server in the city nearest to the router, or in another city at most 500 km further from the router than that one. Either way never in the exit's country while another is left |
| `entry_mode` | derived | For a hop mode whose entry burrow picks (Mullvad multihop): how the entry is chosen: `auto` (near this router), `locations` (`entry_locations`) or `server` (`entry_fixed_server`). Only that one is in effect; the others stay stored. `locations` with none chosen, or `server` with no pin, is refused rather than entering elsewhere; a move to another account that drops the value the mode needs sets it back to `auto`. Without the option a configuration means what it did before it: a pin is `server`, entry locations are `locations`, neither is `auto` |
| `entry_fixed_server` | — | For a hop mode whose entry burrow picks (Mullvad multihop): pin the entry server by its name, as `fixed_server` pins the exit. In effect when `entry_mode` is `server`; it may be in the exit's country, and does not stop rotation or the watchdog. A pin that is not in the list or does not carry the mode fails the connect, as a pinned exit does. A move to another account removes it; outside such a hop mode it is kept and ignored |
| `country_code`, `city_code` | — | The single-country selection of the earliest versions; read only when `locations` is empty |
| `exit_mode` | derived | How the exit (in a one-hop mode: the server) is chosen: `locations` (a server of `locations`, rotating) or `server` (`fixed_server`; rotation and the watchdog are off). Only that one is in effect; the other stays stored. `server` with no pin is refused rather than connecting to a server of the locations; a move to another account that drops the pin sets it back to `locations`. Named and valued like `entry_mode`, its counterpart. Without the option a configuration means what it did before it: a pin is `server`, anything else `locations` |
| `fixed_server` | — | Pin one server by its name (Proton `NL#85`, NordVPN and Mullvad: the hostname; AirVPN: the server's name, `Achernar`; WireGuard: `<name>.<n>`, the import's name and the peer's number, `home.1`). Not offered for AdGuard VPN, whose locations have no single server. In effect when `exit_mode` is `server`, and then disables rotation and the watchdog |
| `rotation_enabled` | `0` | Automatic rotation |
| `rotation_mode` | `interval` | `interval` or `time` |
| `rotation_interval` | `360` | Minutes between rotations, 5 to 44640 |
| `rotation_time` | `04:30` | Time of day for `time` mode, router local time |
| `watchdog` | `0` | Reconnect automatically when the tunnel stays connecting, degraded or disconnected for 60 s; the pause between failed attempts doubles from 2 to 15 minutes. For a WireGuard instance this is the handshake; for an AdGuard VPN instance burrow's probe through the tunnel, and its recovery moves to another of the chosen locations. Ignored while a server is pinned. An AdGuard VPN engine that stops or crashes is started again whatever this option says |
| `verify_timeout` | `8` | Seconds to wait for a WireGuard handshake before a server is given up, 2 to 30. An AdGuard VPN instance waits for its first probe through the tunnel instead, at least 10 s |
| `max_retries` | `10` | Candidate servers one rotation may try, 1 to 50 (a whole rotation is bounded to 300 s regardless) |
| `auto_routing` | `0` | Create the firewall zone and route all LAN traffic through the tunnel. An instance added with **Add instance** starts with it off; the page's routing choice sets it. Ignored, and nothing touched, when manual routing is detected. Not available for AdGuard VPN: such an instance carries only its `source_network`s |
| `source_network` (list) | — | Steer only these networks (logical network names from `/etc/config/network`) through the instance, into its `routing_table`. Used only with `auto_routing` off; `auto_routing` wins when both are set |
| `killswitch` | `0` | Block the routed networks from the WAN while the tunnel is down. Always on for an AdGuard VPN instance, whatever is stored; a move to or from AdGuard VPN stores `1` |
| `ipv6_mode` | `block` | `block` (prohibit IPv6), `auto` (through the tunnel on servers that forward it, prohibited on the others) or `off` (leave IPv6 alone). `auto` rides on the per-network rules of steered routing, so it acts as `block` under `auto_routing`, with no `source_network` or with no `routing_table`; what a provider offers depends on its servers ([Traffic routing](routing.md)). Always `block` for an AdGuard VPN instance, whatever is stored; a move to or from AdGuard VPN stores `block` |
| `require_ipv6` | `0` | Only consider servers that forward IPv6, for the connect, the rotation and the watchdog alike. Applies only with `ipv6_mode` `auto`, a hop mode that can carry IPv6 and steered routing; elsewhere the stored value is kept but inert. When the selected locations hold no such server the instance does not connect |
| `vpn_dns` | `off` | Resolver while the tunnel is up: `off` (the system resolver) or a variant the provider declares. Proton: `standard`. NordVPN: `standard`, `threat`. Mullvad: `standard`, `block_ads`, `block_trackers`, `block_malware`, `block_ads_trackers`, `block_ads_trackers_malware`, `block_adult`, `block_gambling`, `block_social`, `block_all`. AirVPN: `standard`, the resolvers in the configuration of the instance's device, or `fixed`, `10.4.0.1` and `fde6:7a:7d20:4::1`. WireGuard: `config`, the resolvers of the imported file. AdGuard VPN: `adguard` (AdGuard DNS, blocking ads and trackers) or `adguard_unfiltered` (AdGuard DNS without filtering), reached through the tunnel. The page lists them with their addresses; a variant the provider does not know is treated as `off` on WireGuard and refused on AdGuard VPN, whose tunnel then does not start. On an AdGuard VPN instance `off` means what it means on WireGuard: burrow does not touch the DNS of its networks. With a variant, their DNS goes to the provider's resolver through the tunnel unless a DNS redirect of your own (an fw4 redirect, target DNAT, of UDP port 53 from the network's zone to your resolver: dnsmasq, AdGuard Home, Pi-hole) takes it first; yours wins, and the status names the path each network's DNS takes. With a variant, names only the router knows (its hosts, leases, local domains) resolve only through such a redirect to a local resolver |

A value outside its range or not of its kind falls back to the default; the
interface name falls back to `pv_<name>` when it is not a valid interface
name.

## Shared options

Read from the `config globals 'globals'` section and from nowhere else; an
instance section that still carries one of them is not read for it. Shared by
every instance of every provider.

| Option | Default | Meaning |
|---|---|---|
| `cache_dir` | `/tmp/burrow` | Directory of the server lists: one file per provider (`burrow_servers_<id>.json`), shared by its accounts, or per account for a provider whose list is the account's own (`burrow_servers_acct_<account>.json`, WireGuard). Only a regular file of root's with one link is read there, and the directory must be writable by root: on a read-only mount a list reads as no list. A path with a `..` component is refused. A directory that resolves to the package's own private directory (`/tmp/burrow`, through a symlink to it or to a parent) is treated as that directory. A directory set here keeps its lists across the daemon's start-up cleanup, which removes the lists an earlier version left in `/tmp` only while this option is empty |
| `cache_refresh_interval` | `21600` | Seconds between background refreshes, 60 to 604800, counted from when the list was last fetched. The daemon restarts on every config change; on a start it refreshes only a list that is missing, unreadable or older than this, and leaves a younger one alone until the interval has passed |
| `config_version` | stamped | Internal: the schema version burrow's own migrations key on. Do not edit |

## Upgrading from a version with a built-in `main`

Earlier versions shipped an instance `main` and kept the schema stamp and,
without a `globals` section, the shared options on it. The upgrade moves
`config_version`, `cache_dir` and `cache_refresh_interval` from `main` to
`globals` (a value `globals` already has wins) and then:

- deletes `main` when it is still the placeholder a fresh install got: no
  account, no unfinished change of account, not enabled, and nothing of its
  own outside its section — no WireGuard interface or peer, no routing or
  firewall object stamped for its interface, no routing table registered for
  it, no key registration;
- otherwise keeps it as an ordinary instance named `main`, which you can
  delete like any other. A kept `main` keeps the interface it had (`burrow`
  when its section named none): its key and the objects stamped for it carry
  that name.

## Provider options

A provider package declares its own options; in UCI they are written as
`<provider>_<option>`. Those with the scope `account` are the account's, on
its section, shown in the detail of its row on the **Providers** tab and
saved there on their own; those with the scope `instance` are in the
instance's form, saved with it. The core checks each value
against the declaration (type, range, pattern) and falls back to the declared
default, with a log line, when it does not fit.

| Option | Scope | Default | Meaning |
|---|---|---|---|
| `proton_app_version` | account | empty | The client version burrow sends Proton as `x-pm-appversion`. Empty means the version built into the package. Must look like `linux-vpn-gui@6.2.0` (the official Linux client's string: type `gui` and the version of its API library, `python-proton-vpn-api-core`, not of the GTK app). Takes effect at once. Change it only when Proton refuses sign-ins with Code 5003, "this version of the app is no longer supported", and no package update is available yet; **Fetch versions** in the Proton row's detail lists what the official client has released, and nothing changes until you pick one and save |
| `adguard_protocol` | instance | `http2` | How the tunnel reaches the server: `http2` or `http3` (QUIC, can be faster on a lossy line; some networks block it) |
| `adguard_post_quantum` | instance | `1` | Post-quantum key exchange on the tunnel's connection |
| `adguard_tls_profile` | instance | `chrome` | Which client the TLS handshake of the tunnel's connection looks like: `chrome`, `firefox`, `safari` or `okhttp` (Android apps). Try another one if a network slows down or drops the default; the server's name stays visible either way. Needs `trusttunnel-client` 1.3.0 or newer; an older client ignores it |
| `adguard_app_version` | account | `2.12.0.3` | The client version burrow sends AdGuard when it fetches the account's credentials; one to 32 digits and dots |
| `mullvad_port` | instance | `51820` | The port of a standard (single-hop) connection: 51820 or one of 53, 123, 4000–33433, 33565–51820, 52001–60000. No effect over TCP, which goes to port 443 |
| `airvpn_device` | instance | empty | The id of the account's device the instance uses, 1 to 64 letters, digits, `_` and `-`, as the device list has it; the page writes it when you choose or create a device. A first registration uses it. A registered instance keeps the device it was registered with until its registration is cleared (**Change device** on the page, or `clear_credentials`), so a new value takes effect at the first `apply` after that. An instance not registered yet that has none does not connect, and says to choose a device |
| `airvpn_device_made` | instance | empty | Written by the page: the id of a device created from this instance's form. While it is the device the instance is registered with, the delete and move dialogs offer to remove that device from the account with the box ticked. Choosing another device clears this option; nothing is removed from the account |
| `airvpn_entry` | instance | `1` | Which entry address of the server the tunnel connects to: `1` or `3`. Entry 3 is another address of the same server, for networks that block the first |
| `airvpn_port` | instance | `1637` | The UDP port of the tunnel: `1637`, `47107` or `51820`. burrow allows `51820` with entry 3 only and refuses it with entry 1 (AirVPN's published ports; entry 3 and port 51820 not yet tried on a live tunnel) |

## What lives elsewhere

Written by burrow, not by you. An instance's interface has one of two shapes,
by the kind of tunnel its provider runs.

A WireGuard instance (Proton VPN, NordVPN, Mullvad, AirVPN, imported files):

- On the instance's interface in `/etc/config/network`: `proto 'wireguard'`,
  `vpn_type 'burrow'`, `private_key`, `addresses`, `ip4table`/`ip6table`,
  `mtu`, `dns`, and the stamps `burrow_gateway` (the server id),
  `burrow_wan_mtu` (the WAN MTU the automatic `mtu` was last made from),
  `burrow_country_code`, `burrow_city_code`, `burrow_ipv6`,
  `burrow_ipv6_unmet`, `burrow_entry_pin_unmet` (why the pinned entry server
  cannot be used), `burrow_last_applied`, `burrow_registration`,
  `burrow_managed_routing`, `burrow_managed_dns`; and the tunnel's own path:
  `tunlink` with `burrow_tunlink` recording that burrow wrote it
  ([Traffic routing](routing.md#the-tunnels-own-path)). A `nohostroute '1'`
  you set opts the interface out of that pinning; burrow sets it itself only
  for a transport other than UDP (below). A `tunlink` without the
  matching `burrow_tunlink` is treated as yours and never changed, but not
  used when it names a tunnel or an interface that does not reach the server.
- The peer, one `wireguard_<interface>` section per instance: `public_key`,
  `endpoint_host`, `endpoint_port`, `allowed_ips`, `persistent_keepalive`,
  `preshared_key` (an imported WireGuard peer that carries one; on an AirVPN
  instance always, its device's),
  `route_allowed_ips`; for a multihop entry, the stamps `burrow_entry` (the
  entry server), `burrow_entry_country`, `burrow_entry_city`,
  `burrow_entry_basis` (`near`, `chosen`, `anywhere` or `pinned`: how it was picked) and
  `burrow_entry_zone` (the router's time zone it was picked by, absent when
  that zone named no place). A rollback restores them with the peer and with
  the interface's `mtu`, `burrow_country_code` and `burrow_city_code`.
- Over a transport other than UDP: the peer's endpoint is `127.0.0.1` and the
  relay's port, with `persistent_keepalive` 25 where none was set, where it was
  `0` and where it was not a number from 1 to 65535 (a positive value stays),
  and the stamps `burrow_transport`, `burrow_relay_mode`, `burrow_server_host` and
  `burrow_server_port` (the real server). The interface gets
  `burrow_relay_port`; `auto '0'` (recorded in `burrow_hold`), because burrow
  starts it itself once the relay runs; and `nohostroute '1'`, so that netifd
  makes no host route for the loopback. A `nohostroute` that burrow set carries
  `burrow_nohostroute`, keeps your previous value in
  `burrow_nohostroute_was` and is put back when the transport goes; one you had
  set to `1` yourself is left as it is.

An AdGuard VPN instance:

- The interface, `proto none` on the instance's TUN device (`device`, the
  same name), marked `burrow_tunnel 'process'`, with `vpn_type 'burrow'`,
  the address burrow gave the instance, its `ip4table`, IPv6 off
  (`ipv6 '0'`) and burrow's stamps of the server. netifd puts nothing on the
  device: burrow makes the TUN and puts the address, the rule to the
  instance's table and the default route in it itself. The address is a
  `/32` of its own from `172.16.219.0/24` (`.2` to `.254`): the lowest one that no other instance has and that no address,
  connected network or route of the router covers; with none left the
  connect is refused. It carries no key and no `dns`: with a VPN DNS
  variant, the steered networks' DNS is redirected by burrow's firewall
  table; with `off`, it is not touched.
- One `burrowtun_<interface>` section, the counterpart of the WireGuard peer:
  the endpoint (the city's gateway) and the stamps of the location. The
  account's credentials are never written here.
- The guards, as netifd rules and routes stamped for the interface: the
  steering rule, a `prohibit` rule for IPv4 and one for IPv6 behind it, and a
  blackhole route at the bottom of the instance's table, for IPv4 and IPv6.
- burrow's own firewall table `inet burrow` is not in `/etc/config/firewall`:
  `burrow-publish` renders it from this configuration and loads it.

For both:
- In `/etc/config/firewall` and `/etc/config/dhcp`: the zone, forwardings and
  rules of managed routing, and the `dhcp` options of IPv6 `auto`, each
  stamped `burrow_managed '1'` with a `burrow_role` and the `burrow_iface` it
  belongs to. Only stamped objects are ever changed or removed; for the `dhcp`
  options the previous values are recorded beside the stamp and put back.
