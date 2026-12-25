# Traffic routing

**English** · [Русский](routing.ru.md) · [Deutsch](routing.de.md) · [← README](../README.md)

Every instance decides for itself how the traffic of the router's networks
reaches its tunnel. There are three managed schemes and one hands-off one, and
burrow finds out which one applies before it touches anything:

- **Automatic** — `auto_routing` on: a firewall zone for the interface and
  all LAN traffic through the tunnel.
- **Steered** — only the networks named in `source_network` go through the
  tunnel, by policy rules into the instance's routing table.
- **Manual** — routes or rules of your own reference the interface (or live in
  its table while it steers nothing): burrow leaves routing and the firewall
  alone and the Traffic routing panel is informational. A routing table on its
  own is *not* manual; name one and tick steered networks to use it, or add
  your own rules.
- **None** — neither: the tunnel comes up and nothing is routed into it.

An AdGuard VPN instance runs only steered, with guards of its own; see
[AdGuard VPN: the process tunnel](#adguard-vpn-the-process-tunnel).

![Traffic routing](screenshots/routing.png)

Everything the managed schemes create carries a stamp: `burrow_managed '1'`,
a `burrow_role` and the `burrow_iface` it belongs to. Only stamped objects are
ever changed or removed, so a zone, forwarding, route or rule you made yourself
is never touched, and turning a toggle off removes exactly what the toggle
created. An instance that is **disabled** releases every managed object it put
on its networks; the next connect creates them again.

## Automatic routing

With **Route all LAN traffic through the VPN** the backend creates a masquerading
firewall zone for the instance's interface (`masq`, `mtu_fix`, NAT6), a
forwarding from the LAN zone into it, and lets netifd install the default
route through the tunnel (`route_allowed_ips` on the peer, from the peer's
`0.0.0.0/0` and `::/0`). netifd removes the tunnel's route when the interface
goes down and installs it again when it comes up. If the WAN's IPv4 default
route has the same metric (0 for both unless you set one), the tunnel's takes
its place in the main table, and netifd does not put it back by itself when the
tunnel goes down: over UDP it returns with the next reconnect of the WAN, over
another [transport](usage.md#transport-wireguard-over-tcp-or-tls) burrow puts it
back once the router has no default route left. A metric on the WAN interface
keeps both.

Two optional rules, both REJECT from the LAN zone to the WAN zone, evaluated
before any forwarding:

- **Kill switch** (`killswitch`) — LAN clients get no internet while the
  tunnel is down, instead of quietly leaving through your provider.
- **IPv6 leak block** — the same, for IPv6 only (`family ipv6`), unless
  `ipv6_mode` is `off`. WireGuard carries IPv6 into the tunnel only where the
  provider's servers forward it (below); on the others a direct IPv6 path
  around the tunnel would reveal your address as plainly as no VPN at all.

### Only the tunnel's own address leaves it

NAT is decided once, by the first packet of a flow. A flow that was there
before the tunnel keeps what it had: behind DS-Lite no NAT at all, with a fixed
source NAT the WAN's address. When the default route moves into the tunnel, such
a flow would carry on inside it with that address. A server may take the
address of the first packet it sees for the client's, and then no answer reaches
the tunnel any more.

So for every WireGuard tunnel in a masquerading firewall zone burrow loads a
table of its own (`nft list table inet burrow_source`) before the interface
comes up, at boot before the network starts, and the service checks every 30
seconds that it is there. If it cannot be loaded, or what it needs cannot be
read, the log says so, the tunnels come up without it as they did before, and
the service tries again. What would leave the tunnel with another address than
the interface's is dropped and counted (`refused`). The connection tracking
entries with the far address of such a flow are then removed, so that the flow
begins anew through the tunnel: a UDP flow goes on, while a program with a TCP
connection may need to reconnect.

The kernel removes entries by address, so every other flow with that far address
loses its entry too. In our tests a connection opened from the LAN went on with
its next packet. One that had come in through a port forward went on when the
far side sent next, and broke when the device in the LAN did.

When this version is installed while a tunnel is up, flows that are already
offloaded into the tunnel (flow offloading) are not checked by these rules. They
end with the tunnel's next reconnect or rotation.

An older version of burrow does not know the table. After a downgrade it stays
until the router restarts, or until you remove it with `nft delete table inet
burrow_source`.

A tunnel that you route yourself is left alone: a zone without `masq` (for IPv6
without `masq6`), with `masq_src` or `masq_dest`, or with a `nat` section or a
`redirect` that gives some of its traffic another source address (`ACCEPT` or
`SNAT`). That goes for each family by itself. A `nat` section without `family`
and without addresses is for IPv4; if its zone has a `family`, burrow takes it
to be for both. What burrow does not understand, such as a pattern in `device`,
it takes to apply, and guards nothing the section may cover. Through a tunnel of
your own WireGuard configuration, connections that the far side opens to an
address in your LAN are answered from that address. burrow does not see NAT
rules written outside `/etc/config/firewall`: with those, describe the exception
in a `nat` section as well.

**DNS** (`vpn_dns`) writes the chosen resolver set on the interface while the
routing is managed, so the clients of the tunnel resolve through it. `off`
keeps the system resolver.

On a steered WireGuard network with a `vpn_dns` variant and a known resolver,
burrow redirects new UDP and TCP DNS flows (port 53), whether addressed to the
router or anywhere else, to the instance's first provider resolver. This is a
per-network rule matched on the network's ingress device, not on its whole
firewall zone. The destination changes in prerouting, before the routing
decision, so the network's existing policy rule then carries the query into the
tunnel. A DNS redirect or other DNAT of yours that runs first wins, including
one that sends the query to the router. An older router-bound DNS connection
that was not already handled by your DNAT is refused at input instead of
continuing to dnsmasq. With `vpn_dns` `off`, no known resolver, or no active
steering, burrow installs no such redirect.

The rule uses netifd's actual runtime L3 device while the network is up and the
configured device as a fallback while it is down. Interface events and the
periodic reconciliation refresh this binding, so a moved network does not keep
matching its old device.

IPv6 DNS follows the same redirect when the variant has an IPv6 resolver and
`ipv6_mode auto` is active on a server that forwards IPv6. Apply and rotation
make this choice after the final server's capability is known. Otherwise DNS sent
from a steered network to the router's own IPv6 addresses is rejected, so the
client can fall back to IPv4 immediately; DNS to other IPv6 addresses still
follows the ordinary IPv6 policy. Even with an IPv6-capable tunnel, a query to
the router's link-local address is rejected rather than redirected: its
link-local source cannot be routed to the remote resolver. Local names known
only to the router do not resolve through a redirected query. For IPv4, if the tunnel is down, an enabled
kill switch's existing `prohibit` makes these queries fail closed. Without the
kill switch, the redirected resolver is reached through the main table in clear,
just like the network's other IPv4 traffic while its tunnel is down.

The redirect is stamped with its owning instance and disappears when that
instance is disabled or removed, steering or the DNS variant is switched off,
or a network leaves `source_network`; package removal takes it too. An existing
instance gets it on its next apply after an upgrade, with no new option or UCI
migration. AdGuard VPN networks use their own guards, described below.

A forwarding that already exists from the LAN zone, unstamped, is left as it
is and not duplicated.

## Steered networks

Instead of routing everything, tick networks under **Steered networks**
(`list source_network`, logical network names from `/etc/config/network`;
`auto_routing` is then off). Only their traffic is policy-routed, into the
instance's `routing_table`; the router's own traffic and the other networks are
untouched. For each steered network burrow maintains:

| Rule | Priority | Purpose |
|---|---|---|
| `rule in <net> lookup <table>` | 20000 | sends the network's IPv4 into the tunnel's table |
| `rule in <net> prohibit` | 21000 | the kill switch: only with `killswitch` on |
| `rule6 in <net> lookup <table>` | 20000 | IPv6, only with `ipv6_mode` `auto` on a server that forwards it |
| `rule6 in <net> prohibit` | 21000 | the IPv6 guard, unless `ipv6_mode` is `off` |

A prohibit sits below the lookup and above the main table, so it only fires
when the tunnel's table cannot serve the traffic: a down tunnel, a server
without IPv6. That ordering is the leak guard, and it stays in place for as
long as the instance is enabled.

The steered table's default swallows local destinations too, so burrow mirrors
every local IPv4 subnet into it (interface subnets, static routes and the
allowed-IPs of your own WireGuard links, the burrow instances' own addresses
excluded), stamped `steer_local`. Your own routes for a subnet always win. The
instance gets the same firewall zone as in automatic mode, with forwardings
from the zones of the steered networks; a network in no zone is named in the
log and gets no forwarding.

The routing table is registered in `/etc/iproute2/rt_tables` with a stamped
line when it is not there yet; the stamped line goes again when steering ends,
a line of your own never does.

## IPv6

Whether IPv6 can go through the tunnel at all is the provider's to say, and
burrow takes it from the provider's declaration rather than from a name:

- **per server** (Proton VPN): only some servers forward it, and the provider
  marks them (Proton: bit 16 of the logical server's `Features` bitmask).
- **none** (NordVPN): the tunnels carry IPv4 only. The page offers `block`
  and `off`; the peer still routes `::/0` into the tunnel, so IPv6 cannot
  leak around it.
- **all** (Mullvad, AirVPN): every server forwards it, in every hop mode.
  For AirVPN this is what the provider declares and burrow acts on; IPv6
  through the tunnel was confirmed on the two servers tried so far.

Measured on a per-server fleet, on 12 servers across 11 countries, by probing
`2606:4700:4700::1111` through the tunnel: all six that forward it answered in
0.02–1.07 s, all six that do not timed out at 8–12 s every single time while
the WireGuard transmit counter kept climbing. On such a server the packets
leave and nothing comes back, which is not "IPv6 off", it is a black hole, and
a black hole is worse than a block: clients wait out Happy Eyeballs on every
connection and anything that is not a browser simply hangs.

So the three modes are:

- `block` (default) — a `prohibit` rule stops IPv6 on the routed networks: a
  firewall REJECT in automatic mode, the per-network `rule6` above in steered
  mode.
- `auto` — on a server that forwards IPv6, IPv6 goes through the tunnel; on
  one that does not, the same `prohibit` as in `block`. `auto` applies to
  steered routing only: with `auto_routing` there are no per-network rules to
  hang a lookup on, so it behaves as `block` there, and the page says so.

  Disabling the instance is the one thing that takes the guard down, and it
  has to: **Disable** also hands the steered networks their normal addressing
  back, so the clients are holding an ISP address again. A prohibit left
  standing after that guards nothing and breaks everything: it refuses every
  IPv6 packet from those networks, and being netifd config it survives a
  reboot. `off` is how you ask for no guard while the instance keeps running.
- `off` — burrow does not touch IPv6 at all.

The tunnel's own address is a single one (`/128`) on the providers that share
one address among all clients, so there is no prefix to delegate: under `auto`
the steered networks are addressed from the router's own ULA (`ip6assign 64`,
`ip6class local`, `delegate 0`, and a sub-prefix hint per network so two
steered networks never claim the same `/64`) and NAT6'd behind the instance's
zone. The client then sees a ULA and no ISP address at all, which is what keeps
Happy Eyeballs from preferring the WAN. Allocating a prefix is not the same as
announcing one: on a network where IPv6 was never used, `ra 'disabled'`, which
is what the old blocking policy encouraged, the client would end up with no
address at all. So `auto` also switches the router advertisement on for those
networks (`ra 'server'`, `ra_slaac 1`) and sets `ra_default 1`, without which
odhcpd advertises a router lifetime of zero on a ULA-only interface and the
client gets an address it cannot route with. The device itself gets `ipv6 '1'`
where it was off, or the kernel accepts no address on the bridge at all.

It also clears two things a network that used to sit behind an ISP relay
carries: `ra_flags` (the *managed* and *other configuration* flags) and `ndp`.
The M flag tells a client to ask DHCPv6 for an address the advertisement it
arrived in already carries: pure delay on the switch, and a wait for nothing on
a client with no DHCPv6 at all. `ndp 'relay'` proxies neighbour discovery toward
the uplink, which keeps the path to the ISP router alive for exactly the
clients being moved off it. DHCPv6 itself is left alone in both directions:
`auto` does not switch on a server you disabled, and does not switch off one
you enabled.

Changing the addressing is not the same as the clients using it. odhcpd's
unsolicited advertisements are minutes apart, so a client that missed the one
carrying the switch kept its ISP address until the next. Claiming or releasing
a network therefore waits for netifd to report the new addressing and then asks
odhcpd to advertise again, which makes it send the initial burst RFC 4861
prescribes. For five minutes afterwards the status card says the clients are
still moving over, so "IPv6 is active" is not read as "every device is already
using it".

It also opens neighbour discovery for the steered networks: router
solicitation and neighbour solicitation/advertisement, IPv6 only, bound to
that network's own device so nothing else sharing its firewall zone is covered.
A guest-style zone rejects what it does not name, and nothing names neighbour
discovery, so without that the router cannot resolve a client's address and
every reply coming back through the tunnel is dropped on the last hop. Both the
network and the `dhcp` settings belong to you, so the previous values are
recorded and put back when `auto` is switched off.

Which networks this applies to is decided before anything is written, and the
three parts (addressing, announcement, opening) are granted or refused
together: a client handed a ULA and told this router is its default gateway,
on a network whose neighbour discovery was then refused, has an address it
cannot use and no way to tell. A network qualifies when it is one the router
serves clients on: a protocol it does not dial out with, no default route of
its own, a firewall zone to attach the rule to, and a single device to bind it
to (asked of the device, not the network: an alias or a second subnet on the
same bridge can carry a gateway of its own). A network that does not qualify is
left exactly as you had it, and the log names the network and the reason.

**`require_ipv6`** turns `auto` around: instead of landing on whatever server
the selection gives you and routing or prohibiting IPv6 to match, only servers
that forward IPv6 are considered at all, for the initial connect, for every
rotation and for the watchdog's recovery alike, not merely in the list the page
shows. When the selected locations hold no such server, the instance does not
connect and says so; it never falls back to a server without IPv6. A pinned
`fixed_server` without it is refused on the same grounds: pinning already
disables rotation, so being left on it would be permanent. If you turn the
requirement on while connected to a server without it and nothing eligible can
be reached, the tunnel is taken down rather than left running; a tunnel that
already satisfies it is left alone. IPv6 cannot escape either way: the
prohibit rule stays installed whether the tunnel is up or down, as long as the
instance is enabled. IPv4 from the steered networks falls back to your provider
while the tunnel is down, exactly as after any other connection failure; turn
the kill switch on if you would rather those networks lose access.

Both halves are said where you will see them: the status card reports the
requirement and, when the kill switch is off, that the steered networks are
now leaving through your provider, with the advice to turn the kill switch on.
It also says which way the requirement went unmet, because the remedies
differ: no server in these locations forwards IPv6 (add a location that has
them), the IPv6 servers here could not be reached (reconnect rather than
changing anything), or the pinned server does not forward it (pick another).

The option applies only where `auto` can deliver IPv6: with `ipv6_mode` `auto`,
a hop mode that can carry IPv6 (the provider says so per mode; Secure Core and
Tor cannot), and steered routing. The page disables it elsewhere with the
reason shown, and a hand-written configuration that meets none of the
conditions keeps its whole fleet rather than being refused over an option that
changes nothing. The stored value survives a trip through the other modes.

## AdGuard VPN: the process tunnel

An AdGuard VPN instance carries the networks ticked under **Steered
networks**, and nothing else: there is no automatic routing of the whole LAN.
Its traffic leaves through a userspace engine rather than the kernel, and an
engine can stop, restart or reconnect at any moment, so burrow does not rely
on it to keep those networks in. Each steered network is held by guards that
are in place before the engine starts and stay while it is down:

- **Admission.** A network is taken only if it is on the LAN side, has one
  device of its own, and that device is not part of any uplink: not the WAN's
  bridge or VLAN parent, not a Wi-Fi station, not shared with another
  network. A network that fails is refused with the reason and left as it is;
  the instance's status names it.
- **Routing.** The steering rule sends the network into the instance's table
  (priority 20000), a `prohibit` rule right behind it (21000) catches whatever
  that table does not route, for IPv4 and IPv6, and a blackhole route at the
  bottom of the table keeps it from falling through to `main`. This is the
  kill switch, and it cannot be turned off.
- **Forwarding.** burrow's firewall table `inet burrow` lets a guarded network
  forward into its tunnel and back, and to and from the router's own
  LAN-side networks (IPv4): the networks of the interfaces in your LAN-side
  firewall zones (a WireGuard server's own network among them, not what its
  peers route), and other networks in private address space (10/8,
  172.16/12, 192.168/16) reached through the router, none wider than /8. An
  uplink's own directly connected link on an Ethernet WAN counts only when it
  is private, such as a modem's management network on the WAN port; a
  provider's public or shared (100.64/10) access segment does not. A route
  of the internet's address space through some other device (a second VPN
  client, a split tunnel) never makes it local. The instance's table routes
  exactly these networks around the tunnel and follows them when one comes
  or goes. There your firewall decides, as for any LAN. Nothing else that would leave
  through an uplink (Ethernet, a DS-Lite or PPPoE tunnel) or into
  another of burrow's tunnels is let through, whatever its address: it is
  rejected on the way out (the client fails at once) and dropped on the way
  back. Only a source address of the network the packet came from is
  answered; any other is dropped, since the answer quotes the refused
  packet and would be routed elsewhere. The router's own packets addressed
  into a protected network (such an answer, a DNS refusal, a ping's reply)
  leave only through that network's device: if a routing rule of yours (by
  TOS, by protocol, by a reflected mark) would send them out elsewhere,
  they are dropped there. A destination counts as local only on the device
  it is local on.
- **DNS.** With a DNS variant (`vpn_dns`), new DNS queries from the network,
  to the router or to any other address on port 53, are redirected to that
  AdGuard resolver through the tunnel. A DNS redirect of your own (an fw4
  redirect, target DNAT, of UDP port 53 from the network's zone to your
  resolver: dnsmasq, AdGuard Home, Pi-hole) comes first and wins, over UDP
  and TCP, also for a query that already asks the address your redirect
  sends it to (the router's own, as DHCP hands it out): burrow's redirect is
  the fallback for what yours does not take. What yours takes
  goes wherever that resolver sends it: a public resolver is reached through
  the tunnel, while a local one (the router's dnsmasq, say) forwards what it
  does not know itself through its own upstream, not necessarily the
  tunnel. Queries that reach the router without a redirect of
  yours are rejected, so a client retries and its next query is redirected.
  While the resolver is unknown, DNS from the network is refused rather than
  sent to the router. With a variant and no redirect of yours the router's
  local names (`*.lan`) do not resolve for these networks. With `vpn_dns` `off` burrow
  does not touch the network's DNS, as on WireGuard, whether the instance is
  connected or stopped. The status names the path each network's DNS takes,
  read from the firewall's rules as they are loaded: the provider's resolver
  through the tunnel, your rule (or the first of them) and where it sends it,
  refused, or untouched. Encrypted DNS (DoH, DoT) is
  ordinary traffic and goes through the tunnel.
- **IPv6** is prohibited for the network; the engine carries IPv4 only.
- **The engine itself** runs as the user `burrowtun`; `inet burrow` lets that
  user's packets out only to its server, through the uplink it was started on
  (with DS-Lite or MAP-E, also the encapsulation to the tunnel's border
  router). If the uplink changes, the engine is restarted on the new one.

The guards are loaded and confirmed before the engine is allowed to start; at boot they are in the kernel before the
network comes up. With flow offloading on, the first activation of a network
waits for flows offloaded earlier that leave the local networks to be gone (see
[How it works](architecture.md#two-kinds-of-tunnel)). They stay until the
instance is disabled or deleted: then the network is back on normal routing.

So if the engine does not run, for whatever reason (being set up, stopped,
crashed, signed out, the uplink not supported), the networks the instance
holds have no internet at all, and the status card says why. They never go
out through the WAN unprotected. A signed-out instance, or one whose
credentials were cleared (`clear_credentials`), stays enabled and keeps them
so: it connects again once the account is signed in, or at the next
`apply`. A steered network that admission refused is not held: it stays on
its normal route, through your ISP, until the reason is removed.

The router's own traffic, the control traffic burrow exchanges with AdGuard
(sign-in, locations, credentials) included, and its DNS lookups go through the
WAN as before.

## The tunnel's own path

The tunnel's own packets (WireGuard's, or the AdGuard VPN engine's connection
to its server) have to reach the server through your real uplink. Unless the interface has `nohostroute '1'`, netifd installs a host
route to the server (the endpoint), and left to itself it takes that route from
whatever covers the endpoint, including the `0.0.0.0/0` another instance's
tunnel carries in its routing table. During a WAN outage that is the only route
left, so one tunnel ended up riding inside another, and stayed there after the
WAN came back.

So before every connect, rotation, rollback or recovery burrow works out which
interface netifd would choose if there were no tunnels (the most specific route
covering the endpoint, among interfaces whose device is a provider attachment
by the kernel's own account: Ethernet, VLAN, bridge, PPP, DS-Lite/MAP, an LTE
modem; not WireGuard, tun/tap, GRE, VXLAN or anything built on them) and writes
it to the network interface as `tunlink`, with `burrow_tunlink` recording that
burrow wrote it. From then on netifd resolves the endpoint through that uplink
and nothing else: the tunnel goes down with it and comes back with it, on every
path, a reboot or a hand-run `ifup` included.

Over a transport other than UDP ([Usage](usage.md#transport-wireguard-over-tcp-or-tls))
the peer points at the relay on the router itself, and netifd's host route
would be for the loopback. There burrow sets `nohostroute '1'` itself, and
restores your value when the transport goes. It does netifd's part instead: it
writes `tunlink` as above, binds the relay's connection to that uplink's
device, adds the host route to the server itself and watches the uplink. A
`nohostroute '1'` that you set keeps its meaning: you route the server, so
burrow adds no route and requires no uplink. With automatic routing, and the
tunnel's default route on the same metric as your WAN's, you then need a host
route to the server of your own, or nothing connects.

A host route that cannot be made does not take the tunnel down: burrow tries it
again. A relay that cannot be stopped, after **Disable** too, may still be
running, and burrow goes on trying. The status card and `logread -e burrow` say
both ([Usage](usage.md#when-the-relay-does-not-run)).

When no uplink covers the endpoint, the instance waits instead of connecting:
no `ifup`, no server rotation, no retries counted against the watchdog. If it
was never pinned, `tunlink` is set to `burrow-no-uplink`, a name no interface
can have, so netifd cannot start it unpinned either. The status
(`uplink_wait`) and the log say why, once. When something other than a tunnel
was turned away, an uplink on a device kind burrow does not recognise for
instance, the log names it and says that `nohostroute '1'` on the interface is
the way out if you route the endpoint yourself. It comes back by itself as
soon as an uplink covers the endpoint again, possibly another one than before,
on the next interface event (an `/etc/hotplug.d/iface` hook) or within 30
seconds (the service tick).

A `tunlink` you set yourself is never changed, but it is held to the same rule:
if it names a tunnel (any WireGuard or TUN interface, burrow's or not), or an
interface that is down or does not cover the endpoint, the instance is not
brought up through it, and the log says why once. If you really route the
endpoint by other means, set `nohostroute '1'` instead.

Every enabled instance, `nohostroute` and hand-set `tunlink` included, is also
checked while it is up: if the kernel routes its endpoint through a tunnel,
whoever put that route there, the log says `LEAK`, the tunnel is taken down,
and it comes back the same way once the route is sane again, after a pause that
doubles with every repeat (2 to 15 minutes). For a `nohostroute` instance
"sane" means anything that is not a tunnel: the default your failover script
puts into `main` is fine. Until then nothing starts it: not the watchdog, not
scheduled rotation, and not a connect or rotation you start by hand either;
those are refused with the reason ("held after a leak").

Every enabled instance also gets a netifd rule `to <endpoint> unreachable` at
priority 89999. It comes after `main` and `default`, so it only catches what
both of them miss: netifd gives every interface with a routing table a rule
`iif lo lookup <table>` at 90000 and above, and router traffic that misses
`main` would otherwise descend into the first tunnel table it meets. It does
nothing about a bad route that is already in `main`; that is what the check
above is for. A rule written to the configuration only counts once netifd has
loaded it, so every change is followed by a `network reload`, and one that
fails is retried on every service tick until it succeeds; with nothing pending
no reload is made. Until netifd has loaded what was committed, no tunnel is
brought up: the instance waits, saying the reload failed, and comes up by
itself once a retry succeeds.

What this does and does not guarantee:

- Through a pin, netifd cannot put the endpoint on a tunnel at all, and the
  tunnel's first packet cannot leave before the host route exists: the setup
  creates the WireGuard device down, and netifd brings it up only with the
  update that follows the endpoint dependency, after it has installed the host
  route. An AdGuard VPN engine is started only after its interface is up,
  and its packets can leave only through the uplink it is bound to.
- With no uplink, nothing is brought up.
- Not prevented, only detected: an instance netifd starts by itself before this
  version first pinned it, or a bad route someone puts into `main`. Those are
  taken down at the next interface event, or within one service tick (30 s) if
  that event is lost.
- IPv6 endpoints: whether an IPv6 address on an interface covers the endpoint
  is read from netifd's dump, which does not say whether the address is
  off-link; such an address is treated as on-link.

Removing the package takes everything it stamped back out of
`/etc/config/network` and `/etc/config/firewall`: the guards, the `tunlink`
values it wrote (the placeholder included), the interfaces and peers, the
steering rules and routes and the DNS override, and the AdGuard VPN guards
with the table `inet burrow`. A `tunlink` of yours stays,
and so does anything you made yourself. An upgrade keeps them all. If netifd
will not load the result, the removal fails (with the service stopped) so it
can be retried while the package is still there
([Installation](installation.md#upgrading-and-removing)).
