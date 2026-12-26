# Usage

**English** · [Русский](usage.ru.md) · [Deutsch](usage.de.md) · [← README](../README.md)

Open **VPN → burrow**. The page has two tabs, **Instances** and
**Providers**; the address names the open one (`#instances`, `#providers`),
and the browser remembers it.

**Providers** lists the provider accounts you added, one row each
([Proton VPN](#signing-in-to-proton-vpn), [NordVPN](#signing-in-to-nordvpn),
[Mullvad](#signing-in-to-mullvad), [AirVPN](#signing-in-to-airvpn),
[AdGuard VPN](#signing-in-to-adguard-vpn),
[WireGuard](#wireguard-configurations)):
the account's name with a light (and the service beside it when the name does
not say it), its state in a few words (*signed in, session until …*, *not
signed in*, *2 files imported*), how many instances use it, and its buttons.
A date in another year than the current one is shown with its year. The arrow before the name opens the account's detail: what the row cannot say
in a few words, the plan (paid time), the instances, **Rename** and
**Remove**, and the account's settings. Accounts that instances use come
first, then the ones ready to use, then the rest. One service can have
several accounts here (a work and a family Proton account, say); each signs
in, fetches its servers and keeps its settings on its own.

**+ Add account** under the rows asks for the provider and a name for the
account (the service's name is suggested, then *Proton VPN 2* and so on;
up to 32 characters, and no two accounts share one) and opens the sign-in
right away. For WireGuard it opens the new account's row on **Import**. Only
installed providers are offered; others are packages (`burrow-<name>`), and
one installed appears in the dialog after a reload. A router holds at most
eight accounts.

![Adding an account](screenshots/add-account.png)

![Two Proton accounts](screenshots/proton-accounts.png)

![The Providers tab](screenshots/providers.png)

**Instances** has, top to bottom:

- a warning line for each account that an instance uses and that needs you
  (not signed in, a code to enter, an expired session, a removal that did not
  finish), with a button to its row on Providers;
- the **status card** of the selected instance: what the tunnel is doing and
  the actions on it;
- the **VPN instances** table: one row per instance, **Add instance** beside
  it;
- the form of the selected instance: **Connection**, **Traffic routing**,
  **Automatic rotation** and **Advanced settings**.

**Save and reconnect** and **Discard changes** are at the bottom of
**Instances** and belong to the selected instance. An account's settings on
**Providers** (Proton's client version) have their own **Save settings of …**
and **Discard** in the account's detail, shown once something there is
changed: they save that account's settings only, check nothing of any
instance and reconnect nothing. A provider's options of one instance (the
Mullvad port, the AirVPN device) are in that instance's form, in a section
named after the provider.

The form is saved only by **Save and reconnect**: it writes the settings,
registers the instance's key with its provider if it has none yet, and
connects. The first connect waits until the tunnel really works (a WireGuard
handshake, or for AdGuard VPN a probe sent through the tunnel) and can take
tens of seconds. The page follows the apply and reports its outcome.

## Signing in

A fresh install ships with no instance and no account. Add the account on
**Providers** first, then the instance with **Add instance** on the Instances
tab, which offers the account, already chosen when it is the only one. Until
then the Instances tab says there is no instance yet and points to **Add
instance**. Then choose what the instance carries under **Traffic routing**:
tick **Route all LAN traffic through the VPN**, or the networks under
**Steered networks**. A new instance carries nothing until you do, so a
first setup cannot take the LAN off the internet by accident; until then the
status card and the form say that no traffic goes through it, connected or
not, and **Choose routing** on the card leads to those controls. An account
whose list or keys need a sign-in shows a **Sign in** button on its row on
Providers, and the Instances tab says when an instance needs it. When you add an instance on
an account that is not signed in yet, the page offers the sign-in right away.
Every instance of an account uses its session.

### Signing in to Proton VPN

![The sign-in dialog](screenshots/sign-in.png)

Press **Sign in** on the row of your Proton account. The dialog asks for your
Proton username and password; the password is turned into an SRP proof right
in the browser and never reaches the router. If the account has two-factor
authentication, a second step asks for the code from your authenticator; a
wrong code can be typed again without repeating the password step.

The server list downloads right after a successful sign-in. It is large
(Proton publishes tens of thousands of servers), so the first refresh takes a
few seconds; the page says **Downloading the server list of Proton VPN…**
until it is done.

The row shows the session and the date it runs to. Proton sessions are kept
alive by the daemon and renewed without asking; when the session does end, the
row asks you to sign in again. The **Client version** disclosure in the row's
detail names the Proton client version in force; leave it on **Built into the
package** unless Proton refuses sign-ins with Code 5003
([Configuration](configuration.md#provider-options)).

### Signing in to NordVPN

Create an access token in your Nord Account dashboard under *Manual
configuration* → **Generate new token** (a non-expiring one is fine), press
**Sign in** on the row of your NordVPN account and paste it: 64 hexadecimal
characters; surrounding whitespace from the paste, line breaks included, is
removed. The token is checked against NordVPN once and then kept in a file
only root can read, because every new instance and every key refresh needs
it. It never expires on a schedule; one that NordVPN stops accepting is
forgotten and the row asks again.

**Sign out** removes the token from this router only. It stays valid at
NordVPN until you revoke it in the dashboard.

### Signing in to Mullvad

Press **Sign in** on the row of your Mullvad account and enter the 16-digit
account number. It is exchanged for an access token and both are kept
root-only. The row's detail shows how much paid time the account has left
(**paid until …**) and lists the devices on the account: an account holds
five, every instance takes one, and deleting an instance removes its device.
**Check again** asks Mullvad for the current time; burrow does so every few
hours on its own.

### Signing in to AirVPN

Create an API key on the API page of the AirVPN Client Area; the sign-in
dialog links to it (**Open the API page of the AirVPN Client Area**). Press
**Sign in** on the row of your AirVPN account and paste the key into
**API key**: 16 to 128 letters or digits, with surrounding whitespace
removed. A key of another shape is refused in the browser, before anything
is sent. The router checks the key once by reading the account from AirVPN
and keeps it in a file only root can read; the field is emptied as soon as
the router has answered.

The row's detail shows the plan, until when it is paid and how many of the
account's five connections are in use (*Premium, until …, 1 of 5
connections in use*). burrow reads the account again every six hours. Once
the plan has expired the row says *the AirVPN plan has expired* and the
tunnels cannot connect; after you have renewed it, **Check again** asks
AirVPN at once. A key AirVPN no longer accepts is forgotten, and the row
asks you to sign in again. When AirVPN says requests come too fast, burrow
sends it nothing more for a while: for as many seconds as AirVPN's
`Retry-After` asks when that is a whole number from 1 to 3600, and for ten
minutes otherwise (no value, a larger number, or a date). A wait already
running is never shortened. The page says when to try again; it may show
AirVPN's own figure, which can differ from burrow's wait.

**Sign out** removes the API key from this router and stops the account's
tunnels. Nothing is asked of AirVPN: the key stays valid, and the devices
stay on your account.

### AirVPN devices

An AirVPN instance connects as one device of the account. AirVPN makes each
device's key and addresses; burrow uses the device you choose for an
instance, and only one instance at a time may use a device. **Devices on
the account**, in the detail of the account's row, lists them. It asks
AirVPN when you open it, and again with **Reload**. Each device is shown
with its name and what it is doing: *ready, not used by any instance on
this router*, *ready, used by instance …*, *AirVPN is creating it*, or
being removed (below). Two devices with the same name cannot be used until
one of them is renamed, and the list says so. burrow knows only the
instances of this router: a device that a phone or another router connects
with is listed as not used. Choose one that nothing else uses, or add one
for the router.

- **Add a device** creates a device on the account at once and names it
  `burrow-` and six hexadecimal digits (when AirVPN does not take the name,
  the page says to rename the device before an instance uses it). AirVPN
  takes a moment to make it ready; the list is read again every 10 seconds,
  for up to 3 minutes, until it is. The reads stop early when AirVPN limits
  requests, when a read fails, and when the page is out of sight;
  **Reload** looks again. The line beside the button counts the devices
  (*3 of 10 devices on the account.*). An account holds at most ten devices,
  AirVPN's maximum: once it has ten, **Add a device** is disabled.
- **Rename device** gives a device a name of 1 to 64 printable ASCII
  characters on one line, which no other device of the account has: Latin
  letters without accents, digits, spaces and the usual punctuation, not
  spaces alone. Cyrillic and other non-Latin letters are refused. A device that is still being created cannot be renamed.
  Names starting with `burrow-removing-` are kept for devices being removed.
- **Remove device** is offered for a ready device that no instance on this
  router uses, and asks first. burrow then gives the device a name that
  marks it as being removed, `burrow-removing-` and the start of its id,
  and once the list shows that name asks AirVPN to delete it. Removing a
  device cannot be undone: anything else that uses it, a phone or another
  router, stops connecting. While an instance is being applied the router
  refuses the removal (*an apply is running*); try again a moment later.

A device whose name marks it as being removed is never used by an instance.
As long as the deletion has not been sent (the marking was made but the
deletion was refused or never asked for), its row says *Removal not sent
yet* and offers **Restore** and **Remove device** again. **Restore** makes
the device usable again and gives it back its earlier name; when that name
cannot be used any more (another device has it now, or it was not kept),
the device gets a new `burrow-` name instead. Once the deletion has been
sent, and also when AirVPN's answer to it did not come back, the row reads
*AirVPN is removing it*, with no action; if it is still listed the next day, remove it
in the Client Area. What Restore relies on is kept on this router only, and
forgotten when the account signs out: a deletion asked for elsewhere, in the
Client Area or by burrow on another router, is not seen here.

burrow removes a device only when you ask. Deleting an instance, moving it to
another account, clearing its credentials or signing out leaves its device
on the AirVPN account, unless you tick the box the delete or move dialog
offers ([below](#the-device-of-an-airvpn-instance)).

### Signing in to AdGuard VPN

AdGuard VPN signs the router in with a code. **Sign in with AdGuard** asks
AdGuard for one; the dialog shows the code with **Open the AdGuard sign-in
page**, where you sign in with your AdGuard account and confirm the code.
Your AdGuard password is entered on AdGuard's page only and never reaches the
router. The code is valid for 30 minutes, counted down in the dialog; once it
has expired, **Get a new code** starts again.

You can close the dialog: the router finishes the sign-in by itself once the
code is confirmed, and the account's row says a sign-in is waiting, with
**Show code** to bring the code back and **Cancel sign-in**. Once the code is
confirmed the row shows the plan (Premium or Free, and when the license ends) and
the list of locations is fetched.

AdGuard gives the router an access token without a refresh token, so the
session lasts as long as AdGuard grants it, usually 30 days; the row shows
until when, and the page warns three days ahead. **Sign in again** before then
replaces the session while the tunnels keep running. When it has run out,
running tunnels are not stopped: they keep the credentials they have, and
burrow keeps renewing those with the account's VPN token for as long as
AdGuard accepts it. Once AdGuard refuses it, the account shows *not signed
in*, the status card says to sign in, and the instances' networks stay
blocked (they never fall back to the WAN) until you sign in again.

**Sign out** stops the account's tunnels and forgets its tokens. The
instances stay enabled and their networks blocked; once you sign in again
they connect by themselves. To put the networks back on normal routing in
the meantime, disable the instance.

### WireGuard configurations

`burrow-wireguard` has no sign-in: a WireGuard account is the files you
import into it. **Import** on its row opens its detail,
where a WireGuard `.conf` is picked or pasted and imported; the row says how
many files are imported: every `[Peer]` of the file becomes a server, the addresses and
DNS of the file become the instance's, and the imported servers form the list
the location and server pickers show. Rotation then moves between the
imported peers like it does between a provider's servers. Three things to
know:

- The import asks for the server's country: a `.conf` does not say where the
  server is, and the location picker needs it.
- All files imported into one account must share one `[Interface]`: the same
  `PrivateKey`, the same `Address` lines and the same `DNS`. A file with
  another identity belongs in another WireGuard account (**+ Add account**),
  which has its own files and its own server list; within one account it is
  refused while any other file is imported, so remove those first. Replacing the only imported file, under its
  own name, is how a new identity comes in — and so is importing into an
  empty list — but only while no instance holds a registration of the old
  identity. Removing the last file does not free the identity: a
  registration keeps it, and the instance keeps its key and addresses. The
  refusal names the instances: press **Delete** on each and set it up
  again, or press **Replace the identity** on
  the refusal and confirm. The record is then forgotten, the file is imported,
  and the instances named get the new key, addresses and DNS at their next key
  renewal (within a day).
- The imported servers reach the pickers only after a server-list refresh:
  press **Update server list** under Advanced settings, as the notice after
  the import says.

## Instances

![Adding an instance](screenshots/provider-choice.png)

Every instance runs its own tunnel on its own interface (`pv_<name>`): a
WireGuard interface with its own key and registration with its provider, or,
for AdGuard VPN, the TrustTunnel engine on a TUN device of its own;
its own locations and schedule, and, when it steers traffic, its own routing
table and firewall zone. Instances of one account share its session and its
server list; instances of different accounts, of one service or of several,
run side by side.

**Add instance** asks for a name (1 to 12 letters, digits or underscores) and
the account, each offered with its state (*Work (Proton VPN), not signed
in*). With no account added yet it offers **Add account** instead. For an
account whose provider limits its devices (Mullvad: five), the dialog asks
the provider how many are in use when you pick the account and says so
(*3 of 5 devices in use*). That count includes your phones and other
routers. An account with no free device is refused before anything is
created, with the numbers and **Devices of …**, which opens the account's row
and its device list; the instances on this router that have no device yet
count as taking one. When the provider cannot be asked (offline, signed out),
the instances on this router decide, as before. The new instance is created on
that account and **Save and reconnect** connects it. Clicking a row, or its **Edit** button, selects the instance the
form and the status card show; the selected row then says **Editing** where the
others offer **Edit**.

![The instances table](screenshots/instances.png)

**Delete** on a row takes the tunnel down, removes its key registration at the
provider, and removes its interface, firewall objects and settings; networks
routed through it fall back to your other routes. An AirVPN instance is the
exception for the registration: AirVPN is asked nothing about its device
unless you tick the dialog's box ([below](#the-device-of-an-airvpn-instance)).
Every instance is deleted
the same way, the last one too; the page then selects the row that took the
deleted one's place, or says there is no instance left.

Typical use: one instance for the LAN and a second one for a guest network or
a media device that should exit in another country, or through another
provider.

### The device of an AirVPN instance

The **AirVPN** section of an AirVPN instance's form holds its device, the
entry and the port. Each instance needs a device of its own, since the
device holds its WireGuard key. **AirVPN device** lists the account's
devices. A ready device with a name no other device has can be chosen; the
others are listed greyed, with the reason: *used by instance …*, *being
created*, *being removed*, *rename it first*. An instance without a device
starts on the first one it can take, which you save with the form or change
first; when none is free, the form says so beside the button below. Save
refuses a form with no device chosen. **Create a new device for this
instance** creates one on the account at once and names it after the
instance, `burrow-<instance>`. When another device has that name, `-2`,
`-3` and so on are added; a name that would then start with
`burrow-removing-` takes `_2`, `_3` instead. The button waits until AirVPN
has made the device ready, as **Add a device** does, and chooses it. If the
form is then not saved, the device stays on the account unused; remove it
from the device list.

**Entry** is which of the server's entry addresses the tunnel connects to:
**Entry 1**, or **Entry 3**, another address of the same server for networks
that block the first one. **Port** is the UDP port: 1637 by default, 47107,
or 51820, which burrow allows with entry 3 only. Entry 3 and port 51820 are
as AirVPN publishes them; neither has been tried on a live tunnel yet.

Once the instance is registered, its device is shown as text: Save no
longer changes it. **Change device** beside it switches to another device:
it asks first, then clears the instance's registration, which takes the
tunnel down, and connects again with the device you chose. Until then the
kill switch, if it is on, keeps the instance's networks offline. The old
device stays on the account. The dialog offers only devices that already
exist: to move an instance to a new device, add it with **Add a device** on
the Providers tab first, then choose it in **Change device**.

Deleting the instance, or moving it to another account, adds a box to the
dialog: *Also remove the device "…" from your AirVPN account*. It is ticked
when the device was created from this instance's form, and not ticked when
you chose a device that was there before. The removal is sent only after
the instance is deleted or moved, once, to the account the instance was on,
and never sent again. When the router can tell that nothing was sent to
delete the device (AirVPN not reached, no session, or a refusal before any
request), the page says so, and
the device stays in the device list, to be removed from there. When AirVPN
refused or did not confirm the deletion, the page says that instead; press
**Reload** in the device list to see whether the device is still there. A
device whose deletion may already have been accepted is shown as *AirVPN is
removing it*, with no action; if it is still listed the next day, remove it
in the Client Area. An instance that was never registered gets no box.

## Connection

![The connection of a NordVPN instance](screenshots/nord-instance.png)

**Account** is the account the instance signs in and fetches its servers with.
Choosing another one moves the instance there, after a preview of what that
changes: a pinned server is dropped (server ids belong to one account's list),
locations the new account does not offer are dropped, and where the new
account lacks the hop mode, the transport, IPv6 in that mode or the VPN DNS,
the dialog says what it becomes and **Change account** agrees to it. Its key is
taken off the old account and registered with the new one at the next
connection; if the old account's device could not be removed, the page says
so, since it still takes one of that account's device slots. On a provider
that limits devices, the preview says how many of the new account's are in
use, asked of the provider then, and a move to an account with none free is
refused with the numbers and **Devices of …**. An instance that already has a
device on that account is never refused for it. An enabled instance reconnects
right away; until it does, its kill switch, if it is on, keeps its networks
offline. A change that stops part of the way says so on the status card, with
**Finish**. Unsaved changes in the form are discarded by a change of account.

**Between WireGuard and AdGuard VPN.** An AdGuard VPN tunnel runs in one shape
only (see [Traffic routing](routing.md#adguard-vpn-the-process-tunnel)), so a
move between a WireGuard account and an AdGuard VPN account also changes what
that shape needs, and the preview names each change:

- the VPN DNS becomes one of AdGuard's resolvers (*AdGuard DNS, blocking ads
  and trackers*, with its addresses) when the instance had one AdGuard does
  not offer; *Off* stays off, and burrow then leaves the networks' DNS alone,
  as on WireGuard; a move back to WireGuard names the resolver it becomes
  there;
- the kill switch is switched on and IPv6 blocked, and both are stored, so a
  later move back to WireGuard keeps the protection the tunnel ran with;
- the instance gets a routing table of its own, named after its interface,
  when it had none.

What the change cannot decide for you it refuses, before anything is
written, with one line per problem saying what to change and where: routing
of the whole LAN (untick it under **Traffic routing** and tick the networks
the tunnel should carry), no network ticked, a routing table that is one of
the kernel's own or another instance's, **No Host Routes** set on the
interface (under **Network → Interfaces**), or routes and rules of your own on
it (under **Network → Routing**). Change those, save, and choose the account
again.

![Changing the account of an instance](screenshots/change-account.png)

**Hop mode** is one of the connection kinds
the provider offers: Standard, Secure Core (entry through a Proton-owned server
in a privacy-friendly country) and Tor for Proton; Standard, Double VPN (the
country you pick is the exit; each server row shows where it enters) and Onion
over VPN for NordVPN; Standard and Multihop (one relay in, another out) for
Mullvad; Standard for AirVPN. Under it a line shows the route:
*Router → Entry → Exit → Internet*
in a mode whose entry burrow picks, *Router → Server → Internet* otherwise.
Switching mode keeps the server settings: the server of a one-hop mode becomes
the exit of Multihop, and back. A location or pinned server the new mode does
not offer stays where it is, marked, and Save asks for another.

**Transport** is there for Proton VPN and Mullvad VPN: how the WireGuard
packets travel to the server. **UDP**, the default, is plain WireGuard; the
others are for networks that block it, and need the package `burrow-relay`. See
[Transport](#transport-wireguard-over-tcp-or-tls).

AdGuard VPN has one connection kind, and its locations are cities: each is a
single gateway behind which AdGuard balances its own servers, so the picker
lists cities, not servers, and a specific server cannot be chosen. Rotation and the
watchdog move the instance between the cities you chose.

The rest of the section follows the traffic. In Mullvad's Multihop, where
burrow picks the relay the tunnel enters through, it has two groups, **Entry**
(where traffic enters the VPN) and **Exit** (where it leaves to the internet);
in every other mode one group, **Server**, which is the exit. Each group has one
**Selection**, the control of the chosen kind under it, one line of help (the
**?** beside it opens the rest), and a line saying which server the tunnel uses
now, or *Not connected*.

**Entry** is one choice of three:

- **Automatic (near this router)**, the default: a relay in the city nearest to
  this router, or in another city at most 500 km further from the router than
  that one, so the detour costs
  a few milliseconds rather than a continent. Where the router is comes from
  its time zone (**System → System → Timezone**); burrow asks no service for
  it. A router left on UTC has no known place, and then any relay may be the
  entry.
- **Chosen locations**: the countries and cities you pick under **Entry
  locations** below it.
- **Specific server**: one server you pick under **Entry server**, from every
  server that carries the mode; it is the entry of every connection.

Automatic and chosen locations never enter in the exit's own country while another country
is left, since two hops in one country stay under one jurisdiction. If your
chosen locations hold only the exit's country, burrow uses it and the status
card says that both hops share a country. Rotation and the watchdog pick each
new entry the same way.

Only the chosen kind is in effect. What you picked under the other two is
kept, so switching back finds it. A specific entry server is used even in the
exit's own country, and the status card's Entry line says *pinned*. Unlike a
pinned exit server, it does not turn rotation or the watchdog off: the exit
keeps rotating and the entry stays. If it leaves the server list or stops
carrying the mode, nothing connects, as with a pinned exit server, and the
status card says why until you pick another or choose another kind of entry.
A failed connect never falls back to a previous connection that entered
elsewhere, or not at all. Save refuses a specific server with none picked, or
the same server as the pinned exit. A move to another account drops the pin,
since a server belongs to one account's list; when that leaves the entry
nothing to enter by (the pin of a specific server, or every chosen location),
the entry goes back to Automatic and the move's preview says so. If a connect
cannot set up the configured entry at all (the provider refuses before
anything is written), the previous connection is left as it was and the status
card says the configured entry is not in use yet. Reconnect applies it; so
does the next rotation, on the same exit when that is the only one.

**Exit** (in a one-hop mode **Server**) is one choice of two:

- **Chosen locations**: every connection and every rotation picks a server from
  the countries and cities under **Exit locations** (**Locations** in a one-hop
  mode).
- **Specific server**: every connection uses the one server you pick under
  **Exit server** (**Server**); rotation and the watchdog are off while this is
  the choice.

Only the chosen kind is in effect: the locations stay while a server is pinned,
and the pin stays while the locations are in use, so switching back finds them.
Save refuses a specific server with none picked, or one the server list of the
mode does not have. A move to another account drops the pin and sets the exit
back to chosen locations; the preview says so.

**Exit locations** is the set the instance connects and rotates across. Picking a
country adds the whole country; **Show cities** on its right expands that
country's cities in place (**Hide cities** collapses them again), so the set
can be narrowed to individual cities without leaving the list. Each row shows
the number of servers and their average load in the current mode; two or more
locations are summed up under them as *N locations, about M servers*. Proton's
picker also has a filter checkbox per feature (P2P, Streaming, Free); Mullvad's
for its *Mullvad-owned* tag.

![Choosing locations](screenshots/location-picker.png)

When the provider forwards IPv6 only on some servers (Proton), the picker head
has an **IPv6 only** toggle next to the filter box: with it on, countries and
cities that have no IPv6-forwarding servers are left out, and a line under the
list says how many were hidden, separately for countries and cities. It is a
view filter only; what the instance saves and connects to is the **Only use
servers that forward IPv6** option under Traffic routing. In a mode that never
carries IPv6 (Secure Core, Tor) the toggle is unavailable.

![The IPv6 only filter](screenshots/location-filter.png)

The server chooser is titled for its role (**Choose entry server**, **Choose
exit server**, **Choose server**). It lists countries, then their cities, then
the servers, each branch opened with its arrow; a country with one city lists
its servers straight away, numerically, so `NL#5` comes before `NL#27`. The
search box searches the whole catalogue by country, city and server name,
several words at once, and lists the servers found with their country and city,
an exact name first, at most 50 at a time. A server row shows its load where
the provider gives one, the provider's tags (Mullvad's *Mullvad-owned*, with a
*Mullvad-owned only* filter), and *● Connected now* on the server this role uses
now. Picking a row only selects it: **Use server** pins it, and **Cancel**, the
cross or Escape leave the pin as it was. Reopened, the chooser starts at the
chosen server. Closed, it shows that server's flag, country and city, and its
full name on a line of its own.

![Choosing a server](screenshots/server-picker.png)

A saved location the server list no longer knows is shown dashed and reads
*not in the server list*: it is still in the saved set and still written back
on every save, so it is shown rather than hidden; its **Remove** is the way to
get rid of it.

## Transport: WireGuard over TCP or TLS

WireGuard is sent over UDP, and some networks block it. For those, an instance
of Proton VPN or Mullvad VPN can carry the same WireGuard packets over TCP or
inside TLS, to port 443 of the server. The tunnel stays WireGuard in the
kernel, with the same keys, routing, kill switch and DNS. A small program on
the router, the relay (`burrow-relay`), takes the packets from WireGuard and
sends them on.

| Transport | Providers | Hop modes |
|---|---|---|
| **UDP** (default) | every WireGuard provider | all |
| **Stealth (TLS)** | Proton VPN | all |
| **TCP** | Proton VPN | all |
| **TCP** | Mullvad VPN | Standard only: Multihop is UDP only |

NordVPN, AirVPN and imported `.conf` files have UDP only. AdGuard VPN has no
such choice: its own protocol already runs over TLS or QUIC.

**What it costs.** Use UDP unless it does not work. Over a relay the tunnel is
slower and takes more of the router's CPU, since every packet passes through a
program. TCP carried in TCP suffers on a lossy link: both layers send again
what was lost, and the speed can drop sharply.

**What it does not do.** A transport is meant for a network that blocks
WireGuard's UDP. It is no promise to pass every block: a network that blocks
the server's address, or recognises the traffic in another way, can still stop
it. AmneziaWG and other ways of disguising WireGuard are not part of this.

**What has been tried.** On a router with OpenWrt 24.10 (MediaTek MT7986,
aarch64), against the providers' real servers: Proton over TLS and over TCP,
and Mullvad over TCP, each on an instance that no traffic was routed through;
and Proton over TLS on an instance that carried all traffic of the router and
its LAN, behind DS-Lite. Not tried on a router yet: all traffic over plain TCP
(Proton or Mullvad), OpenWrt 25.12, other processors, and Proton's Secure Core
and Tor over a transport.

**Turning it on.** Install [`burrow-relay`](installation.md#the-relay-for-tcp-and-tls-burrow-relay),
choose **Transport** in the instance's **Connection** section and press **Save
and reconnect**. Choosing **UDP** again removes the setting. A hop mode that
the chosen transport does not carry cannot be saved together with it; the form
says which one to change. Moving the instance to an account that lacks the
transport takes it back to UDP, after the dialog has said so. The Mullvad
**Port** setting has no effect over TCP.

burrow starts the relay before the tunnel and stops it after. What a relay
needs in the network configuration, `nohostroute '1'` included, burrow writes
itself and takes back with the transport
([Configuration](configuration.md#what-lives-elsewhere)).

### When the relay does not run

Without its relay the tunnel is kept down, and the kill switch, if it is on,
keeps the instance's networks offline. The status card and the log
(`logread -e burrow`) say why. burrow keeps checking and brings the tunnel up
by itself once the reason is gone; rotation and the watchdog leave the instance
alone meanwhile.

- **The package is not installed** (*install the package burrow-relay*):
  [install it](installation.md#the-relay-for-tcp-and-tls-burrow-relay). There is nothing else to do.
- **The port is taken** (*port … of this router, which the relay needs, is used
  by another program*): the relay of each instance listens on one port of the
  router's loopback, from 28460 to 28715. Stop the program that holds it.
- **The relay keeps ending** (*the relay ended by itself (exit code …)*): the
  relay's own lines are in the log, `logread -e burrow-relay`. burrow tries
  again after 30 seconds, then 60, and so on up to 15 minutes. *Cannot run on
  this router; the package may be for another architecture*: check the
  router's architecture and install the package from the feed for it.
- **The relay runs, but there is no handshake:** when the relay cannot connect,
  the log says why (`next attempt in …`). Try the other transport or another
  server. If both fail, this network may be blocking them too, or a server is
  down.

Two other messages mean something else. They are shown on the status card and
in `logread -e burrow`, and burrow tries again by itself:

- **The route could not be made** (*the route to … via … could not be made*):
  burrow adds the route to the server itself. The tunnel stays up, and the
  message goes once the route is there.
- **The relay could not be stopped** (*Stopping the relay is not finished*; in
  the log *it could not be stopped: …*): until the message goes, the relay may
  still be running, also after **Disable**.

## The status card

The status card is one line while all is well: the state, the instance (when
there are several), the server and where it is, and the endpoint. Under it
come the facts as labelled pairs: the entry of a multihop tunnel (where it is,
and its server), handshake age (for AdGuard VPN: the age of the last
successful probe through the tunnel), the transport when it is not UDP, IPv6,
rotation, key registration (days left; AdGuard VPN has none), external IP and
plan. When the entry is in the exit's country, or was picked anywhere because
the router's time zone names no place (UTC, for example), a sentence under the
facts says so. The external IP as seen through the tunnel is the one check
that proves traffic really leaves through the VPN, which a handshake alone
does not.

The states:

- **Connected** — a handshake in the last 3 minutes; for AdGuard VPN, a probe
  through the tunnel answered in the last 90 seconds.
- **Degraded** — the interface is up but the last handshake (probe) is older.
- **Connecting** — the interface is up, no handshake yet; for AdGuard VPN, the
  engine runs and no probe has answered yet.
- **Disconnected** — the interface is down: the tunnel was taken down (a
  failed connect, a leak the daemon stopped) or it is parked waiting for an
  uplink.
- **Disabled** — the instance is switched off; its networks are back on normal
  routing, IPv6 included.
- **Not configured** — no key yet; the next connect registers one.

**Refresh status** is the one button that is always there; without a key it is
the only one. Once the instance is configured and enabled, **Reconnect** joins
it, with **Rotate now** (left out while an exit server is pinned, greyed while no
tunnel is live) and **Disable**; for a disabled instance **Enable** replaces
those three. When the key registration has expired, **Renew key** is the
action: it registers the same key again with the provider.

A tunnel that is waiting for an uplink says so on the card (no uplink covers
its server's address), and comes back by itself when one does.

An instance over a transport other than UDP says on the card why its relay
does not run: see [Transport](#when-the-relay-does-not-run).

An AdGuard VPN instance also says on the card what protects its networks and,
when its engine does not run, why: a network refused at admission, its
networks not yet guarded, an uplink burrow cannot confine the engine to, the
conflicting `trusttunnel` package, the engine backed off after repeated
failures, or the tunnel's network device not there yet. A network the
instance has taken stays blocked while the engine is down, never sent out
through the WAN, and the card says so. A network burrow refused is not
taken at all: it stays on its normal route, through your ISP, until the
reason is removed, and the card names it and the reason. When the instance
already carried another network, that one is blocked meanwhile. burrow tries
again on its own; when the reason names something to change, change it.

## Rotation and the watchdog

![Automatic rotation](screenshots/rotation.png)

**Automatic rotation** moves the instance to another server of its set, either
every N minutes (**Every few hours**) or at a fixed time of day (**At a set
time**, router local time). The card shows the **Next rotation**. Enabling
rotation starts the clock rather than rotating at once. A candidate is only
accepted once the tunnel really works on it (a WireGuard handshake, or an
AdGuard VPN probe through the tunnel); if it does not, the previous server is
restored. Rotation never picks the server the instance is already on,
and only ever within the instance's hop mode.

The optional **Auto-reconnect (watchdog)**, under Advanced settings, recovers
a tunnel that stays *Connecting*, *Degraded* or *Disconnected* for a minute:
it rotates to another verified server, waiting longer between failed attempts
(2 minutes, doubling up to 15). For WireGuard, detection is by handshake
only, with no external probe; for AdGuard VPN it is burrow's probe through the
tunnel, and recovery moves to another of the chosen cities. It is off while an
exit server is pinned. An AdGuard VPN engine that exits or crashes is started
again in any case; the watchdog only decides about changing the location.

## The server list

Server lists are cached on the router: one list per provider, fetched with
its best-plan account that is signed in, of which each account sees only what
its plan includes; WireGuard has one list per account. AdGuard VPN's list of
locations is fetched only while signed in. They are refreshed in
the background every few hours (**Server cache** under Advanced settings),
counted from when the list was last fetched; the daemon restarts on every
config change, and a restart refreshes only a list that is missing,
unreadable or older than that interval. Proton's list is fetched only while
signed in, and again right after a sign-in. **Update server list** (on the
account's row, or under Advanced settings) starts a refresh now; one list
downloads at a time, and a refresh waiting for another says so. A refresh
that fails keeps the previous list, which is marked *stale* after a day.
When an instance's form opens on an account whose provider has no list on
the router yet (a provider just installed, an account just added or moved
to), the list is fetched then, and the form says it is loading; a provider
whose list needs a sign-in waits for it, since the sign-in fetches the list.

## Signing out

**Sign out** on an account's row asks first, naming the instances it stops,
then switches every instance of that account off and forgets the session or
token. The account itself stays, with its name and settings, so signing in
again is one step. The instances' keys stay registered: after signing in
again, press **Enable** on each; it reuses its registration. An AdGuard VPN
account is the exception: its instances are stopped but stay enabled, so
their networks stay blocked rather than going back to normal routing, and
they connect by themselves once you sign in again; disable one to give its
networks the WAN meanwhile. Instances of
other accounts, of the same service too, are not touched. The Nord token and
the Mullvad account number are removed from the router only, and so is the
AirVPN API key, whose devices stay on the account; see the notes in their
rows' details for what stays at the provider.

## Renaming and removing an account

**Rename** in the account's detail changes its name only.

**Remove** asks first, then signs out and deletes everything burrow keeps
for the account on the router: its settings, its session and, for WireGuard,
its imported files. It cannot be undone. When the session could not be ended
at the service, the page says so after the removal. An account that instances still use
is not removed: the dialog names them, each with a button to its form, where
it gets another account or is deleted. A removal that stops part of the way
(the account's server list was still being refreshed, say) leaves the account
unusable with **Retry removal** on its row; pressing it finishes the removal.
An account whose provider package was removed shows *provider not installed*
with **Remove**; reinstalling the package brings it back.
