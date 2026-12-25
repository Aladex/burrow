# Development

**English** · [Русский](development.ru.md) · [Deutsch](development.de.md) · [← README](../README.md)

## Layout

```
burrow/                         # core package
  Makefile
  files/                        # installed payload: config, init.d, hotplug, uci-defaults,
                                # /usr/bin helpers, ucode modules, rpcd object
  list-sources.sh               # the shipped sources, by kind, for the CI syntax checks
  tests/                        # offline ucode suite (run.sh, test_*.uc, mocks, stubs, fixtures)
    contract/                   # the provider contract suite and its ctx double
luci-app-burrow/                # the LuCI app: one page for every provider
  htdocs/, root/                # view, menu, ACL
  po/templates/burrow.pot       # the page's strings
  tests/                        # node tests: the view harness, a made-up provider
                                # (fixtures.mjs) and the page's behaviour
providers/<id>/                 # one provider package per service, built as burrow-<id>
  Makefile                      # PKGARCH all, DEPENDS +burrow, installs provider/<id>.uc,
                                # <id>/*.uc and the LuCI plugin under /www
  stamp-appversion.sh           # (proton) stamps its client version from upstream, at package time
  files/usr/share/ucode/burrow/provider/<id>.uc   # the provider module
  files/usr/share/ucode/burrow/provider/<id>/     # its helper modules
  htdocs/luci-static/resources/burrow/provider/<id>.js   # its LuCI plugin (contract §13)
  htdocs/luci-static/resources/burrow/provider/<id>/     # the plugin's own files
  po/templates/burrow-<id>.pot  # the plugin's strings
  tests/                        # the contract suite with the provider's fixtures, its own tests,
                                # test_target_commands.uc, and (proton) test_stamp.sh
  tests/luci/                   # node tests of the plugin, run inside the real page
relay/                          # burrow-relay, the Go program that carries WireGuard over TCP
                                # and TLS (GPL-3.0-or-later), and its package Makefile
  build.sh                      # builds, vets and tests it
  architectures                 # which build each package architecture gets
scripts/check-packages.sh       # the built packages, by name and Depends, from their own metadata
scripts/feeds-mirror.sh         # the SDK's feeds from their GitHub mirrors, pins kept
                                # (test-feeds-mirror.sh tests it on fixtures/ of real SDKs)
scripts/feeds-update.sh         # the SDK's feeds for CI, the ones the build needs fetched again
                                # after a failure (test-feeds-update.sh tests it)
docs/provider-contract.md       # the provider contract
docs/installation.md            # installing burrow, and coming from the single-provider packages
docs/usage.md, configuration.md, routing.md, cli.md, architecture.md, development.md
                                # the user documentation: the page, every option, routing,
                                # the ubus API, how it works, tests and CI
docs/*.ru.md, docs/*.de.md      # the Russian and German translations of those pages
README.md, README.ru.md, README.de.md   # the overview, in the same three languages
.github/workflows/              # build.yml (checks + packages), feed.yml (signed feed),
                                # appversion-check.yml (weekly drift check of the stamped version)
```

`burrow/tests/run.sh` also runs every `providers/<id>/tests/test_*.uc`, with
that provider's module tree on the module path, and `burrow/list-sources.sh`
lists the provider packages' sources with the core's.

## Conventions

- Conventional Commits: `type(scope): description`, lowercase, at most 72 characters.
- Code comments in English.
- Tests never use literal calendar dates; derive them from the current time with an offset.
- Secrets never go into UCI configuration.
- Versions are pinned everywhere (images, SDKs, runner labels), never `latest`.

## Running checks locally

```sh
UC=/path/to/ucode/build
sh burrow/list-sources.sh shell && sh burrow/list-sources.sh ucode
for f in $(sh burrow/list-sources.sh shell); do sh -n "$f"; done
for f in $(sh burrow/list-sources.sh ucode); do $UC/ucode -L "burrow/tests/mocks/*.uc" -L "burrow/tests/compile-mocks/*.uc" -L "burrow/files/usr/share/ucode/*.uc" -L "$UC/*.so" -c "$f"; done; rm -f uc.out
UCODE=$UC/ucode UCODE_EXTRA_L="$UC/*.so" sh burrow/tests/run.sh
sh providers/proton/tests/test_stamp.sh
sh -n scripts/check-packages.sh
sh scripts/test-feeds-update.sh
sh scripts/test-feeds-mirror.sh
# process tunnels in a real kernel and as the engine user (Linux, nft, cc,
# setpriv, unshare; unprivileged through a user namespace, or as root)
UCODE=$UC/ucode UCODE_EXTRA_L="$UC/*.so" sh burrow/tests/netns/run.sh
UCODE=$UC/ucode UCODE_EXTRA_L="$UC/*.so" sh burrow/tests/engine/run.sh
node --test luci-app-burrow/tests/*.test.mjs
node --test providers/*/tests/luci/*.test.mjs
npm install --no-save eslint@9 @eslint/js@9 globals@15 && npx eslint --max-warnings 0 luci-app-burrow providers/*/htdocs
for f in $(find . -path ./node_modules -prune -o -path ./.git -prune -o -name '*.json' -print); do jq -e . "$f" >/dev/null || echo "BAD $f"; done
git add -N . && git diff --check; git reset -q
```

The node tests of a provider's plugin load the plugin into the real page
through the app's harness (`luci-app-burrow/tests/luci-harness.mjs`), so a
change to the page that breaks a plugin fails there.

The translation templates come from LuCI's own scanner,
`build/i18n-scan.pl` from a LuCI checkout: the page's from a LuCI tree with
the app at `applications/luci-app-burrow`, a plugin's from the root of this
repository over `providers/<id>/htdocs` (vendored code left out). The
`i18n` tests fail when a template and its sources disagree.

`sh burrow/tests/run.sh` covers the provider packages too: every
`providers/<id>/tests/test_*.uc` runs with the core's mocks and stubs and that
provider's modules on the path. Two of them are worth knowing by name:
`test_target_commands.uc` in a provider package checks every argv the provider
hands to `ctx.exec` against `burrow.contract`'s allow-list and against what
the package's dependency chain declares (the same check the core runs on its
own sources in `burrow/tests/test_target_commands.uc`), and
`test_stamp.sh` is the parser regression suite for `stamp-appversion.sh`.

Process tunnels have two more suites that need a real Linux kernel; CI runs
both as root on the runner:

- `burrow/tests/netns/run.sh` loads the guard table `inet burrow` with the
  real publisher and the real `nft` into network namespaces of its own, beside
  a ruleset rendered by firewall4, and measures with real packets what it lets
  through (an unprotected LAN, DS-Lite, kernel WireGuard, the router's own
  traffic) and what it stops (a protected network outside its tunnel, the
  engine user outside its endpoint).
- `burrow/tests/engine/run.sh` runs the engine runtime as the engine user in a
  fresh root of its own: the run directory and configuration with real owners
  and modes, a stand-in for the engine binary (`tests/engine/standin.c`, built
  with `cc`) started as the target uid, the check of its ids, groups and
  capabilities, and the stop of an engine procd respawned behind burrow's
  back.

The offline suite needs neither: there the engine is a fake. The contract
tests load a fake process provider (`burrow/tests/test_contract_fake_process.uc`)
beside the fake WireGuard ones, and the engine, procd, nft and netifd are mocks
that record what burrow asked of them.

## Time bounds

A rotation holds its instance's lock and promises to end within
`ROTATE_MAX_RUNTIME` (300 s), rollback and WAN recovery included
(`burrow/files/usr/share/ucode/burrow/rotate.uc`). Every command on its path
that can block on the network or on netifd runs against that deadline and is
killed there (`burrow.common`, "Commands under a deadline"), and nothing that
can block is started once it has passed. Two things are outside the bound:

- local netlink reads through `ip` and `wg show` are not bounded;
- a killed command's own children survive the kill: SIGKILL reaches the
  direct child only, so what it started (the ubus call behind `ifup`, for
  instance) may still finish later. netifd brings interfaces up
  asynchronously anyway; the instance lock serializes burrow's own
  decisions, not netifd's work.

## Locks and stopping

Every lock is a `flock(2)` on a file of its own in the run directory (the
lock's name plus `.flk`), opened close-on-exec and held for as long as the
lock is: the kernel lets it go when its holder ends, however it ends. Lock
files are never removed (a removed file would let a second taker lock a new
one). A job child of `burrow-service` closes the copies of the daemon's lock
files it inherited before it does anything. Code that holds a lock in rpcd
or the daemon, which live long, lets it go on an exception too
(`burrow.common` `holding`).

burrow 0.1.x held a lock by creating the file of the lock's name, with no
flock, and removed that file on release. So that an operation of 0.1.x
still running during an upgrade is waited for, a lock is busy while that
file names a process that is still running (its pid and start time, as
0.1.x owned locks wrote), or, for a plain lock, while a file holding a time
(as 0.1.x plain locks wrote) is younger than the lock's maximum age, as
0.1.x itself judged it. The file is only read, never changed or removed;
one that names a process that is gone, an older one, or one that is not
exactly one such record, blocks nothing. A fresh one left by a 0.1.x worker
that died means `busy` until it ages out (600 s by default; the callers
pass their own, mostly 30 to 90 s, apply 300 s): each caller waits only its
usual time and retries later, as it would for any holder. This check can go
once no 0.1.x is installed anywhere.

The check only works one way: 0.1.x does not see this version's locks, so an
old operation that starts after a new one holds a lock would go ahead. Old
and new code are therefore not meant to run at the same time. On an upgrade
the core package's postinst stops the service, waits up to 30 s for every
process still executing burrow's code to end, then sends SIGTERM and, 5 s
later, SIGKILL to what is left, reloads rpcd, and starts the service again
when it is enabled. It starts it itself because OpenWrt's default_postinst
runs before the package's own postinst on apk (25.12 and later), after it on
opkg (24.10); a second start of a running service changes nothing.

Executing burrow's code means: the program is one of burrow's, or it is
ucode or a shell whose script is one of burrow's programs or modules (for a
shell's `-c`, the command starts with one), or ucode running code given with
`-e` or `-p` that requires burrow's modules. That covers detached apply,
rotation and list refresh workers, the shell that started one, the hotplug
pass, and the daemon with its job children. A process that only names one
of those files, such as `tail -f /usr/bin/burrow-service` or a grep through
a module, is left alone.

Known limits of this drain:

- What remains is the window between the package manager replacing the
  files and the postinst finishing: an old operation already running then
  and a new one can overlap.
- The 30 s, 5 s and final 2 s are polling budgets, measured on the uptime
  clock at one-second steps; the postinst as a whole takes them plus the
  time the service stop and the scans of `/proc` take. They are not a
  deadline for the whole script.
- A process stuck in the kernel (uninterruptible sleep) may outlive even
  SIGKILL; the postinst does not wait for it beyond the last budget and
  goes on.

On SIGTERM `burrow-service` stops its jobs by their process trees, read
from `/proc`: each process gets SIGTERM, and what is still running after
1.5 s gets SIGKILL. A process that leaves the tree before it is first seen
(by double-forking) is out of its reach and can outlive the stop, together
with the locks it holds. burrow itself never starts such a process. procd
does not clean up after it either: on OpenWrt 24.10 and 25.12 it signals
the daemon's own pid only.

## Memory of the server lists

A server list is kept on tmpfs in lines of at most 100 servers
(`burrow/files/usr/share/ucode/burrow/cachefile.uc`), and every reader walks
it a line at a time, keeping only what it needs: a draw of a few servers, one
page for the location picker, a count for each location. At most two walks run
at once on the router; a third waits, and gives up as busy after its wait.
Only one list is downloaded at a time.

What one reader adds to its process, measured by
`providers/proton/tests/test_proton_reader.uc` on a **synthetic** Proton fleet
shaped like the live one (18,000 logicals, 90 countries, the largest with
2,968 and a city of 900; a 7 MB list) on the build host, not on a router:

| reader | grows by | budget the test holds |
|---|---|---|
| connecting, a rotation plan, a pinned server (the largest country) | 1.1–1.3 MB | 3 MB |
| the location picker's tree | 3.9 MB | 6 MB |
| one page of servers for all 90 countries | 5.6 MB | 8 MB |
| the same unpaged, refused as too large | 8.6 MB | 12 MB |
| the list's header (the daemon) | 0 MB | 1 MB |

A process keeps its peak until it exits (ucode's `gc()` does not lower it):
the daemon's workers are short-lived, rpcd keeps at most the largest row
above. Eight rotations at once, each holding its plan, kept 1.3 MB each.
Before this, every one of these readers decoded the whole list: about 70 MB
for this list, and 156 MB for an evenly spread one of the same size.

## Screenshots

`docs/screenshots/*.png` are taken from the real page with the LuCI bootstrap
theme of OpenWrt v24.10.8, by the rig in `luci-app-burrow/tests/browser`
(its README says what it does and why):

```sh
cd luci-app-burrow/tests/browser
sh fetch-theme.sh && node render.mjs && node shoot.mjs
```

It needs Chrome or Chromium (`google-chrome-stable`, or the binary as
`node shoot.mjs /path/to/chrome`), node 22 or newer, and optionally
ImageMagick to optimize the PNGs. The theme's stylesheets and the rendered
pages are not committed.

## Packaging

The packages are plain OpenWrt packages: `burrow`, `luci-app-burrow` and one
`burrow-<id>` per directory under `providers/`. They contain scripts and data
only, and build in any x86/64 SDK. CI does it the way described here, for the
24.10 SDK (opkg) and the snapshot SDK (apk):

```sh
SDK=/path/to/openwrt-sdk-...
# Every feed first (luci-app-burrow is built through luci.mk, in the luci feed);
# the packages are copied before defconfig, or defconfig does not know them.
(cd "$SDK" && ./scripts/feeds update -a)
cp -r burrow "$SDK/package/burrow"
cp -r providers/proton "$SDK/package/burrow-proton"
cp -r providers/nord "$SDK/package/burrow-nord"
cp -r providers/mullvad "$SDK/package/burrow-mullvad"
cp -r providers/airvpn "$SDK/package/burrow-airvpn"
cp -r providers/wireguard "$SDK/package/burrow-wireguard"
cp -r providers/adguard "$SDK/package/burrow-adguard"
# The client version constant comes from upstream at package time, into the
# copy being packaged — never the checkout. Falls back to the committed value.
providers/proton/stamp-appversion.sh "$SDK/package/burrow-proton/files/usr/share/ucode/burrow/provider/proton/api.uc"
rm -rf "$SDK/feeds/luci/applications/luci-app-burrow"
cp -r luci-app-burrow "$SDK/feeds/luci/applications/luci-app-burrow"
# Reindex the luci feed without fetching, so the app is registered, then install
# the links and let defconfig see everything that was copied.
(cd "$SDK" && ./scripts/feeds update -i luci && ./scripts/feeds install -a)
# burrow-adguard depends on trusttunnel-client from the TrustTunnel feed,
# pinned to the commit whose client is the vendor's 1.3.0. Only its metadata
# is needed, so that the dependency exists for defconfig: the client is not
# built (NO_DEPS below), and nothing else of that feed is installed.
echo 'src-git trusttunnel https://github.com/TrustTunnel/TrustTunnelOpenWrt.git^947aace7677924b30269c19c56f7ad4b8ccff0df' \
    >> "$SDK/feeds.conf.default"
(cd "$SDK" && ./scripts/feeds update trusttunnel && ./scripts/feeds install trusttunnel-client && make defconfig)
# Every apk package is signed with private-key.pem in the SDK root, and the
# rule that generates it is one NO_DEPS drops below — so make a throwaway
# first, the same two commands build.yml runs (harmless in an opkg SDK,
# which never reads the key).
(cd "$SDK" && openssl ecparam -name prime256v1 -genkey -noout -out private-key.pem \
    && openssl ec -in private-key.pem -pubout -out public-key.pem)
# jsmin for the LuCI app (luci.mk minifies its JavaScript with it); about a second.
(cd "$SDK" && make package/feeds/luci/luci-base/host/compile NO_DEPS=1)
# NO_DEPS: build the packages without compiling their runtime dependencies.
(cd "$SDK" && make package/burrow/compile package/burrow-proton/compile \
    package/burrow-nord/compile package/burrow-mullvad/compile package/burrow-airvpn/compile \
    package/burrow-wireguard/compile package/burrow-adguard/compile \
    package/luci-app-burrow/compile NO_DEPS=1 V=s)
# The package set and what each package declares, read back from the packages
# themselves: one "<name>=<depends>" line per package on stdin. "opkg" for ipk.
APK="$SDK/staging_dir/host/bin/apk" sh scripts/check-packages.sh "$SDK/bin/packages" apk <<'EOF'
burrow=libc ca-bundle curl ip kmod-wireguard openssl-util rpcd rpcd-mod-ucode ucode ucode-mod-fs ucode-mod-math ucode-mod-ubus ucode-mod-uci ucode-mod-uloop wireguard-tools
burrow:users=burrowtun:burrowtun
burrow-proton=libc burrow
burrow-nord=libc burrow
burrow-mullvad=libc burrow
burrow-airvpn=libc burrow>=0.4.0
burrow-wireguard=libc burrow
burrow-adguard=libc burrow>=0.3.2 trusttunnel-client kmod-tun ip-full nftables
burrow-adguard:conflicts=trusttunnel
luci-app-burrow=libc luci-base burrow
EOF
```

`NO_DEPS` is the SDK's own switch (`include/subdir.mk`) that drops the
build-order edges between packages, which the SDK derives from `DEPENDS`
(and from `PKG_BUILD_DEPENDS`). Those edges are what makes an image build
compile a package's dependencies ahead of it — necessary for a package that
links against them, and for a script-only package nothing but compiling
curl, openssl, ucode, rpcd, luci-base and all these pull in from source:
minutes to an hour per run, for nothing the build uses. Without them the
`.ipk`/`.apk` carries exactly the same `Depends`: that field is written from
`DEPENDS` at packaging time and is not affected by the switch.
`scripts/check-packages.sh` reads it back and compares it with the expected
set, so a change in how dependencies are declared cannot silently drop one.

The alternative, declaring the dependencies as `EXTRA_DEPENDS`, would keep
the `Depends` field but keep them out of Kconfig as well: image builds
`select` a package's `DEPENDS`, and an image built from source with such a
package would no longer build what it needs. `NO_DEPS` leaves the Makefiles
alone and only affects the invocation that passes it; an image build
compiles the dependencies exactly as before.

On apk, the SDK signs every package with `private-key.pem` in its root, and
its rule that generates that file is one of the prerequisites `NO_DEPS`
drops — hence the throwaway key the recipe creates before compiling, the
same two commands `build.yml` runs. The feed workflow installs the feed's
own keypair instead, from secrets.

`appversion-check.yml` runs weekly: it compares the committed
`PM_APPVERSION` with upstream through the stamper's own parser
(`--print-upstream`) and opens one issue while the two differ.

`$UC` is a build of ucode with the modules the offline suite needs. CI runs
the compile check and the whole suite once per ucode a supported OpenWrt
release ships (`.github/workflows/build.yml`, `ucode` job), each as its own
job named by the release:

| Job | ucode package | Upstream commit |
|---|---|---|
| OpenWrt 24.10 | `2025.07.18~3f64c808` | `3f64c8089bf3ea4847c96b91df09fbfcaec19e1d` |
| OpenWrt 25.12 | `2026.07.09~b885dd0f` | `b885dd0fe1e974551fb1233ca5f3aa74d80b74d9` |
| OpenWrt snapshots | `2026.10.28~dfc64d41` | `dfc64d41fd720163ac21d9feb9cb224d1a80fd75` |

The three behave differently in ways the code has to allow for, so a change
is checked on all of them, locally too when it touches the backend:

- `fh.flush()` answers null on success and true on failure before upstream
  `afe4be6` (24.10). Whether a write landed is decided by the file's size
  after `close()` (`burrow.common` `write_landed`), never by `flush()`.
- A `'\xHH'` escape above `0x7f` in a string literal is the UTF-8 form of
  that code point, two bytes, before `754590d` (24.10). Bytes are built with
  `chr()`.
- A regex without the `s` flag is compiled with `REG_NEWLINE` from `8a8b4d1`
  on (25.12 and later) and without it before: `^`, `$`, `.` and `[^...]`
  treat a line break differently. A value is checked to be one line before an
  anchored pattern decides about it, and a line break that has to be matched
  is named (`[^a-z0-9]|\n`).
- `lc()` and `uc()` stop at a NUL byte before `6fc93bf` (24.10) and keep
  what follows it later, and a regex ends the text at a NUL on every version.
  A value with a NUL is refused before it is case-folded or matched: the
  line checks (`one_line()` in the core and the contract, `plain()` in the
  providers) refuse NUL along with line breaks.
- `export function f() {}` needs a semicolon after it before `552ca3c`
  (24.10); modules export a list (`export { f };`).
- A glibc build before `aebdb2c` (24.10) takes options after the script name
  as its own; a test that runs a script with arguments puts `--` before the
  script. musl, on the router, never did this.
- `uloop.task` children: before `38f21be` (24.10, 25.12) standard error is
  closed in the child, so the first file it opens becomes descriptor 2, and
  before `af8a383` a task without an input callback leaks a descriptor of the
  parent. burrow-service starts every job through `run_task()`, which handles
  both. The offline build has no uloop, so `tests/test_service.uc` checks
  that wiring in the source and the child's first steps in a child process.

To build one of them (`UCODE_COMMIT` from the table):

```sh
sudo apt-get install -y cmake gcc build-essential libjson-c-dev git
UCODE_COMMIT=3f64c8089bf3ea4847c96b91df09fbfcaec19e1d
git init ucode && cd ucode
git remote add origin https://github.com/jow-/ucode.git
git fetch --depth 1 origin "$UCODE_COMMIT" && git checkout FETCH_HEAD
# 24.10's tree builds with -Werror, which a current gcc trips over
# (discarded qualifiers); drop only that flag. Later trees lack the line.
sed -i 's/-Wall -Werror/-Wall/' CMakeLists.txt
cmake -B build -DCMAKE_BUILD_TYPE=Release \
  -DFS_SUPPORT=ON -DMATH_SUPPORT=ON -DSTRUCT_SUPPORT=OFF \
  -DUBUS_SUPPORT=OFF -DUCI_SUPPORT=OFF -DULOOP_SUPPORT=OFF \
  -DRTNL_SUPPORT=OFF -DNL80211_SUPPORT=OFF -DRESOLV_SUPPORT=OFF \
  -DDEBUG_SUPPORT=OFF -DLOG_SUPPORT=OFF
cmake --build build -j"$(nproc)"
# UC=$PWD/build
```

Build each commit in a directory of its own and run the checks above once
per `$UC`.
