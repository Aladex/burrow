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
scripts/check-packages.sh       # the built packages, by name and Depends, from their own metadata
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
cp -r providers/wireguard "$SDK/package/burrow-wireguard"
# The client version constant comes from upstream at package time, into the
# copy being packaged — never the checkout. Falls back to the committed value.
providers/proton/stamp-appversion.sh "$SDK/package/burrow-proton/files/usr/share/ucode/burrow/provider/proton/api.uc"
rm -rf "$SDK/feeds/luci/applications/luci-app-burrow"
cp -r luci-app-burrow "$SDK/feeds/luci/applications/luci-app-burrow"
# Reindex the luci feed without fetching, so the app is registered, then install
# the links and let defconfig see everything that was copied.
(cd "$SDK" && ./scripts/feeds update -i luci && ./scripts/feeds install -a && make defconfig)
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
    package/burrow-nord/compile package/burrow-mullvad/compile package/burrow-wireguard/compile \
    package/luci-app-burrow/compile NO_DEPS=1 V=s)
# The package set and what each package declares, read back from the packages
# themselves: one "<name>=<depends>" line per package on stdin. "opkg" for ipk.
APK="$SDK/staging_dir/host/bin/apk" sh scripts/check-packages.sh "$SDK/bin/packages" apk <<'EOF'
burrow=libc ca-bundle curl ip kmod-wireguard openssl-util rpcd rpcd-mod-ucode ucode ucode-mod-fs ucode-mod-math ucode-mod-ubus ucode-mod-uci ucode-mod-uloop wireguard-tools
burrow-proton=libc burrow
burrow-nord=libc burrow
burrow-mullvad=libc burrow
burrow-wireguard=libc burrow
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

`$UC` is a build of ucode with the modules the offline suite needs, at the
commit CI pins (`.github/workflows/build.yml`, `ucode` job):

```sh
sudo apt-get install -y cmake gcc build-essential libjson-c-dev git
UCODE_COMMIT=5b4cfe154b07b77eed84435ce5e62c6f5606b589
git clone https://github.com/jow-/ucode.git && cd ucode
git fetch --depth 1 origin "$UCODE_COMMIT" && git checkout FETCH_HEAD
cmake -B build -DCMAKE_BUILD_TYPE=Release \
  -DFS_SUPPORT=ON -DMATH_SUPPORT=ON -DSTRUCT_SUPPORT=OFF \
  -DUBUS_SUPPORT=OFF -DUCI_SUPPORT=OFF -DULOOP_SUPPORT=OFF \
  -DRTNL_SUPPORT=OFF -DNL80211_SUPPORT=OFF -DRESOLV_SUPPORT=OFF \
  -DDEBUG_SUPPORT=OFF -DLOG_SUPPORT=OFF
cmake --build build -j"$(nproc)"
# UC=$PWD/build
```
