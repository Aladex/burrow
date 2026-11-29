# Development

## Layout

```
burrow/                         # core package
  Makefile
  files/                        # installed payload: config, init.d, hotplug, uci-defaults,
                                # /usr/bin helpers, ucode modules, rpcd object
  list-sources.sh               # the shipped sources, by kind, for the CI syntax checks
  tests/                        # offline ucode suite (run.sh, test_*.uc, mocks, stubs, fixtures)
    contract/                   # the provider contract suite and its ctx double
luci-app-burrow/                # the LuCI app
  htdocs/, root/                # view, menu, ACL
  tests/                        # node tests: view harness and rendering
providers/<id>/                 # one provider package per service
  files/usr/share/ucode/burrow/provider/<id>.uc   # the provider module
  files/usr/share/ucode/burrow/provider/<id>/     # its helper modules
  tests/                        # the contract suite with the provider's fixtures, and its own tests
docs/provider-contract.md       # the provider contract
.github/workflows/              # build.yml (checks + packages), feed.yml (signed feed)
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
node --test luci-app-burrow/tests/*.test.mjs
npm install --no-save eslint@9 @eslint/js@9 globals@15 && npx eslint --max-warnings 0 luci-app-burrow
for f in $(find . -path ./node_modules -prune -o -path ./.git -prune -o -name '*.json' -print); do jq -e . "$f" >/dev/null || echo "BAD $f"; done
git add -N . && git diff --check; git reset -q
```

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
