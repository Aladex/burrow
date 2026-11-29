# Screenshot rig

Renders the real page and photographs it in a headless Chrome, with the LuCI
bootstrap theme of an OpenWrt release, into `docs/screenshots/`.

Nothing is a mock: `render.mjs` loads `overview.js` and the providers' own
plugins through the node harness the unit tests use, feeds them made-up but
plausible data (no real account, token or address; every date derived from the
current time), opens pickers and dialogs with the page's own methods, and
serialises what the page built, the state of its controls included. The page
sits in the frame the theme's `header.ut` builds.

## Regenerating

From this directory:

```sh
sh fetch-theme.sh      # luci-theme-bootstrap CSS of OpenWrt v24.10.8 (not committed)
node render.mjs        # out/<scene>.html and out/scenes.json (not committed)
node shoot.mjs         # docs/screenshots/<scene>.png, optimized with ImageMagick
```

`shoot.mjs` needs a Chrome or Chromium (`google-chrome-stable` by default; pass
the binary as an argument or in `$CHROME`) and node 22 or newer (it uses
node's built-in WebSocket for the DevTools protocol). ImageMagick (`magick`)
is optional.

## Viewports

Desktop 1280×900 at a pixel ratio of 1; phone 390×844 at a pixel ratio of 2,
emulated as a device. The theme links its mobile stylesheet with
`max-device-width: 854px`, so a narrow window never shows the phone layout; an
emulated device does, which is why the rig emulates one rather than resizing a
window.

## The theme

LuCI has no release tags: an OpenWrt release pins a LuCI commit in its
`feeds.conf.default`. `fetch-theme.sh` reads that pin from the release
(v24.10.8: `cac97ed67cfbcad90db49f5f3b1245c2c4cbfae5`) and fetches
`cascade.css` and `mobile.css` of luci-theme-bootstrap at it.
`OPENWRT_RELEASE=v24.10.9 sh fetch-theme.sh` takes another release's theme.

## Scenes

`overview`, `overview-phone`, `providers` and `providers-phone` (the
Providers tab with the eight made-up providers of `fixtures.mjs`, one detail
open), `instances`, `provider-choice` (the add-instance dialog),
`sign-in` (Proton), `sign-out` (the confirmation, naming the tunnels that stop),
`location-picker`, `location-picker-phone`,
`location-filter`, `server-picker`, `server-picker-phone`, `routing`,
`rotation`, `advanced`, `nord-instance`. They are listed in `render.mjs`.
