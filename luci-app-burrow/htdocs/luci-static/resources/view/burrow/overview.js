// SPDX-License-Identifier: MIT
// burrow overview: instances, their connection, routing, rotation and status,
// for every installed provider.
//
// Nothing in this file knows a particular VPN service. What a provider offers
// comes from the rpcd `providers` method (its capabilities: hop modes, IPv6,
// DNS variants, server features, options), and what a provider looks like
// comes from its LuCI plugin, burrow/provider/<id>.js, which its own package
// installs: the labels of its hop modes and features, the sign-in form and
// whatever it computes in the browser, and its settings block. The plugin
// interface is documented in docs/provider-contract.md.
//
// Country names are resolved in the browser: providers send ISO codes only.

'use strict';
'require view';
'require rpc';
'require uci';
'require ui';
'require poll';
'require dom';

var callStatus = rpc.declare({ object: 'burrow', method: 'status', params: [ 'instance' ] });
var callInstances = rpc.declare({ object: 'burrow', method: 'instances' });
var callProviders = rpc.declare({ object: 'burrow', method: 'providers' });
var callSessionState = rpc.declare({ object: 'burrow', method: 'session_state', params: [ 'provider' ] });
var callLocations = rpc.declare({ object: 'burrow', method: 'locations', params: [ 'provider' ] });
// Without `offset` the reply is the whole list, or { error, paged } when that
// does not fit one ubus message; with it, one page that carries `next` until
// the last. fetchServerPages() decides which.
var callServers = rpc.declare({
	object: 'burrow', method: 'servers', params: [ 'provider', 'locations', 'hop_mode', 'offset' ]
});
var callLogin = rpc.declare({ object: 'burrow', method: 'login', params: [ 'provider', 'payload' ] });
var callLogout = rpc.declare({ object: 'burrow', method: 'logout', params: [ 'provider' ] });
var callAccount = rpc.declare({ object: 'burrow', method: 'account', params: [ 'provider' ] });
// A plugin's account calls (contract 2: through its `api`). The page names
// the provider; rpcd takes it for that provider's account while it has only
// one (burrow.uc req_account).
var callDevices = rpc.declare({ object: 'burrow', method: 'devices', params: [ 'provider' ] });
var callRemoveDevice = rpc.declare({ object: 'burrow', method: 'remove_device', params: [ 'provider', 'id' ] });
var callRefreshSession = rpc.declare({ object: 'burrow', method: 'refresh_session', params: [ 'provider' ] });
var callProviderRpc = rpc.declare({
	object: 'burrow', method: 'provider_rpc', params: [ 'provider', 'method', 'args' ]
});
var callProviderRpcWrite = rpc.declare({
	object: 'burrow', method: 'provider_rpc_write', params: [ 'provider', 'method', 'args' ]
});
var callRefreshLocations = rpc.declare({ object: 'burrow', method: 'refresh_locations', params: [ 'provider' ] });
var callRefreshStatus = rpc.declare({ object: 'burrow', method: 'refresh_status', params: [ 'provider' ] });
var callExternalIp = rpc.declare({ object: 'burrow', method: 'external_ip', params: [ 'instance' ] });
// An apply is a key registration over HTTPS and then a real handshake probe
// per candidate server, routinely 20 s and more. Called synchronously it
// would hold the single rpcd worker for that whole time, so the page starts
// the job and watches it; `apply` itself stays in the backend for the CLI.
var callApplyStart = rpc.declare({ object: 'burrow', method: 'apply_start', params: [ 'instance' ] });
var callApplyStatus = rpc.declare({ object: 'burrow', method: 'apply_status' });
var callDisconnect = rpc.declare({ object: 'burrow', method: 'disconnect', params: [ 'instance' ] });
var callRotateNow = rpc.declare({ object: 'burrow', method: 'rotate_now', params: [ 'instance' ] });
// Renews the instance's key registration at the provider now. A reconnect
// would not: it reuses the registration it has.
var callKeyRenew = rpc.declare({ object: 'burrow', method: 'key_renew', params: [ 'instance' ] });
// LuCI's uci.apply() arms a rollback and confirms it from a timer the
// returned promise does not wait for. The long backend apply that follows
// keeps rpcd busy, the confirmation never lands, and the router restores
// /etc/config/burrow from the snapshot: the settings just saved are gone ten
// seconds later. What could lock an admin out is the routing and firewall
// state, which the backend commits itself, outside the transaction, so the
// rollback protected nothing. The page applies without it.
var callUciApply = rpc.declare({
	object: 'uci', method: 'apply', params: [ 'timeout', 'rollback' ]
});
// A provider's own settings are written by burrow itself, which checks each
// one against the provider's declaration and commits them alone. Nothing of
// them is staged in this browser's uci session, so no other save can carry
// them and a refused one leaves nothing behind.
var callSetProviderOptions = rpc.declare({
	object: 'burrow', method: 'set_provider_options', params: [ 'provider', 'values' ]
});
var callCreateInstance = rpc.declare({
	object: 'burrow', method: 'create_instance', params: [ 'instance', 'provider' ]
});
var callDeleteInstance = rpc.declare({
	object: 'burrow', method: 'delete_instance', params: [ 'instance' ]
});

// The contract version this page was written for. A plugin written for
// another one is refused, because its members may mean something else.
var CONTRACT_VERSION = 2;

// Cadence of the apply watcher. The point of the asynchronous apply is to
// leave rpcd free, so the probe stays rare compared to the work it watches.
var APPLY_POLL_MS = 2000;
// Hard ceiling for that watch: a 60 s registration plus a few candidates at
// up to 30 s of handshake verification each. Past four minutes the job is
// wedged, not slow.
var APPLY_TIMEOUT_MS = 240000;
var STATUS_POLL_S = 5;
// The page's tabs, and where this browser remembers the one it showed last.
var TABS = [ 'instances', 'providers' ];
var TAB_KEY = 'burrow.tab';
var REFRESH_POLL_MS = 2000;
var REFRESH_TRIES = 60;

var STYLE = '' +
	'.bw-inline-note{font-style:italic;color:var(--text-color-medium,#666)}' +
	'.bw-inline{display:flex;align-items:center;gap:.75em;flex-wrap:wrap}' +
	'.bw-radio-group{display:flex;align-items:center;gap:1.25em;flex-wrap:wrap;min-height:1.9em}' +
	'.bw-radio-group label{display:inline-flex;align-items:center;gap:.4em;margin:0;font-weight:normal}' +
	'.bw-check{display:inline-flex;align-items:center;gap:.4em;font-weight:normal}' +
	// The hop modes as one segmented control: every mode the provider
	// declares is on screen at once, and the active one is filled.
	'.bw-seg{display:inline-flex;flex-wrap:wrap;max-width:100%;border:1px solid var(--primary-color-medium,#0069d6);border-radius:1.2em;overflow:hidden}' +
	'.bw-seg button{border:0;background:transparent;margin:0;padding:.3em 1.1em;cursor:pointer;font:inherit;color:inherit;line-height:1.3;white-space:nowrap;flex:1 1 auto}' +
	'.bw-seg button+button{border-left:1px solid var(--primary-color-medium,#0069d6)}' +
	'.bw-seg button.active{background:var(--primary-color-medium,#0069d6);color:#fff}' +
	'.bw-pool{display:flex;flex-direction:column;align-items:flex-start;gap:.4em;margin-top:.45em}' +
	'.bw-pool-count{color:var(--text-color-medium,#666);font-size:.9em}' +
	// The pickers open an inline panel; their trigger hides while it is open,
	// so there is never a second "add" control on screen.
	'.bw-pool-wrap{display:block;margin-top:.5em}' +
	// The caret is what makes the trigger read as a dropdown rather than as
	// an ordinary button.
	'.bw-pool-trigger::after{content:" \\25be"}' +
	'.bw-pool-panel{display:block;margin-top:.35em;width:320px;max-width:100%;max-height:340px;overflow:auto;background:var(--background-color-high,#fff);color:var(--text-color-high,inherit);border:1px solid var(--border-color-medium,#ccc);border-radius:.4em;padding:.25em}' +
	'.bw-pool-panel.hidden{display:none}' +
	'.bw-pool-head{display:flex;align-items:center;justify-content:space-between;gap:.5em;padding:.1em .3em .3em;font-weight:600}' +
	'.bw-pool-x{border:0;background:transparent;cursor:pointer;font:inherit;font-weight:700;color:inherit;padding:0 .2em;margin:0}' +
	'.bw-pool-filter{width:100%;box-sizing:border-box;margin:0 0 .3em 0}' +
	// The filter input and the view filters share one row in the panel head:
	// the input keeps the width, a toggle never wraps mid-label.
	'.bw-pool-filterrow{display:flex;align-items:center;flex-wrap:wrap;gap:.3em .6em;margin:0 0 .3em 0}' +
	'.bw-pool-filterrow .bw-pool-filter{margin:0;flex:1 1 8em;width:auto}' +
	'.bw-dns-addrs{font-size:90%;color:var(--text-color-medium,#888);margin-top:.3em}' +
	'.bw-pool-legend{font-size:88%;color:var(--text-color-medium,#888);margin:0 .3em .3em}' +
	'.bw-pool-v6only,.bw-feat{flex:none;white-space:nowrap;font-weight:normal}' +
	'.bw-pool-row{display:flex;align-items:center;gap:.55em;padding:.34em .5em;border-radius:.3em;cursor:pointer;white-space:nowrap;width:100%;box-sizing:border-box}' +
	'.bw-pool-row:hover{background:rgba(0,105,214,.14)}' +
	// A location already in the set, and a note row (no matches, a hidden
	// count), are muted. A chosen server is not: it carries the selection
	// tint and says so in words.
	'.bw-pool-row.is-in{opacity:.55}' +
	'.bw-pool-row.is-chosen{background:rgba(0,105,214,.14)}' +
	'.bw-chosen{color:var(--primary-color-medium,#0069d6);font-weight:600;flex:none;white-space:nowrap}' +
	'.bw-pool-row .grow{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis}' +
	'.bw-pool-row .box{font-weight:700;width:1.15em;text-align:center;flex:none}' +
	'.bw-pool-remove{color:var(--error-color-medium,#c0392b);font-weight:600}' +
	'.bw-pool-remove:hover{background:rgba(192,57,43,.12)}' +
	'.bw-pool-sep{border-top:1px solid var(--border-color-medium,#ddd);margin:.25em 0}' +
	// The location accordion, scoped to its own panel so the server picker's
	// rows keep the base .bw-pool-row look. Each row is two cells: the hit
	// cell (a checkbox and its label) takes the width and does the selecting,
	// the expand cell opens the country's cities inline.
	'.bw-pool-acc{width:100%;max-width:460px}' +
	'.bw-pool-acc .bw-acc-row{display:flex;align-items:stretch;gap:0;padding:0}' +
	'.bw-pool-acc .bw-acc-row:hover{background:transparent}' +
	'.bw-pool-acc .bw-acc-row.bw-acc-open{background:rgba(0,105,214,.08)}' +
	'.bw-pool-acc .bw-acc-hit{flex:1;min-width:0;display:flex;align-items:center;gap:.55em;padding:.34em .5em;border-radius:.3em;cursor:pointer;white-space:nowrap;margin:0;font-weight:normal}' +
	'.bw-pool-acc .bw-acc-hit:hover{background:rgba(0,105,214,.14)}' +
	// The metadata (load dot and figure, server count, IPv6 count) is a
	// sibling of the name, never inside it: .grow alone flexes and
	// ellipsises, so a long country name can never eat these.
	'.bw-pool-acc .bw-acc-meta{flex:none;display:flex;align-items:center;gap:.4em;color:var(--text-color-medium,#888);font-variant-numeric:tabular-nums}' +
	'.bw-pool-acc .bw-acc-exp{flex:none;width:34px;padding:0;align-self:stretch;display:flex;align-items:center;justify-content:center;border-left:1px solid var(--border-color-medium,#ddd);color:var(--text-color-medium,#888);font-weight:700;cursor:pointer}' +
	'.bw-pool-acc .bw-acc-exp:hover{background:rgba(0,105,214,.14)}' +
	'.bw-acc-city .bw-acc-hit{padding-left:2.1em}' +
	'.bw-pool-acc .bw-acc-city .bw-acc-exp{cursor:default}' +
	'.bw-pool-acc .bw-acc-city .bw-acc-exp:hover{background:transparent}' +
	// Server picker: the same panel, plus a load dot, a group header per
	// country and the quick "Automatic" and "Lowest load" rows at the top.
	'.bw-srv-trigger{max-width:100%;overflow:hidden;text-overflow:ellipsis;text-align:left}' +
	'.bw-srv-x{border:0;background:transparent;cursor:pointer;font:inherit;font-weight:700;color:inherit;padding:0 .2em;margin:0 0 0 .3em}' +
	'.bw-dot{display:inline-block;width:.7em;height:.7em;border-radius:50%;flex:none}' +
	'.bw-dot-lo{background:var(--success-color-medium,#3c8c3c)}' +
	'.bw-dot-mid{background:var(--warn-color-medium,#c79100)}' +
	'.bw-dot-hi{background:var(--error-color-medium,#c0392b)}' +
	'.bw-srv-load{color:var(--text-color-medium,#888);font-variant-numeric:tabular-nums;flex:none}' +
	'.bw-srv-cur{color:var(--success-color-medium,#3c8c3c);font-weight:600;flex:none}' +
	// A feature tag: muted and theme-driven.
	'.bw-badge{flex:none;font-size:85%;color:var(--text-color-medium,#888);white-space:nowrap}' +
	// The IPv6 mark is boxed, unlike the feature tags: it decides what
	// happens to a client's traffic. Muted all the same, because it marks a
	// capability, not a state.
	'.bw-srv-v6{flex:none;font-size:78%;font-weight:600;line-height:1.5;' +
		'padding:0 .3em;border:1px solid var(--border-color-medium,#ccc);' +
		'border-radius:3px;color:var(--text-color-medium,#888);white-space:nowrap}' +
	// A server row is the dot, the name with its tags, and the load. The
	// tags follow the name on its line while they fit and wrap under it as
	// a group when they do not; the name itself wraps rather than being
	// cut, because it is what tells two servers of one city apart.
	'.bw-srv-panel{width:26em}' +
	'.bw-pool-row.bw-srv-row{align-items:flex-start;white-space:normal}' +
	'.bw-srv-row .bw-dot{margin-top:.35em}' +
	'.bw-srv-main{flex:1;min-width:0;display:flex;flex-wrap:wrap;align-items:center;gap:.1em .6em}' +
	'.bw-srv-name{min-width:0;overflow-wrap:anywhere}' +
	'.bw-srv-meta{display:flex;flex-wrap:wrap;align-items:center;gap:.1em .6em}' +
	'.bw-srv-meta:empty{display:none}' +
	'.bw-feat-row{display:flex;flex-wrap:wrap;gap:.2em 1.1em;margin:0 0 .35em .1em}' +
	'.bw-tagline{flex:none;color:var(--text-color-medium,#888);white-space:nowrap}' +
	'.bw-srv-grp{font-weight:600;padding:.35em .5em .15em;color:var(--text-color-medium,#888)}' +
	// The quick rows wrap rather than cut their words: on a phone the box,
	// the label and "selected" do not fit one line.
	'.bw-pool-row.bw-srv-quick{font-weight:600;white-space:normal}' +
	// Plain flex rows (no LuCI .table classes), so the theme's responsive
	// table stacking never applies; wraps naturally down to about 340px.
	'.bw-inst-row{display:flex;align-items:center;gap:.8em;padding:.55em .3em;border-bottom:1px solid var(--border-color-medium,#ccc);cursor:pointer}' +
	'.bw-inst-row:last-child{border-bottom:none}' +
	// The selected row is the one the form below edits: tinted, and its
	// action cell says so in words where the other rows offer Edit.
	'.bw-inst-row.bw-inst-sel{background:rgba(0,105,214,.14)}' +
	'.bw-inst-editing{font-weight:600;white-space:nowrap}' +
	'.bw-inst-act{display:flex;gap:.35em;align-items:center}' +
	'.bw-form-head{margin:1.2em 0 .2em}' +
	'.bw-inst-info{display:flex;flex-wrap:wrap;align-items:center;gap:.25em .8em;flex:1;min-width:0}' +
	'.bw-inst-name{font-weight:bold}' +
	'.bw-inst-dim{color:var(--text-color-medium,#666);font-size:.92em}' +
	'.bw-inst-act{flex:none;margin-left:auto}' +
	// A select sized to its longest option, never wider than its column:
	// a value cut by the select's own width cannot be confirmed.
	'select.bw-fit{width:auto;max-width:100%}' +
	'details.bw-advanced>summary{cursor:pointer;font-weight:700;padding:.3em 0}' +
	// A disabled Continue button has to look unavailable.
	'button.bw-login-go[disabled]{opacity:.55;cursor:not-allowed}' +
	'.bw-state-note{font-size:90%;opacity:.85;margin-top:.35em}' +
	'.bw-acct-warn{border-color:var(--warn-color-medium,#c79100)}' +
	// The Providers tab: one row per provider, as plain flex rows like the
	// instances (no LuCI .table classes, so the theme never stacks them its
	// own way). The row is the expander with the light and the name, the
	// state and the count, and the actions; the detail opens under it.
	'.bw-prov{border-bottom:1px solid var(--border-color-medium,#ccc)}' +
	'.bw-prov:last-child{border-bottom:none}' +
	'.bw-prov-row{display:flex;align-items:center;gap:.4em .8em;padding:.45em .3em;min-height:2.2em}' +
	'.bw-prov-exp{display:flex;align-items:center;gap:.5em;flex:none;cursor:pointer;padding:.1em .2em}' +
	'.bw-prov-chev{width:1em;text-align:center;color:var(--text-color-medium,#888);font-weight:700}' +
	'.bw-prov-name{font-weight:bold}' +
	'.bw-prov-info{display:flex;flex-wrap:wrap;align-items:center;gap:.1em .8em;flex:1;min-width:0}' +
	'.bw-prov-state{min-width:0;overflow-wrap:break-word}' +
	'.bw-prov-attn{font-weight:600}' +
	'.bw-prov-count{color:var(--text-color-medium,#666);font-size:.92em;white-space:nowrap}' +
	'.bw-prov-act{flex:none;margin-left:auto;display:flex;flex-wrap:wrap;gap:.35em;justify-content:flex-end}' +
	'.bw-prov-act .cbi-button{margin:0}' +
	'.bw-prov-detail{padding:.1em .3em .8em 2.2em}' +
	'.bw-prov-line{font-size:92%;margin:.2em 0 .4em}' +
	'.bw-prov-more{margin-top:.8em;color:var(--text-color-medium,#666);font-size:92%}' +
	'.bw-prov-save{margin-top:.6em}' +
	// Narrow, a row stacks the way the instances rows wrap: the name, then
	// its state and count, then the actions, each on a line of its own and
	// all on the left edge, where the detail starts too.
	'@media (max-width:33.99em){.bw-prov-row{flex-wrap:wrap}' +
		'.bw-prov-info{flex-basis:100%}' +
		'.bw-prov-act{margin-left:0;justify-content:flex-start}' +
		'.bw-prov-detail{padding-left:.3em}}' +
	// A line about a provider that needs the user, on the Instances tab.
	'.bw-attn{display:flex;align-items:center;flex-wrap:wrap;gap:.4em .8em}' +
	'.bw-attn-text{flex:1 1 16em;min-width:0}' +
	'.bw-attn .cbi-button{margin:0}' +
	'.bw-led{display:inline-block;width:.7em;height:.7em;border-radius:50%;flex:none}' +
	'.bw-led-ok{background:var(--success-color-medium,#3c8c3c)}' +
	'.bw-led-warn{background:var(--warn-color-medium,#c79100)}' +
	'.bw-led-bad{background:var(--error-color-medium,#c0392b)}' +
	'.bw-err{color:var(--error-color-medium,#c0392b);font-weight:bold;margin-bottom:.6em}' +
	'.bw-field{margin-bottom:.9em}' +
	'.bw-field label{display:block;margin-bottom:.3em;font-weight:bold}' +
	'.bw-field input,.bw-field select{width:100%;box-sizing:border-box}' +
	// The layout rule for this page: never rely on flex-wrap for a "text +
	// action" pair. An explicit grid where only the text column flexes, with
	// min-width:0 carried all the way up. A flex item defaults to
	// min-width:auto, so the min-content width of a nowrap descendant
	// propagates outward until something stops it.
	//
	// The root cause of the horizontal scroll on phones: a <fieldset> carries
	// a UA default of min-width:min-content, so .cbi-section could not shrink
	// below the widest nowrap thing inside it and dragged the document along.
	'fieldset.cbi-section{min-width:0}' +
	'.cbi-value-field,.bw-pool-wrap,.bw-pool-panel,.bw-sel{min-width:0}' +
	'.bw-card{border-radius:6px;padding:.6em .8em;margin-bottom:.9em;' +
		'border:1px solid var(--border-color-medium,#444)}' +
	// led, label, detail, primary actions, secondary actions. The detail is
	// the only column allowed to flex, so the header can never break onto a
	// second row. Five columns, because a fifth item on a four-column
	// template wraps to a second row.
	'.bw-line{display:grid;grid-template-columns:auto auto minmax(0,1fr) auto auto;' +
		'align-items:center;gap:.35em .5em;min-height:1.9em}' +
	// The detail wraps rather than being cut: on a phone the cut part was
	// the location of the tunnel or the date of the session. Narrow, it takes
	// a line of its own under the label and the actions, the full width of
	// the card, so it wraps between words and not inside an address.
	'.bw-line .bw-grow{min-width:0;overflow-wrap:break-word}' +
	'@media (max-width:33.99em){.bw-line .bw-grow{grid-row:2;grid-column:1/-1}}' +
	'.bw-line-label{font-weight:700;white-space:nowrap}' +
	'.bw-acts{display:flex;gap:.35em;align-items:center;justify-self:end}' +
	// Secondary actions are hidden only where they do not fit. The More
	// button is the narrow-screen fallback: with room, every action is one
	// click.
	'.bw-sec{display:none;gap:.35em;align-items:center;justify-self:end}' +
	'.bw-card.bw-acts-open .bw-sec{display:flex;grid-column:1/-1;' +
		'flex-wrap:wrap;justify-content:flex-end}' +
	'.bw-kebab{margin:0}' +
	'@media (min-width:34em){.bw-sec{display:flex}' +
		'.bw-card.bw-acts-open .bw-sec{grid-column:auto;flex-wrap:nowrap}' +
		'.bw-kebab{display:none}}' +
	// Facts as labelled pairs. Narrow: one column, and the values may wrap,
	// because an IPv4 address has no space to wrap at and a narrower column
	// can only cut it. Wide: they flow and stay on one line.
	'.bw-facts{display:grid;grid-template-columns:minmax(0,1fr);' +
		'gap:.1em .9em;margin-top:.4em;font-size:92%}' +
	'@media (min-width:34em){.bw-facts{display:flex;flex-wrap:wrap;gap:.1em 1.5em}' +
		'.bw-facts .bw-fact span{white-space:nowrap}}' +
	'.bw-fact{display:flex;gap:.4em;min-width:0}' +
	'.bw-fact b{font-weight:600;color:var(--text-color-medium,#888);flex:none}' +
	'.bw-fact span{min-width:0;overflow:hidden;text-overflow:ellipsis}' +
	'details.bw-more{margin-top:.45em}' +
	'details.bw-more>summary{cursor:pointer;color:var(--text-color-medium,#888);font-size:90%}' +
	// A select with a button beside it: the select is the only column that
	// may shrink, and the button never wraps.
	'.bw-verrow{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:.4em;' +
		'align-items:center;margin-top:.4em}' +
	'.bw-verrow select{min-width:0;width:100%}' +
	'.bw-verrow button{white-space:nowrap;margin:0}' +
	// The selected locations, as an aligned list. 460px matches the picker
	// directly below it; a wide screen raises the cap, because a name
	// ellipsised while empty space sits beside it is the mistake this list
	// was built to fix.
	'.bw-sel{margin-top:.45em;max-width:460px;border-radius:.4em;' +
		'border:1px solid var(--border-color-medium,#888)}' +
	'.bw-selrow{display:grid;grid-template-columns:auto minmax(0,1fr) auto auto;' +
		'gap:.5em;align-items:center;padding:.3em .5em;cursor:pointer;' +
		'border-bottom:1px solid var(--border-color-medium,#888)}' +
	'.bw-selrow:last-child{border-bottom:0}' +
	'.bw-selrow:hover{background:rgba(0,105,214,.14)}' +
	'.bw-selrow .bw-selname{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}' +
	'.bw-selrow .bw-seldetail{color:var(--text-color-medium,#888);font-size:88%;white-space:nowrap}' +
	'.bw-selrow .bw-selx{border:0;background:transparent;font:inherit;font-weight:700;' +
		'cursor:pointer;padding:0 .25em;margin:0;color:var(--error-color-medium,#c0392b)}' +
	'.bw-selrow .bw-selx:hover{background:rgba(192,57,43,.14);border-radius:.25em}' +
	'@media (min-width:34em){.bw-sel{max-width:640px}}' +
	// A dashed row is a saved location the server list does not know: it
	// will never be connected to, and it has to stay visible to be removed.
	'.bw-selrow.bw-sel-stale{border-style:dashed;border-width:1px;' +
		'border-color:var(--warn-color-medium,#c79100)}' +
	'.bw-sel-stale .bw-selname{font-style:italic;color:var(--text-color-medium,#888)}' +
	'.bw-flag{flex:none}' +
	// A code with no flag: the code itself, set as a badge, so the flag
	// column keeps its width and nothing looks like a missing picture.
	'.bw-flag-code{font-size:76%;font-weight:600;line-height:1.6;' +
		'padding:0 .28em;border-radius:3px;border:1px solid var(--border-color-medium,#888);' +
		'color:var(--text-color-medium,#888)}' +
	// Every row that acts is a real <button> or <label>: Tab reaches it,
	// Enter or Space activates it, and the browser draws the focus ring. The
	// theme styles bare buttons heavily, so each is reset to look like the
	// row it is. The outline is deliberately not reset. Nor is the theme's
	// word-break:break-all on buttons kept: a row that wraps would split its
	// words anywhere ("locati ons"); a server name that cannot otherwise fit
	// has overflow-wrap of its own.
	'.bw-rowbtn{appearance:none;-webkit-appearance:none;border:0;background:transparent;' +
		'color:inherit;font:inherit;line-height:inherit;text-align:left;margin:0;' +
		'box-shadow:none;border-radius:inherit;min-width:0;word-break:normal}' +
	// :focus first, then withdrawn for pointer focus. A browser too old for
	// :focus-visible drops the second rule and keeps the ring on every focus,
	// the wrong trade-off in the safe direction.
	'.bw-rowbtn:focus,.bw-selx:focus,.bw-pool-x:focus,.bw-srv-x:focus,.bw-seg button:focus,' +
		'.bw-more-summary:focus{outline:2px solid var(--primary-color-medium,#0069d6);' +
		'outline-offset:-2px}' +
	'.bw-rowbtn:focus:not(:focus-visible),.bw-selx:focus:not(:focus-visible),' +
		'.bw-pool-x:focus:not(:focus-visible),.bw-srv-x:focus:not(:focus-visible),' +
		'.bw-seg button:focus:not(:focus-visible),' +
		'.bw-more-summary:focus:not(:focus-visible){outline:none}' +
	'.bw-rowbtn[disabled]{cursor:default}' +
	// The picked-location name is the keyboard handle for its row, so it is a
	// button; it still lays out as the one ellipsising grid cell.
	'button.bw-selname{display:block;width:100%;padding:0}' +
	'.hidden{display:none!important}';

// Country names come from the browser: providers send ISO codes only.
var regionNames = null;

// Every officially assigned ISO 3166-1 alpha-2 code, in the lower case the
// server lists use. Unicode's flag sequences are keyed on exactly this list,
// so it is also the set of codes that can be drawn as a flag at all; see
// countryFlag(). Shipped as a string and split once, because 249 array
// literals cost more source than they save.
var FLAG_CODES =
	'ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi ' +
	'bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn ' +
	'co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk ' +
	'fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm ' +
	'hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn ' +
	'kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ' +
	'ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np ' +
	'nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw ' +
	'sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf ' +
	'tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi ' +
	'vn vu wf ws ye yt za zm zw';
var flagCodes = null;

// ── putting text on the page ─────────────────────────────────────────────
//
// LuCI's DOM.append() (luci.js) has two branches and they are not
// interchangeable:
//
//   ARRAY  -> every non-element member becomes document.createTextNode(...)
//   SCALAR -> node.innerHTML = `${children}`
//
// dom.content() delegates to append(), and E()/DOM.create() calls append()
// with its third argument, so `E('p', {}, s)` and `dom.content(el, s)` both
// parse `s` as HTML. A message containing `linux-vpn-gtk@<version>` loses
// `<version>` to a phantom tag, and every message that came from a provider,
// from uci or from the user is markup in the router's admin page.
//
// nodes() wraps a child so it always lands as text. Arrays, elements and the
// function form pass through, which is what lets it sit on every E() and
// dom.content() call in this file. A test renders the whole page and fails
// if anything reached innerHTML. Plugins get it as api.nodes.
function nodes(v) {
	if (v == null)
		return [];
	// What LuCI's own dom.elem() accepts as an element, the same test
	// append() applies when it picks its branch.
	if (Array.isArray(v))
		return v;
	if (typeof v === 'object' && 'nodeType' in v)
		return v;
	// append() calls a function with the target node and appends its result
	// recursively, so the result goes back through here.
	if (typeof v === 'function')
		return function (node) { return nodes(v(node)); };
	// Everything else becomes text, including a boxed `new String(markup)`:
	// it is an object, not an element, and would otherwise reach innerHTML.
	return [ '' + v ];
}

// Day and month only: a provider's state line has to stay short beside its
// actions; the full stamp is in the tooltip.
function fmtDay(epoch) {
	if (!epoch)
		return '?';
	var d = new Date(epoch * 1000);
	try {
		return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
	} catch (e) {
		return d.toLocaleDateString();
	}
}

// A point in time in the reader's locale, to the minute: seconds and a
// raw ISO stamp say nothing a person acts on. `t` is epoch seconds or an
// ISO string; null when it cannot be read.
function fmtStamp(t) {
	var ms = (typeof t === 'number') ? t * 1000 : Date.parse(t);
	if (!isFinite(ms))
		return null;
	var d = new Date(ms);
	try {
		return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
	} catch (e) {
		return d.toLocaleString();
	}
}

// The time of day in the reader's locale, to the minute.
function fmtTime(epoch) {
	var d = new Date(epoch * 1000);
	try {
		return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
	} catch (e) {
		return d.toLocaleTimeString();
	}
}

// An option's `pattern` arrives as the source text of a ucode regexp
// ("/^...$/" with optional flags). null when it is absent or unusable.
// ucode writes that source escaped the way it escapes a string (a backslash
// doubled, a quote escaped: /a\.b/ arrives as "/a\\.b/"), so it is read back
// the same way before it becomes a pattern; taken as it is, every escape in
// it would mean something else.
function patternOf(src) {
	if (typeof src !== 'string')
		return null;
	var m = /^\/(.*)\/([a-z]*)$/.exec(src);
	try {
		return m ? new RegExp(JSON.parse('"' + m[1] + '"'), m[2].replace(/[^ims]/g, ''))
			: new RegExp(src);
	} catch (e) {
		return null;
	}
}

return view.extend({
	viewId: 'burrow-overview',

	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	// The rpc declarations, reachable from tests and plugins.
	CONTRACT_VERSION: CONTRACT_VERSION,

	load: function () {
		return Promise.all([
			uci.load('burrow'),
			callProviders().catch(function () { return { providers: [] }; }),
			callInstances().catch(function () { return { instances: [] }; })
			// The account calls are not here: each is a live round trip to the
			// provider, and it would sit in the critical path of every page
			// load. They are made after render and the cards update.
		]).then(L.bind(function (r) {
			var list = (r[1] && Array.isArray(r[1].providers)) ? r[1].providers : [];
			return Promise.all(list.map(L.bind(this.loadProvider, this))).then(function (provs) {
				return { providers: provs, instances: (r[2] && r[2].instances) || [] };
			});
		}, this)).then(L.bind(function (data) {
			var first = data.instances.length ? data.instances[0] : null;
			var pid = first ? (first.provider || '') : '';
			// An instance without a provider (a fresh install's 'main') with
			// exactly one usable provider installed: that one is the form's
			// choice from the start, as the provider select shows it.
			if (!pid) {
				var usable = data.providers.filter(function (p) {
					return !p.unavailable && p.caps && p.plugin;
				});
				if (usable.length === 1)
					pid = data.formProvider = usable[0].id;
			}
			if (!pid)
				return data;
			return callLocations(pid).catch(function () { return { available: false }; })
				.then(function (loc) {
					data.locations = loc || {};
					data.locationsFor = pid;
					return data;
				});
		}, this));
	},

	// One installed provider: its rpcd description, its plugin and its
	// session. A provider the backend cannot load, or whose plugin is missing
	// or written for another contract version, is kept with the reason, so
	// the page can say why it cannot be used rather than leave it out.
	loadProvider: function (p) {
		var rec = {
			id: p.id, name: p.name || p.id, caps: p.capabilities || null,
			rpc: p.rpc || [], contract_version: p.contract_version,
			unavailable: !!p.unavailable, problems: p.problems || [],
			plugin: null, pluginProblem: null, session: null
		};
		if (rec.unavailable || !rec.caps)
			return Promise.resolve(rec);
		var plugin = (L.require ? L.require('burrow.provider.' + p.id) : Promise.reject(new Error('no loader')))
			.then(function (pl) {
				if (!pl || pl.contract_version !== rec.contract_version || rec.contract_version !== CONTRACT_VERSION) {
					rec.pluginProblem = 'version';
					return null;
				}
				return pl;
			}, function () {
				rec.pluginProblem = 'missing';
				return null;
			});
		var session = callSessionState(p.id).catch(function () { return null; });
		return Promise.all([ plugin, session ]).then(function (r) {
			rec.plugin = r[0];
			rec.session = (r[1] && !r[1].error) ? r[1] : null;
			return rec;
		});
	},

	// ── providers ────────────────────────────────────────────────────────

	// The provider the form is about: the selected instance's, or the one
	// picked in the form for an instance that has none yet.
	providerId: function () {
		if (this.formProvider)
			return this.formProvider;
		var p = uci.get('burrow', this.instance, 'provider');
		if (p)
			return p;
		return ((this.status || {}).provider) || '';
	},

	// The form's provider choice for the selected instance when the form is
	// built from uci: none for an instance that has one saved, and for one
	// that has none, the only usable provider when exactly one is
	// installed. A select with a single option has nothing to change, so
	// the choice it shows has to be the form's state from the start, or
	// the shipped providerless 'main' could never be configured.
	defaultFormProvider: function () {
		if (uci.get('burrow', this.instance, 'provider'))
			return '';
		var ids = this.creatableProviders();
		return (ids.length === 1) ? ids[0] : '';
	},

	prov: function (id) {
		var pid = (id === undefined) ? this.providerId() : id;
		return (this.providers || {})[pid] || null;
	},

	// A provider that can be used from this page: loaded by the backend and
	// with a matching plugin.
	usable: function (id) {
		var p = this.prov(id);
		return !!(p && !p.unavailable && p.caps && p.plugin);
	},

	caps: function (id) {
		var p = this.prov(id);
		return (p && p.caps) || { login: 'none', hop_modes: [], ipv6: 'none', dns: [],
			features: [], options: [], servers_need_login: false };
	},

	plugin: function (id) {
		var p = this.prov(id);
		return (p && p.plugin) || null;
	},

	providerLabel: function (id) {
		var p = this.prov(id);
		if (!p)
			return id || '';
		return (p.plugin && p.plugin.label) || p.name || p.id;
	},

	providerOrder: function () {
		return (this.providerIds || []).slice();
	},

	// The plugin's label for a hop mode, a feature or a DNS variant, falling
	// back to the id: a plugin that forgot one still leaves a usable page.
	hopLabel: function (id) {
		var pl = this.plugin();
		var h = pl && pl.hopModes && pl.hopModes[id];
		return (h && h.label) || id;
	},

	hopDescription: function (id) {
		var pl = this.plugin();
		var h = pl && pl.hopModes && pl.hopModes[id];
		return (h && h.description) || '';
	},

	featureInfo: function (id) {
		var pl = this.plugin();
		var f = pl && pl.features && pl.features[id];
		return { label: (f && f.label) || id, badge: (f && (f.badge || f.label)) || id };
	},

	// The features a server row may show and the panel may filter by: only
	// those the provider declares. A tag outside the declaration is ignored,
	// because nothing says what it means.
	declaredFeatures: function () {
		var f = this.caps().features;
		return Array.isArray(f) ? f : [];
	},

	hopModes: function () {
		var m = this.caps().hop_modes;
		return Array.isArray(m) ? m : [];
	},

	hopInfo: function (id) {
		var found = null;
		this.hopModes().forEach(function (m) {
			if (m.id === id)
				found = m;
		});
		return found;
	},

	hopMode: function () {
		if (this.hopValue && this.hopInfo(this.hopValue))
			return this.hopValue;
		var m = this.hopModes();
		return m.length ? m[0].id : '';
	},

	// Whether IPv6 can be routed into the tunnel in hop mode `id` at all: the
	// provider has IPv6 somewhere and the mode carries it.
	modeIpv6: function (id) {
		var c = this.caps();
		if (c.ipv6 !== 'per_server' && c.ipv6 !== 'all')
			return false;
		var m = this.hopInfo(id === undefined ? this.hopMode() : id);
		return !!(m && m.ipv6 === true);
	},

	// Whether the IPv6 question is decided per server, which is the only case
	// where badges, the "IPv6 only" view filter and the requirement mean
	// anything: with 'all' every server qualifies, with 'none' none does.
	perServerV6: function () {
		return this.caps().ipv6 === 'per_server';
	},

	// ── small helpers ────────────────────────────────────────────────────

	statusOf: function (name) {
		var found = null;
		(this.instances || []).forEach(function (st) {
			if (st.instance === name)
				found = st;
		});
		return found;
	},

	// An instance that exists but is switched off reads as "disabled" rather
	// than whatever its last tunnel state happened to be.
	dispState: function (s) {
		if (s && s.configured && s.enabled === false)
			return 'disabled';
		return (s && s.state) || 'not_configured';
	},

	stateInfo: function (state) {
		var map = {
			connected:      { label: _('Connected'),      color: 'var(--success-color,#2d8f4e)' },
			connecting:     { label: _('Connecting'),     color: 'var(--warning-color,#b8860b)' },
			degraded:       { label: _('Degraded'),       color: 'var(--warning-color,#b8860b)' },
			disconnected:   { label: _('Disconnected'),   color: 'var(--error-color,#c0392b)' },
			disabled:       { label: _('Disabled'),       color: 'var(--text-color-medium,#666)' },
			error:          { label: _('Error'),          color: 'var(--error-color,#c0392b)' },
			not_configured: { label: _('Not configured'), color: 'var(--text-color-medium,#666)' }
		};
		return map[state] || { label: _('Unknown'), color: 'var(--text-color-medium,#666)' };
	},

	// How long ago the last handshake was, as a value. Anything but a fresh
	// handshake is in minutes; "1 minute" is spelled out.
	fmtHandshake: function (sec) {
		if (sec == null)
			return null;
		if (sec < 90)
			return (sec == 1) ? _('1 second ago') : _('%d seconds ago').format(sec);
		var min = Math.floor(sec / 60);
		return (min == 1) ? _('1 minute ago') : _('%d minutes ago').format(min);
	},

	// Display names for the country/city pair the tunnel reports. The city
	// name only exists in the locations tree, so a missing tree falls back to
	// the raw 'cc-city' code rather than dropping the city.
	locationNames: function (cc, cityCode) {
		var countries = Array.isArray((this.locations || {}).countries)
			? this.locations.countries : [];
		var city = cityCode || '';
		countries.forEach(function (c) {
			if (c.code !== cc)
				return;
			(c.cities || []).forEach(function (ct) {
				if (ct.code === cityCode)
					city = ct.name || cityCode;
			});
		});
		return [ cc ? this.countryLabel(cc) : '', city ];
	},

	// The flag of a country code, or '' when Unicode has none for it.
	//
	// Unicode assigns a regional-indicator sequence only to codes that name
	// a country; any other pair renders as the white flag with a question
	// mark, which reads as a broken picture rather than as "unknown". So
	// only assigned codes become a flag. Providers already map their own
	// non-ISO codes (Proton's UK is gb by the time it gets here, contract
	// §7); a code nobody maps, such as Kosovo's XK or whatever a user typed
	// for a WireGuard server, gets the honest fallback of flagNode().
	countryFlag: function (code) {
		if (typeof code !== 'string' || !/^[A-Za-z]{2}$/.test(code))
			return '';
		var cc = code.toUpperCase();
		if (flagCodes === null)
			flagCodes = new Set(FLAG_CODES.split(' '));
		if (!flagCodes.has(cc.toLowerCase()))
			return '';
		return String.fromCodePoint(
			0x1F1E6 + (cc.charCodeAt(0) - 65),
			0x1F1E6 + (cc.charCodeAt(1) - 65));
	},

	// What goes in a flag column: the flag where Unicode has one, otherwise
	// the code itself in a small badge. A blank cell in a column of flags
	// reads as a font that failed to load, and the code is exactly what the
	// server list said, so nothing is invented.
	flagNode: function (code) {
		var f = this.countryFlag(code);
		if (f)
			return E('span', { class: 'bw-flag', 'aria-hidden': 'true' }, nodes(f));
		var raw = String(code == null ? '' : code).toUpperCase();
		return E('span', { class: 'bw-flag bw-flag-code',
			title: _('Unicode has no flag for this country code') },
			nodes(raw || '??'));
	},

	// Localized country name for an ISO code, falling back to the code.
	countryLabel: function (code) {
		var cc = String(code || '').toUpperCase();
		if (!cc)
			return '';
		if (regionNames === null) {
			try {
				regionNames = new Intl.DisplayNames([ window.navigator.language || 'en' ],
					{ type: 'region' });
			} catch (e) {
				regionNames = false;
			}
		}
		if (!regionNames)
			return cc;
		try {
			return regionNames.of(cc) || cc;
		} catch (e) {
			return cc;
		}
	},

	// ── instances ────────────────────────────────────────────────────────

	// Instances of different providers live side by side: every instance has
	// its own key, interface and schedule, and the provider's account is
	// shared by all of that provider's instances.
	updateInstancesTable: function () {
		if (!this.instancesNode)
			return;
		var rows = [];
		var several = this.providerOrder().length > 1;

		(this.instances || []).forEach(L.bind(function (st) {
			var info = this.stateInfo(this.dispState(st));
			var selected = (st.instance === this.instance);
			var r = st.rotation || {};
			var next = '';
			if (r.enabled && r.next_run)
				next = _('next rotation %s').format(fmtTime(r.next_run));
			else if (r.enabled)
				next = _('rotation on schedule');
			var pid = st.provider || uci.get('burrow', st.instance, 'provider') || '';

			rows.push(E('div', {
				class: 'bw-inst-row' + (selected ? ' bw-inst-sel' : ''),
				click: L.bind(this.selectInstance, this, st.instance)
			}, nodes([
				E('div', { class: 'bw-inst-info' }, nodes([
					E('button', { type: 'button', class: 'bw-rowbtn bw-inst-name',
						'aria-current': selected ? 'true' : 'false',
						'data-bw-focus': 'inst:' + st.instance,
						click: L.bind(function (ev) {
							ev.stopPropagation();
							this.selectInstance(st.instance);
						}, this) }, nodes(st.instance)),
					E('span', { style: 'color:' + info.color }, nodes(info.label)),
					(several || !pid) ? E('span', { class: 'bw-inst-dim bw-inst-prov' },
						nodes(pid ? this.providerLabel(pid) : _('no provider'))) : '',
					st.gateway ? E('span', {}, nodes(st.gateway)) : '',
					next ? E('span', { class: 'bw-inst-dim' }, nodes(next)) : ''
				])),
				// The selected row says it is the one being edited; the
				// others offer Edit, so the row reads as something to choose.
				E('span', { class: 'bw-inst-act' }, nodes([
					selected
						? E('span', { class: 'bw-inst-editing' }, nodes(_('Editing')))
						: E('button', { type: 'button', class: 'cbi-button cbi-button-edit',
							'data-bw-focus': 'edit:' + st.instance,
							click: L.bind(function (ev) {
								ev.stopPropagation();
								return this.selectInstance(st.instance)
									.then(L.bind(this.focusFormHeading, this, st.instance));
							}, this) }, nodes(_('Edit'))),
					// main cannot be deleted, only returned to its defaults:
					// the label says which of the two this button does.
					E('button', {
						class: 'cbi-button cbi-button-remove',
						'data-bw-focus': 'del:' + st.instance,
						title: st.instance === 'main'
							? _('Removes the key registration and returns every setting of main to its default')
							: _('Deletes the instance, its tunnel and its settings'),
						click: L.bind(this.showDeleteInstanceModal, this, st.instance)
					}, nodes(st.instance === 'main' ? _('Reset settings') : _('Delete')))
				]))
			])));
		}, this));

		// The status poll rebuilds the table every few seconds: a control
		// that had the keyboard gets it back.
		this.repaintKeepingFocus(this.instancesNode, L.bind(function () {
			dom.content(this.instancesNode, nodes(E('fieldset', { class: 'cbi-section' }, nodes([
				E('legend', {}, nodes(_('VPN instances'))),
				E('div', { class: 'cbi-section-node' }, nodes([
					E('div', {}, nodes(rows)),
					E('div', { style: 'margin-top:.6em' }, nodes([
						E('button', {
							class: 'cbi-button cbi-button-add',
							'data-bw-focus': 'add-instance',
							click: L.bind(this.showAddInstanceModal, this)
						}, nodes(_('Add instance')))
					]))
				]))
			]))));
		}, this));
	},

	selectInstance: function (name) {
		if (name === this.instance)
			return Promise.resolve();
		if (this._dirty && !window.confirm(_('Discard unsaved changes?')))
			return Promise.resolve();
		this.instance = name;
		this.formProvider = this.defaultFormProvider();
		this._dirty = false;
		if (this.saveBtn)
			this.saveBtn.disabled = true;
		if (this.discardBtn)
			this.discardBtn.disabled = true;
		this.status = this.statusOf(name) || {};
		// The public IP belongs to the tunnel just left.
		this.forgetExternalIp();
		this.updateInstancesTable();
		this.updateStatusBand();
		// The form is retargeted: a Discard, Save or Delete still pending for
		// the previous one must not act on this one. The rebuild below needs
		// no ticket of its own: ensureLocations() answers whether it is
		// still current.
		this.formTicket();
		var loading = this.ensureLocations();
		// Until the new instance's form is built the previous one must not
		// stay on screen: an edit there, or a Save, would write the previous
		// instance's widgets into this one.
		this.showFormLoading();
		return loading.then(L.bind(function (current) {
			if (!current)
				return;
			dom.content(this.formNode, nodes(this.buildFormSections()));
		}, this));
	},

	// What the form area shows while the form of a new target is on its way.
	// A Save is refused meanwhile (saveProblem): there are no widgets to
	// collect, and collecting none would write defaults over the instance.
	showFormLoading: function () {
		this._formLoading = true;
		if (this.formNode)
			dom.content(this.formNode, nodes(E('p', { class: 'bw-inline-note bw-form-loading' },
				nodes(_('Loading the settings of this instance…')))));
	},

	// ── the locations tree ───────────────────────────────────────────────
	//
	// Three paths ask rpcd for a provider's tree and put it on the page:
	// ensureLocations() (switching instance or provider, discard, delete),
	// afterLogin() and handleRefreshLocations(). They share one ordering:
	// every request takes a number when it is sent, and an answer is put in
	// place only when no later request's answer is already there and the
	// form is still on that provider. An older answer never overwrites a
	// newer tree, whichever path either came from.

	locRequest: function (pid) {
		this._locSeq = (this._locSeq || 0) + 1;
		return { seq: this._locSeq, pid: pid };
	},

	// Put an answer in place, or refuse it. True when it was put in place.
	locAccept: function (ticket, loc) {
		if (ticket.seq <= (this._locAccepted || 0))
			return false;
		if (ticket.pid !== this.providerId())
			return false;
		this._locAccepted = ticket.seq;
		this.locations = loc || {};
		this.locationsFor = ticket.pid;
		return true;
	},

	// Load the server tree of the form's provider when the one on hand is
	// another provider's. Resolves to whether the caller is still the latest
	// to ask for this form and the form's provider's tree is in place: an
	// answer that arrives after the user has moved on (to another instance,
	// provider or form) is dropped, together with the rebuild the caller
	// would make from it. A newer tree of the same provider that another
	// path put in place meanwhile is just as good.
	ensureLocations: function () {
		var pid = this.providerId();
		var inst = this.instance;
		var req = this._locReq = (this._locReq || 0) + 1;
		var current = L.bind(function () {
			return req === this._locReq && inst === this.instance && pid === this.providerId();
		}, this);
		if (!pid || pid === this.locationsFor)
			return Promise.resolve().then(current);
		var ticket = this.locRequest(pid);
		return callLocations(pid).catch(function () { return { available: false }; })
			.then(L.bind(function (loc) {
				if (!current())
					return false;
				this.locAccept(ticket, loc);
				return this.locationsFor === pid;
			}, this));
	},

	// A ticket for a callback that will act on the form after an await: it
	// is current while nothing has retargeted the form since (another
	// instance selected, the form rebuilt from uci by a discard, a save or a
	// delete, another provider picked). Every such retargeting takes a new
	// ticket, which makes the older ones stale.
	formTicket: function () {
		var gen = this._formGen = (this._formGen || 0) + 1;
		var inst = this.instance;
		return L.bind(function () {
			return gen === this._formGen && inst === this.instance;
		}, this);
	},

	// The providers an instance can be created for: loaded, with a plugin.
	// The providers an instance can be created for, in the Providers tab's
	// order: the ones in use first.
	creatableProviders: function () {
		return this.providerRanked(this.providerOrder().filter(L.bind(function (id) {
			return this.usable(id);
		}, this)));
	},

	// The provider choice. Each option says the provider's state, so with
	// many installed the one that is ready reads as such before it is
	// picked ("Mullvad VPN, not signed in").
	providerSelect: function (selected, attrs) {
		var ids = this.creatableProviders();
		var opts = [];
		if (ids.length !== 1)
			opts.push(E('option', { value: '' }, nodes(_('Choose a provider'))));
		ids.forEach(L.bind(function (id) {
			opts.push(E('option', { value: id }, nodes(_('%s, %s').format(this.providerLabel(id),
				this.providerStatus(id).short))));
		}, this));
		var sel = E('select', Object.assign({ class: 'cbi-input-select' }, attrs || {}), nodes(opts));
		sel.value = (ids.indexOf(selected) >= 0) ? selected : (ids.length === 1 ? ids[0] : '');
		return sel;
	},

	showAddInstanceModal: function () {
		var input = E('input', { type: 'text', class: 'cbi-input-text',
			placeholder: _('e.g. media') });
		var provider = this.providerSelect(this.providerId(), { 'data-bw-focus': 'add-provider' });
		var err = E('div', { class: 'cbi-value-description bw-err' });
		var none = !this.creatableProviders().length;
		ui.showModal(_('Add VPN instance'), [
			E('p', {}, nodes(_('A new instance runs its own tunnel, with its own locations and schedule. Instances of one provider share its account.'))),
			E('div', { class: 'bw-field' }, nodes([ E('label', {}, nodes(_('Name'))), input ])),
			E('div', { class: 'bw-field' }, nodes([ E('label', {}, nodes(_('Provider'))), provider ])),
			none ? E('div', { class: 'cbi-value-description' },
				nodes(_('No provider package with a web interface plugin is installed. Install one to create an instance.'))) : '',
			err,
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				E('button', { class: 'cbi-button cbi-button-action',
					click: L.bind(this.addInstance, this, input, err, provider) }, nodes(_('Add')))
			]))
		]);
	},

	addInstance: function (input, err, providerSel) {
		var name = (input.value || '').trim();
		var pid = providerSel ? (providerSel.value || '') : '';
		// The backend prefixes the interface with 'pv_', which netifd caps.
		if (!/^[A-Za-z0-9_]{1,12}$/.test(name)) {
			dom.content(err, nodes(_('Use 1 to 12 letters, digits or underscores.')));
			return;
		}
		if (!pid) {
			dom.content(err, nodes(_('Choose the provider this instance uses.')));
			return;
		}
		return callCreateInstance(name, pid).then(L.bind(function (res) {
			if (res && res.error) {
				dom.content(err, nodes(res.error));
				return;
			}
			ui.hideModal();
			uci.unload('burrow');
			return uci.load('burrow').then(L.bind(function () {
				return this.refreshStatus();
			}, this)).then(L.bind(function () {
				return this.selectInstance(name);
			}, this)).then(L.bind(function () {
				// A provider that needs the user before the instance can
				// connect: what its row offers is offered right here.
				if (this.providerStatus(pid).attention)
					return this.offerSignIn(name, pid);
				this.notice(_('Instance "%s" created. Pick its locations, then save.')
					.format(name), 'info', 6000);
			}, this));
		}, this)).catch(L.bind(function (e) {
			dom.content(err, nodes('' + e));
		}, this));
	},

	// After an instance was added for a provider that needs the user: the
	// first action of the provider's row, exactly as the row offers it. A
	// pending second factor resumes at the code; a session the provider
	// keeps gets the plugin's own action for it; a plain sign-out, Sign in.
	offerSignIn: function (name, pid) {
		var s = this.providerStatus(pid);
		var act = s.actions[0];
		var go = act ? E('button', { class: 'cbi-button cbi-button-apply', 'data-bw-focus': 'offer-go',
			click: L.bind(function (ev) {
				ui.hideModal();
				if (act.handler)
					return act.handler.call(this, ev);
				return this[act.fn[0]].apply(this, act.fn.slice(1));
			}, this) }, nodes(act.label)) : '';
		ui.showModal(_('Instance "%s" created').format(name), [
			E('p', {}, nodes(_('%s: %s. The instance connects once that is settled; until then, pick its locations and save.')
				.format(this.providerLabel(pid), s.short))),
			s.explain ? E('p', { class: 'cbi-value-description' }, nodes(s.explain)) : '',
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', 'data-bw-focus': 'offer-later', click: ui.hideModal },
					nodes(_('Later'))),
				' ',
				go
			]))
		]);
	},

	showDeleteInstanceModal: function (name, ev) {
		// The row underneath selects; the button must not trigger it.
		if (ev)
			ev.stopPropagation();
		var main = (name === 'main');
		var lines = [ E('p', {}, nodes(main
			? _('main is the default instance and cannot be deleted; this clears it instead. The tunnel is taken down, its key registration is removed at the provider, the key, interface and firewall objects are removed, and every setting returns to its default. Other instances are not affected.')
			: _('The tunnel is taken down, its key registration is removed at the provider, and its interface, firewall objects and settings are removed. Networks routed through it fall back to your other routes.'))) ];
		// What stops right now, when the tunnel is up: said by name.
		var st = this.statusOf(name) || {};
		var nets = this.instanceNetworks(name);
		if (st.enabled !== false && this.dispState(st) !== 'disabled' && nets)
			lines.push(E('p', {}, nodes(this.instanceNetworkCount(name) > 1
				? _('%s go back to your internet connection without the VPN.').format(nets)
				: _('%s goes back to your internet connection without the VPN.').format(nets))));
		ui.showModal(main ? _('Reset the settings of "main"?')
			: _('Delete instance "%s"?').format(name), lines.concat([
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				E('button', { class: 'cbi-button cbi-button-negative',
					click: L.bind(this.deleteInstance, this, name) },
					nodes(main ? _('Reset settings') : _('Delete')))
			]))
		]));
	},

	// What an instance routes, from its saved settings, as words: "All LAN
	// traffic", "lan and guest", or null when it routes nothing yet.
	instanceNetworks: function (name) {
		if (uci.get('burrow', name, 'auto_routing') === '1')
			return _('All LAN traffic');
		var v = uci.get('burrow', name, 'source_network');
		var list = Array.isArray(v) ? v : (v ? [ v ] : []);
		if (!list.length)
			return null;
		if (list.length === 1)
			return list[0];
		return _('%s and %s').format(list.slice(0, -1).join(', '), list[list.length - 1]);
	},

	// How many networks instanceNetworks() names: the whole LAN counts as one.
	instanceNetworkCount: function (name) {
		if (uci.get('burrow', name, 'auto_routing') === '1')
			return 1;
		var v = uci.get('burrow', name, 'source_network');
		return Array.isArray(v) ? v.length : (v ? 1 : 0);
	},

	// The heading of the form: which instance the sections below edit. It
	// takes focus from a script (tabindex -1, not a tab stop), so Edit can
	// hand the keyboard to the form it opened: the Edit button itself is
	// gone from the table once its row is the selected one.
	formHeading: function () {
		var pid = this.providerId();
		this.formHead = E('h3', { class: 'bw-form-head', tabindex: '-1', 'data-bw-focus': 'form-head' }, nodes(pid
			? _('Settings of %s (%s)').format(this.instance, this.providerLabel(pid))
			: _('Settings of %s').format(this.instance)));
		return this.formHead;
	},

	// Focus the heading, once the form shown is the one for `name`.
	focusFormHeading: function (name) {
		if (this.instance !== name || !this.formHead || !this.formHead.focus)
			return;
		try { this.formHead.focus(); } catch (e) {}
	},

	deleteInstance: function (name) {
		ui.hideModal();
		// The form the user is on when the delete starts. A delete takes a
		// while (the tunnel goes down, the registration is removed), and the
		// user may select another instance or edit meanwhile: then the answer
		// updates the instance list and the status, and leaves that form alone.
		var still = this.formTicket();
		var n = this.notice(_('Deleting instance "%s"…').format(name), 'info');
		return callDeleteInstance(name).then(L.bind(function (res) {
			this.dismiss(n);
			if (res && res.error) {
				this.notice(_('Delete failed: %s').format(res.error), 'error');
				return;
			}
			this.notice(res && res.reset
				? _('Instance "%s" was reset to defaults.').format(name)
				: _('Instance "%s" deleted.').format(name), 'info', 6000);
			uci.unload('burrow');
			return uci.load('burrow').then(L.bind(function () {
				return this.refreshStatus();
			}, this)).then(L.bind(function () {
				if (!still())
					return false;
				// The form is rebuilt when its instance went away or was the
				// one reset, and otherwise only when it holds no edits: the
				// steered-network locks it shows may have changed, but an
				// unrelated delete must not throw away unsaved changes.
				var gone = !this.statusOf(this.instance);
				if (!gone && this.instance !== name && this._dirty)
					return false;
				if (gone)
					this.instance = (this.instances && this.instances.length)
						? this.instances[0].instance : 'main';
				still = this.formTicket();
				this._dirty = false;
				if (this.saveBtn) this.saveBtn.disabled = true;
				if (this.discardBtn) this.discardBtn.disabled = true;
				this.formProvider = this.defaultFormProvider();
				this.status = this.statusOf(this.instance) || {};
				this.forgetExternalIp();
				this.updateInstancesTable();
				this.updateStatusBand();
				return this.ensureLocations();
			}, this)).then(L.bind(function (current) {
				if (!current || !still())
					return;
				// The deleted or reset instance's own form is rebuilt.
				dom.content(this.formNode, nodes(this.buildFormSections()));
			}, this));
		}, this)).catch(L.bind(function (e) {
			this.dismiss(n);
			this.notice(_('Delete failed: %s').format(e), 'error');
		}, this));
	},

	// ── IPv6 ─────────────────────────────────────────────────────────────

	relayHasV6: function (r) {
		return !!r && r.ipv6 === true && this.modeIpv6();
	},

	// Whether "only servers that forward IPv6" is currently narrowing server
	// selection. Mirrors the backend's require_ipv6_active(): it refuses to
	// connect to anything this predicate excludes, so a page that disagreed
	// would offer servers the router then rejects.
	//
	// Read from the live widgets when they exist, so the picker follows the
	// IPv6 mode and hop mode being edited; falls back to uci on the paths
	// that run before the form is built.
	requireV6Active: function () {
		if (!this.perServerV6())
			return false;
		var want = this.v6Only ? this.v6Only.checked
			: (uci.get('burrow', this.instance, 'require_ipv6') === '1');
		if (!want)
			return false;
		var mode = this.v6Sel ? this.v6Sel.value
			: (uci.get('burrow', this.instance, 'ipv6_mode') || 'block');
		if (mode !== 'auto' || !this.modeIpv6())
			return false;
		// And it must be steering, the only shape in which 'auto' hands
		// clients IPv6 at all. The routing table is not checked here: the save
		// fills it in from the interface name whenever steering is saved
		// without one.
		if (this.autoRouting)
			return !this.autoRouting.checked && this.steeredNetworks().length > 0;
		var sn = uci.get('burrow', this.instance, 'source_network');
		return (uci.get('burrow', this.instance, 'auto_routing') !== '1') &&
			(Array.isArray(sn) ? sn.length > 0 : !!sn);
	},

	// The picker's "IPv6 only" view filter: on only when the user asked and
	// the hop mode can carry IPv6 at all. In a mode without IPv6 the toggle
	// is rendered disabled instead, and a state carried over goes inert
	// rather than emptying the list. A view filter: it narrows what the
	// accordion lists, never what the backend may connect to, and nothing of
	// it is written to uci.
	v6FilterOn: function () {
		return !!this._poolV6Only && this.perServerV6() && this.modeIpv6();
	},

	// ", N/M IPv6" for a country or city row in the location picker, or ''
	// when neither the requirement nor the view filter is on. A count rather
	// than a yes/no: the flag is per server while a location is a country or
	// a city, so a city can hold both kinds.
	v6CountLabel: function (row) {
		if (!row || (!this.requireV6Active() && !this.v6FilterOn()))
			return '';
		var n = row.ipv6_count || 0;
		var m = this.countOf(row);
		return ', ' + (n ? _('%d/%d IPv6').format(n, m) : _('no IPv6'));
	},

	// What to tell the user about an IPv6 requirement that could not be met,
	// from the status alone: one short line for the status card, one sentence
	// for the routing note, and whether the steered networks are exposed. A
	// reload, the five-second poll and a background rotation all rebuild from
	// status, so anything the user must see has to be derivable from here.
	//
	// The cause drives the wording because the advice differs: 'unreachable'
	// means those servers do forward IPv6 and were merely out of reach.
	ipv6Unmet: function (st) {
		st = st || this.status || {};
		var v6 = st.ipv6 || {};
		if (v6.reason !== 'ipv6_required_unavailable')
			return null;
		var rt = st.routing || {};
		var by = {
			no_gateway: {
				line: _('IPv6 is required, and no server in these locations supports it.'),
				note: _('No server in the selected locations forwards IPv6, and this instance requires it. Add a location that has IPv6 servers, or turn the requirement off.')
			},
			unreachable: {
				line: _('IPv6 is required, and the IPv6 servers here could not be reached.'),
				note: _('The IPv6 servers in the selected locations could not be reached. They do forward IPv6, so the next attempt may simply work. Reconnect rather than changing the locations.')
			},
			pinned: {
				line: _('IPv6 is required, and the pinned server does not support it.'),
				note: _('The pinned server does not forward IPv6 and this instance requires it. Pick a different server, or turn the requirement off.')
			}
		};
		var pick = by[v6.required_cause] || {
			line: _('IPv6 is required, and no server providing it is available.'),
			note: _('This instance requires IPv6 and no server providing it is available, so the tunnel stays down.')
		};
		// Only for steered routing: with auto_routing the requirement is
		// inactive and there are no steered networks to expose.
		var steered = (rt.mode === 'steered') || (rt.mode == null && v6.require_ipv6_active);
		var exposed = steered && !rt.killswitch;
		return {
			line: pick.line,
			note: pick.note,
			exposed: exposed,
			// Said on the card, because someone told only that IPv6 is
			// unavailable will not realise their networks stopped being
			// protected at the same moment.
			exposure: exposed
				? _('Steered traffic is leaving through your internet provider. Turn the kill switch on to block it instead.')
				: null
		};
	},

	// The per-mode server count and average load of a locations-tree row.
	// A tree written before a mode existed has none, and the row then shows
	// the count alone rather than an invented figure.
	countOf: function (row, hop) {
		var m = ((row || {}).modes || {})[hop === undefined ? this.hopMode() : hop];
		return (m && m.count) || 0;
	},

	loadOf: function (row, hop) {
		var m = ((row || {}).modes || {})[hop === undefined ? this.hopMode() : hop];
		return (m && typeof m.load === 'number') ? m.load : null;
	},

	setHopMode: function (mode) {
		if (this.hopValue === mode)
			return;
		this.hopValue = mode;
		this.onHopChange();
	},

	// The single hop-mode transition.
	onHopChange: function () {
		this.markDirty();
		this.updateHopNote();
		// Start the set empty. Hop modes are different products, not filters
		// over one list: in a multi-hop mode the country is the exit reached
		// through another, and a Tor exit is a different machine again.
		// Carrying a pick across would read as "still selected" while it means
		// something else. The cost is that a round trip through another mode
		// no longer restores the old set.
		this.poolEntries = [];
		this._serverChosen = '';
		this.rebuildPoolWidget();
		this.refreshServerList();
		this.updateEntryRow();
		// Whether the IPv6 requirement may apply turns on the hop mode.
		this.onRoutingToggle();
	},

	updateHopNote: function () {
		var mode = this.hopMode();
		for (var k in (this.hopButtons || {})) {
			var on = k === mode;
			this.hopButtons[k].classList.toggle('active', on);
			this.hopButtons[k].setAttribute('aria-pressed', on ? 'true' : 'false');
		}
		var note = this.hopDescription(mode);
		if (this.hopNote) {
			dom.content(this.hopNote, nodes(note));
			this.hopNote.classList.toggle('hidden', !note);
		}
	},

	// Countries that have servers of the current hop mode.
	filteredCountries: function () {
		var l = this.locations || {};
		if (!Array.isArray(l.countries))
			return [];
		var hop = this.hopMode();
		var self = this;
		var out = [];
		l.countries.forEach(function (c) {
			var cities = (c.cities || []).filter(function (city) {
				return self.countOf(city, hop) > 0;
			});
			var count = self.countOf(c, hop);
			// Listed whenever the country has servers of this mode, even when
			// the tree carries no per-city counts for it: the expand cell then
			// simply has no cities to offer.
			if (count > 0)
				out.push(Object.assign({}, c, {
					cities: cities, gateway_count: count,
					name: self.countryLabel(c.code)
				}));
		});
		out.sort(function (a, b) { return a.name.localeCompare(b.name); });
		return out;
	},

	// ── server list ──────────────────────────────────────────────────────

	// The relays of one `servers` reply, or an exception saying why there
	// are none. Without `reject: true` LuCI resolves a failed call too, with
	// the bare ubus status code when no data came.
	serverList: function (res) {
		if (typeof res === 'number')
			throw new Error('ubus code %d'.format(res));
		if (!res || typeof res !== 'object')
			throw new Error(_('no response'));
		if (res.error)
			throw new Error(String(res.error));
		if (!Array.isArray(res.relays))
			throw new Error(_('no response'));
		return res.relays;
	},

	// The relay list for `codes`, complete, or a rejection saying why not.
	// Asked for unpaged first; only when the answer is `paged` is the list
	// walked page by page. `stale()` is asked after every reply; a walk that
	// a newer refresh superseded stops there and resolves to null.
	fetchServerPages: function (pid, codes, hop, stale) {
		return callServers(pid, codes, hop).then(L.bind(function (res) {
			if (stale())
				return null;
			if (res && typeof res === 'object' && res.paged && res.error)
				return this.walkServerPages(pid, codes, hop, stale);
			return this.serverList(res);
		}, this));
	},

	// Follow `next` from offset 0 to the last page. A page from another cache
	// (its `generation` differs: a refresh was published mid-walk) restarts
	// the walk rather than splicing two lists. Anything that leaves the list
	// unproven complete rejects: a partial list must never be mistaken for
	// the whole one, because the pin check would then drop a valid pin.
	walkServerPages: function (pid, codes, hop, stale) {
		var self = this;
		var relays = [], generation = null, restarts = 0, pages = 0;
		var step = function (offset) {
			return callServers(pid, codes, hop, offset).then(function (res) {
				if (stale())
					return null;
				var page = self.serverList(res);
				pages++;
				if (generation !== null && res.generation !== generation) {
					if (restarts >= 3)
						throw new Error(_('the list kept changing while it was being read'));
					restarts++;
					relays = [];
					generation = null;
					return step(0);
				}
				generation = res.generation;
				Array.prototype.push.apply(relays, page);
				var next = res.next;
				if (next == null) {
					if (typeof res.total === 'number' && relays.length !== res.total)
						throw new Error(_('the router sent an incomplete list'));
					return relays;
				}
				// A page that does not move forward would repeat forever.
				if (typeof next !== 'number' || next <= offset || pages >= 1000)
					throw new Error(_('the router sent an incomplete list'));
				return step(next);
			});
		};
		return step(0);
	},

	// Fetch the server list for the location set and repaint the picker. A
	// pin the user cannot reach any more is dropped, but only when they
	// changed the locations themselves: on a plain repaint the persisted pin
	// is restored as it is, so a slow or empty response never silently
	// unpins. When the list cannot be loaded completely nothing is decided
	// about the pin, and the panel says what went wrong and offers to try
	// again. The last complete list stays on offer only if it answered the
	// same query: a list for another selection would let the user pin a
	// server outside the one now configured.
	refreshServerList: function () {
		if (!this.srvTrigger)
			return;
		var codes = (this.poolEntries || []).map(function (e) { return e.code; });
		var req = ++this._serversReq;
		var userEdit = !this._building;
		var hop = this.hopMode();
		var pid = this.providerId();
		var query = JSON.stringify([ pid, codes, hop ]);
		var previous = this._serverData;
		this._serverData = null;
		this._serverError = null;
		this.srvTrigger.disabled = !codes.length;
		if (!codes.length) {
			this.srvRenderTrigger();
			// Nothing to pin any more, so the rotation rows this gates are
			// re-evaluated here too.
			this._building = true;
			this.updateRotationAvailability();
			this._building = false;
			return;
		}
		var stale = L.bind(function () { return req !== this._serversReq; }, this);
		var repaint = L.bind(function () {
			this.srvRenderTrigger();
			if (this._srvOpen)
				this.srvRenderPanel();
			this._building = true;
			this.updateRotationAvailability();
			this._building = false;
		}, this);
		return this.fetchServerPages(pid, codes, hop, stale).then(L.bind(function (relays) {
			if (stale())
				return;
			this._serverData = { relays: relays, query: query };
			var pinned = uci.get('burrow', this.instance, 'fixed_server') || '';
			// A pin the requirement excludes is as unreachable as one in a
			// region the user just left: the backend refuses to connect to it.
			var onlyV6 = this.requireV6Active();
			var reachable = !pinned || this._serverData.relays.some(L.bind(function (r) {
				if (!this.relayMatches(r, pinned))
					return false;
				return !onlyV6 || this.relayHasV6(r);
			}, this));
			if (userEdit && !reachable) {
				this._serverChosen = '';
				this.markDirty();
			} else {
				this._serverChosen = pinned;
			}
			repaint();
		}, this)).catch(L.bind(function (e) {
			if (stale())
				return;
			this._serverData = (previous && previous.query === query) ? previous : null;
			this._serverError = (e && e.message) ? e.message : String(e);
			repaint();
		}, this));
	},

	// Every edit, whatever control it comes from (the form, a plugin's
	// settings), bumps the edit revision. A Save or a Discard notes it when
	// it starts, and on completion it knows whether the user edited the same
	// form meanwhile: the inputs are not locked during an apply, and an edit
	// made while one runs is newer than what was saved.
	markDirty: function () {
		if (this._building)
			return;
		this._editRev = (this._editRev || 0) + 1;
		this._dirty = true;
		if (this.saveBtn)
			this.saveBtn.disabled = false;
		if (this.discardBtn)
			this.discardBtn.disabled = false;
	},

	// Returns the node so a progress banner can be taken down again: LuCI's
	// notifications are sticky. `timeout` is for terminal good news only;
	// errors stay until dismissed.
	notice: function (text, kind, timeout) {
		var node = ui.addNotification(null, E('p', {}, nodes(text)), kind || 'info');
		if (timeout)
			setTimeout(L.bind(this.dismiss, this, node), timeout);
		return node;
	},

	dismiss: function (node) {
		try {
			if (node && node.parentNode)
				node.parentNode.removeChild(node);
		} catch (e) {}
	},

	// The page calls uci.apply() itself (the framework's apply would reload
	// the page and abort the reconnect), so the global "Unsaved Changes"
	// indicator is cleared by hand once the commit lands.
	clearChangeIndicator: function () {
		try {
			if (L.ui && L.ui.changes)
				L.ui.changes.setIndicator(0);
		} catch (e) {}
	},

	// ── sign-in ──────────────────────────────────────────────────────────
	//
	// The page owns the dialog and the attempt bookkeeping; the provider's
	// plugin owns the form and the steps. A plugin's submitLogin(api) runs
	// whatever steps need no input from the user (Proton's two SRP round
	// trips, with the crypto in this page) and answers with one outcome:
	//
	//   { ok: true }                 signed in
	//   { next: { step, data } }     another step needs the user (a code)
	//   { error, local?, retry_after? }  refused; `local` when nothing left
	//                                the browser (an empty field)
	//
	// A rejection or a throw is a failure too. Everything about pacing lives
	// here, so every provider's sign-in is paced alike.

	// How long Continue stays out of reach after a failed sign-in. Each
	// press after a failure is a real new attempt, and a burst of them is
	// what a provider's anti-abuse answers by limiting the account.
	LOGIN_RETRY_PAUSE_MS: 5000,

	// Sign-in state that belongs to the sign-in, not to the dialog showing
	// it: the attempt counter, the attempt still on the wire, when the pause
	// after the last failure runs out, the step, and the plugin's scratch
	// space. All of it survives a close and a reopen.
	loginRec: function (pid) {
		this._logins = this._logins || {};
		if (!this._logins[pid])
			this._logins[pid] = { attempt: 0, inFlight: 0, cooldownUntil: 0,
				step: '', data: null, scratch: {} };
		return this._logins[pid];
	},

	// What the plugin gets to draw and drive one step with.
	loginApi: function (pid) {
		var self = this;
		var lg = this.loginRec(pid);
		return {
			provider: pid,
			step: lg.step,
			data: lg.data,
			state: lg.scratch,
			nodes: nodes,
			submit: function () { return self.submitLogin(); },
			login: function (payload) {
				return callLogin(pid, payload).then(function (res) {
					if (typeof res === 'number')
						throw new Error('ubus code %d'.format(res));
					if (!res || typeof res !== 'object')
						throw new Error(_('no response'));
					return res;
				});
			}
		};
	},

	// `step` is where the dialog starts: '' for the beginning, or a step the
	// provider asked for (a pending second factor resumes at
	// 'second_factor').
	showLoginModal: function (pid, step) {
		var lg = this.loginRec(pid);
		lg.step = step || '';
		if (!lg.step)
			lg.data = null;
		this.loginPid = pid;
		this.loginErr = E('div', { class: 'bw-err' });
		// Everything the dialog is made of lives on the view and nothing here
		// is captured in a closure: a step still pending when the user closes
		// and reopens has to render into whatever dialog is on screen when it
		// resolves, not into the one that started it.
		this.loginBody = E('div', {});
		this.loginBtn = E('button', { class: 'cbi-button cbi-button-apply bw-login-go',
			click: L.bind(this.submitLogin, this) }, nodes(_('Continue')));
		this.resumeLoginState();
		this.renderLoginBody();

		ui.showModal(_('Sign in to %s').format(this.providerLabel(pid)), [
			this.loginBody,
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button bw-login-cancel',
					click: L.bind(this.cancelLogin, this) }, nodes(_('Cancel'))),
				' ',
				this.loginBtn
			]))
		]);
	},

	// Draw the current step into the current dialog body.
	renderLoginBody: function () {
		var pid = this.loginPid;
		var pl = this.plugin(pid);
		var form;
		if (pl && typeof pl.renderLogin === 'function')
			form = pl.renderLogin(this.loginApi(pid));
		else
			form = E('p', {}, nodes(_('This provider has no sign-in form in this web interface.')));
		dom.content(this.loginBody, nodes([ this.loginErr, form ]));
	},

	submitLogin: function (ev) {
		var self = this;
		if (ev && ev.preventDefault)
			ev.preventDefault();
		if (this.loginBusy)
			return Promise.resolve();
		var pid = this.loginPid;
		var lg = this.loginRec(pid);
		var pl = this.plugin(pid);
		// Every callback this attempt hands out is stamped with its number,
		// so a resolution that arrives after the page has moved on cannot
		// speak for a newer attempt.
		var attempt = lg.inFlight = ++lg.attempt;
		this.setLoginState('busy');
		dom.content(this.loginErr, []);
		var failFor = function (msg, local, retryAfter) {
			return self.failLogin(pid, attempt, msg, local, retryAfter);
		};
		return this.runLoginAttempt(pid, attempt, failFor, function () {
			if (!pl || typeof pl.submitLogin !== 'function')
				throw new Error(_('This provider has no sign-in form in this web interface.'));
			return Promise.resolve(pl.submitLogin(self.loginApi(pid))).then(function (out) {
				return self.loginOutcome(pid, attempt, out, failFor);
			});
		});
	},

	// Act on what the plugin's step answered.
	loginOutcome: function (pid, attempt, out, failFor) {
		var lg = this.loginRec(pid);
		if (!out || typeof out !== 'object')
			return;   // the safety net in runLoginAttempt settles it
		if (out.error != null)
			return failFor(out.error, !!out.local, out.retry_after);
		if (out.next && out.next.step) {
			if (!this.settleLogin(pid, attempt))
				return;
			lg.step = String(out.next.step);
			lg.data = out.next.data || null;
			if (this.loginPid === pid)
				this.renderLoginBody();
			return;
		}
		if (out.ok === true) {
			if (!this.settleLogin(pid, attempt))
				return;
			lg.step = '';
			lg.data = null;
			lg.scratch = {};
			if (this.loginPid === pid)
				ui.hideModal();
			this.notice(_('Signed in to %s.').format(this.providerLabel(pid)), 'info', 4000);
			return this.afterLoginReported(pid);
		}
	},

	// Closing the dialog is not abandoning the sign-in. The request is still
	// on the wire and the pause is still owed, so only the visible countdown
	// stops; the deadline lives on the sign-in and is picked up on reopen.
	cancelLogin: function () {
		clearTimeout(this.loginCooldownTimer);
		ui.hideModal();
	},

	// What the button shows when a dialog opens. Closing and reopening must
	// not hand the user a second real attempt for the price of one Cancel.
	resumeLoginState: function () {
		clearTimeout(this.loginCooldownTimer);
		var lg = this.loginRec(this.loginPid);
		if (lg.inFlight)
			return this.setLoginState('busy');
		if (lg.cooldownUntil > Date.now())
			return this.tickLoginCooldown();
		this.setLoginState('ready');
	},

	// Run one sign-in step under a guarantee: the attempt it started always
	// ends. An attempt that is never settled is permanent: Continue stays
	// disabled reading "Signing in…", and resumeLoginState() faithfully
	// restores that on every reopen. Three ways a step can end without
	// settling are covered: it rejects, it throws on its way to returning a
	// promise, or it resolves having simply forgotten. failLogin() ignores an
	// attempt that is no longer on the wire, so a step that did settle is
	// untouched by the net below.
	runLoginAttempt: function (pid, attempt, failFor, step) {
		var self = this;
		var running;
		try {
			running = step();
		} catch (e) {
			failFor(self.loginErrorText(e));
			return Promise.resolve();
		}
		return Promise.resolve(running).catch(function (e) {
			failFor(self.loginErrorText(e));
		}).then(function () {
			if (self.loginRec(pid).inFlight === attempt)
				failFor(_('The sign-in did not finish and it is not clear why. Please try again.'));
		});
	},

	// LuCI rejects with an Error for a transport failure and with a plain
	// value elsewhere.
	loginErrorText: function (e) {
		return (e && e.message) || ('' + e);
	},

	// A failed attempt. Only the attempt actually on the wire may settle, and
	// only once. `local` marks a refusal that never left the browser: nothing
	// was attempted, so there is nothing to pace. `retryAfter` (seconds) is
	// the provider's own wait, when it said one.
	failLogin: function (pid, attempt, msg, local, retryAfter) {
		var lg = this.loginRec(pid);
		if (attempt !== lg.inFlight)
			return;
		lg.inFlight = 0;
		var here = (this.loginPid === pid);
		if (here && this.loginErr)
			dom.content(this.loginErr, nodes(msg));
		if (local) {
			if (here)
				this.setLoginState('ready');
			return;
		}
		var pause = this.LOGIN_RETRY_PAUSE_MS || 0;
		if (typeof retryAfter === 'number' && retryAfter * 1000 > pause)
			pause = Math.min(retryAfter, 3600) * 1000;
		lg.cooldownUntil = Date.now() + pause;
		if (here)
			this.tickLoginCooldown();
	},

	// An attempt that got through, under the same rule. False when the
	// caller is speaking for an attempt that is no longer on the wire.
	settleLogin: function (pid, attempt) {
		var lg = this.loginRec(pid);
		if (attempt !== lg.inFlight)
			return false;
		lg.inFlight = 0;
		if (this.loginPid === pid)
			this.setLoginState('ready');
		return true;
	},

	// Continue has three states: 'ready', 'busy' (a sign-in is in flight:
	// disabled, with a spinner) and 'cooldown' (disabled, counting the pause
	// down in its label). Anything but 'ready' also stops submitLogin().
	setLoginState: function (state, label) {
		this.loginState = state;
		this.loginBusy = (state !== 'ready');
		var btn = this.loginBtn;
		if (!btn)
			return;
		btn.disabled = (state !== 'ready');
		btn.classList.toggle('bw-busy', state !== 'ready');
		if (state === 'busy')
			dom.content(btn, nodes([ E('span', { class: 'spinning' }), ' ', _('Signing in…') ]));
		else if (state === 'cooldown')
			dom.content(btn, nodes(label || _('Please wait…')));
		else
			dom.content(btn, nodes(_('Continue')));
	},

	// Count the pause down in the button's label, so the wait is something
	// the user can watch rather than presses that silently do nothing.
	tickLoginCooldown: function () {
		var self = this;
		var lg = this.loginRec(this.loginPid);
		clearTimeout(this.loginCooldownTimer);
		var tick = function () {
			var left = (lg.cooldownUntil || 0) - Date.now();
			if (left <= 0) {
				lg.cooldownUntil = 0;
				return self.setLoginState('ready');
			}
			self.setLoginState('cooldown',
				_('Try again in %ds').format(Math.ceil(left / 1000)));
			self.loginCooldownTimer = setTimeout(tick, Math.min(250, left));
		};
		tick();
	},

	// The sign-in is over by the time this runs. What follows can still
	// fail, and that has to read as what it is, not open a retry pause on a
	// sign-in that worked.
	afterLoginReported: function (pid) {
		var self = this;
		return this.afterLogin(pid).catch(function (e) {
			self.notice(_('Signed in, but loading the server list failed: %s')
				.format((e && e.message) || e), 'warning');
		});
	},

	// After a sign-in the server list is often missing, so it is pulled
	// once; everything else depends on it.
	afterLogin: function (pid) {
		var self = this;
		return callSessionState(pid).then(function (st) {
			self.setSession(pid, st);
			// Limits become knowable again; a failure here must not derail it.
			return self.loadAccount(pid);
		}).then(function () {
			self.renderBand();
			if (pid !== self.providerId())
				return;
			var ticket = self.locRequest(pid);
			return callLocations(pid).then(function (loc) {
				// A later answer, or a form on another provider, wins.
				if (!self.locAccept(ticket, loc))
					return;
				if (!loc || !loc.available)
					return self.handleRefreshLocations(pid);
				self.rebuildPoolWidget();
				self.refreshServerList();
			});
		});
	},

	setSession: function (pid, st) {
		var p = this.prov(pid);
		if (p)
			p.session = (st && typeof st === 'object' && !st.error) ? st : null;
	},

	// Signing out takes down every tunnel of the provider, so it is asked
	// first, with those tunnels named.
	confirmLogout: function (pid) {
		var label = this.providerLabel(pid);
		var stop = (this.instances || []).filter(L.bind(function (st) {
			var p = st.provider || uci.get('burrow', st.instance, 'provider') || '';
			return p === pid && st.enabled !== false && this.dispState(st) !== 'disabled';
		}, this)).map(function (st) { return st.instance; });
		// The backend disables each of them (it does not merely stop the
		// tunnel), so signing in again does not bring them back by itself.
		var lines = [ E('p', {}, nodes(stop.length
			? (stop.length === 1
				? _('%s is disabled, and its networks go back to your internet connection without the VPN. It stays disabled after you sign in again, until you select it and press Enable.').format(stop[0])
				: _('%s are disabled, and their networks go back to your internet connection without the VPN. They stay disabled after you sign in again, until you select each one and press Enable.')
					.format(_('%s and %s').format(stop.slice(0, -1).join(', '), stop[stop.length - 1])))
			: _('No running instance uses this account.'))) ];
		if (this.signOutNote(pid))
			lines.push(E('p', {}, nodes(this.signOutNote(pid))));
		ui.showModal(_('Sign out of %s?').format(label), lines.concat([
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				E('button', { class: 'cbi-button cbi-button-negative', 'data-bw-focus': 'sign-out-confirm',
					click: L.bind(function () {
						ui.hideModal();
						return this.handleLogout(pid);
					}, this) }, nodes(_('Sign out')))
			]))
		]));
	},

	handleLogout: function (pid) {
		var self = this;
		var n = this.notice(_('Signing out…'), 'info');
		return callLogout(pid).then(function (res) {
			self.dismiss(n);
			if (res && res.error)
				self.notice(_('Sign-out failed: %s').format(res.error), 'error');
			else
				// The backend disables this provider's instances before it drops
				// the session: a consequence worth spelling out, including that
				// a new sign-in leaves them off.
				self.notice(_('Signed out of %s. Its instances were disabled and their networks are back on normal routing. After you sign in again, select each one and press Enable.')
					.format(self.providerLabel(pid)) + (self.signOutNote(pid) ? ' ' + self.signOutNote(pid) : ''),
					'info', 8000);
			// Without a session the plan and the quota are no longer knowable.
			if (self.accounts)
				self.accounts[pid] = null;
			self.forgetExternalIp();
			return callSessionState(pid);
		}).then(function (st) {
			self.setSession(pid, st);
			self.renderBand();
			return self.refreshStatus();
		}).catch(function (e) {
			self.dismiss(n);
			self.notice(_('Sign-out failed: %s').format(e), 'error');
		});
	},

	// Start a refresh of one provider's server list and follow it until the
	// worker reports back. The fetch status is read before the start, so a
	// "done" left by an earlier run is not taken for this one.
	handleRefreshLocations: function (pid) {
		var self = this;
		pid = pid || this.providerId();
		var before = null;
		return callRefreshStatus(pid).catch(function () { return null; }).then(function (st) {
			before = (st && st.updated_at) || null;
			return callRefreshLocations(pid);
		}).then(function (r) {
			if (!r || r.error) {
				self.notice((r && r.error) || _('no response'), 'warning');
				return;
			}
			var n = self.notice(_('Downloading the server list of %s…').format(self.providerLabel(pid)), 'info');
			var tries = 0;
			var wait = function () {
				return new Promise(function (r2) { setTimeout(r2, REFRESH_POLL_MS); }).then(poll_);
			};
			var poll_ = function () {
				return callRefreshStatus(pid).catch(function () { return null; }).then(function (st) {
					var fresh = st && st.updated_at && st.updated_at !== before;
					if (fresh && st.state === 'error') {
						self.dismiss(n);
						self.notice(_('The server list could not be updated: %s').format(st.error || '?'), 'warning');
						return;
					}
					if (fresh && st.state === 'done') {
						var ticket = self.locRequest(pid);
						return callLocations(pid).then(function (res) {
							self.dismiss(n);
							if (self.locAccept(ticket, res)) {
								self.rebuildPoolWidget();
								self.refreshServerList();
								if (self.cacheRow)
									dom.content(self.cacheRow, nodes(self.cacheSummary()));
							}
							self.notice(_('Server list updated: %d servers.')
								.format(((res || {}).stats || {}).gateways || 0), 'info', 4000);
						});
					}
					if (++tries > REFRESH_TRIES) {
						self.dismiss(n);
						return self.notice(_('The server list did not arrive in time.'), 'warning');
					}
					return wait();
				});
			};
			return wait();
		});
	},

	// ── the location set ─────────────────────────────────────────────────

	poolResolve: function (code) {
		if (typeof code !== 'string' || !code)
			return null;
		var hop = this.hopMode();
		var isCountry = /^[a-z]{2}$/.test(code);
		var countries = this.filteredCountries();
		for (var i = 0; i < countries.length; i++) {
			var c = countries[i];
			if (isCountry && c.code === code)
				return { code: code, kind: 'country', name: c.name, count: c.gateway_count || 0 };
			var cities = isCountry ? [] : (c.cities || []);
			for (var j = 0; j < cities.length; j++)
				if (cities[j].code === code)
					return { code: code, kind: 'city', name: cities[j].name,
						count: this.countOf(cities[j], hop) };
		}
		return { code: code, kind: isCountry ? 'country' : 'city', name: null, count: null };
	},

	// Whether the server list knows this code at all, in any hop mode.
	// poolResolve() searches the current mode only, so it answers null both
	// for a code that exists but is not offered in this mode (a filter: the
	// entry is kept and hidden) and for a code the cache has never heard of
	// (a dead entry the user has to be able to delete). While the list has
	// not loaded, nothing is known and nothing is condemned.
	poolCodeOffered: function (code) {
		var l = this.locations || {};
		if (!l.available || !Array.isArray(l.countries))
			return true;
		var cc = String(code || '').split('-')[0];
		for (var i = 0; i < l.countries.length; i++) {
			var c = l.countries[i];
			if (c.code !== cc)
				continue;
			if (c.code === code)
				return true;
			var cities = c.cities || [];
			for (var j = 0; j < cities.length; j++)
				if (cities[j].code === code)
					return true;
			return false;
		}
		return false;
	},

	poolCitiesOf: function (cc) {
		return (((this._ccData || {})[cc]) || {}).cities || [];
	},

	// The state of a country in the set: whole, or a map of picked cities.
	poolCountryHas: function (cc) {
		var whole = false, cities = {};
		(this.poolEntries || []).forEach(function (e) {
			if (e.code === cc) whole = true;
			else if (e.kind === 'city' && e.code.indexOf(cc + '-') === 0) cities[e.code] = true;
		});
		return { whole: whole, cities: cities, has: whole || Object.keys(cities).length > 0 };
	},

	poolStripCountry: function (cc) {
		this.poolEntries = (this.poolEntries || []).filter(function (e) {
			return !(e.code === cc || (e.kind === 'city' && e.code.indexOf(cc + '-') === 0));
		});
	},

	_poolCommit: function () {
		this.markDirty();
		this.rebuildPoolWidget();
		this.refreshServerList();
	},

	// Whole country in the set (stored as the bare country code).
	poolSetWhole: function (cc) {
		this.poolStripCountry(cc);
		var e = this.poolResolve(cc);
		if (e)
			this.poolEntries.push(e);
		this._poolCommit();
	},

	poolRemoveCountry: function (cc) {
		this.poolStripCountry(cc);
		this._poolCommit();
	},

	// Narrow a country to specific cities. All cities collapses back to the
	// whole country; none removes it.
	poolSetCities: function (cc, codes) {
		var all = this.poolCitiesOf(cc).map(function (c) { return c.code; });
		if (!codes.length)
			return this.poolRemoveCountry(cc);
		if (all.length && codes.length >= all.length)
			return this.poolSetWhole(cc);
		this.poolStripCountry(cc);
		codes.forEach(L.bind(function (code) {
			var e = this.poolResolve(code);
			if (e)
				this.poolEntries.push(e);
		}, this));
		this._poolCommit();
	},

	// Toggle one city. From a whole country, the first uncheck expands to
	// "every city except this one".
	poolToggleCity: function (cc, code) {
		var st = this.poolCountryHas(cc);
		var all = this.poolCitiesOf(cc).map(function (c) { return c.code; });
		var sel;
		if (st.whole) {
			sel = all.filter(function (x) { return x !== code; });
		} else {
			sel = Object.keys(st.cities);
			if (sel.indexOf(code) >= 0)
				sel = sel.filter(function (x) { return x !== code; });
			else
				sel.push(code);
		}
		this.poolSetCities(cc, sel);
	},

	// The whole-country toggle.
	poolToggleWhole: function (cc) {
		if (this.poolCountryHas(cc).whole)
			this.poolRemoveCountry(cc);
		else
			this.poolSetWhole(cc);
	},

	// Repaint the picker, the selected list and the counter. Re-resolves the
	// entries, so it is also the hop-mode and locations change hook.
	rebuildPoolWidget: function () {
		if (!this.poolChips)
			return;
		this.poolEntries = (this.poolEntries || []).map(L.bind(function (e) {
			return this.poolResolve(e.code);
		}, this)).filter(function (e) { return e != null; });

		this._ccData = {};
		this.filteredCountries().forEach(L.bind(function (c) {
			this._ccData[c.code] = c;
		}, this));
		// Keep an open panel in sync with the set and with the hop mode.
		// poolRenderPanel() carries focus and the filter text across.
		if (this._poolOpen)
			this.poolRenderPanel();

		// The row a user just removed cannot be restored by key, so focus
		// lands on the control that adds a new one rather than on <body>.
		this.repaintKeepingFocus(this.poolChips, L.bind(function () {
			this.rebuildPoolRows();
		}, this), this.poolTrigger);
	},

	rebuildPoolRows: function () {
		dom.content(this.poolChips, nodes(''));
		// One row per country. A whole-country row names the country; a
		// narrowed one lists its picked cities in the same column.
		//
		// An entry that does not resolve in the current hop mode is one of two
		// things, and they are not treated alike:
		//
		//  * still offered in another mode: hidden, and kept in poolEntries so
		//    a round-trip mode switch does not lose it.
		//  * not in the server list at all: shown, marked and removable. It
		//    is written back on every save (see collectIntoUci), so it has to
		//    be visible and deletable here.
		var groups = [], byCc = {}, unknown = [], byDead = {};
		this.poolEntries.forEach(L.bind(function (e) {
			var cc = e.kind === 'country' ? e.code : e.code.split('-')[0];
			if (e.count == null) {
				if (this.poolCodeOffered(e.code))
					return;
				var d = byDead[cc];
				if (!d) {
					d = { cc: cc, codes: [] };
					byDead[cc] = d;
					unknown.push(d);
				}
				d.codes.push(e.code);
				return;
			}
			var g = byCc[cc];
			if (!g) {
				g = { cc: cc, whole: null, cities: [] };
				byCc[cc] = g;
				groups.push(g);
			}
			if (e.kind === 'country')
				g.whole = e;
			else
				g.cities.push(e);
		}, this));

		var total = 0;
		groups.forEach(function (g) {
			if (g.whole) {
				if (g.whole.count != null) total += g.whole.count;
			} else {
				g.cities.forEach(function (e) { if (e.count != null) total += e.count; });
			}
		});

		var list = (groups.length || unknown.length) ? E('div', { class: 'bw-sel' }) : null;
		groups.forEach(L.bind(function (g) {
			var cname = this.countryLabel(g.cc);
			var name, detail;
			if (g.whole) {
				name = cname;
				detail = _('%d servers').format(g.whole.count);
			} else {
				// The same unit as a whole country: servers. Which cities is
				// in the name already.
				name = cname + ': ' +
					g.cities.map(function (e) { return e.name || e.code; }).join(', ');
				var n = 0;
				g.cities.forEach(function (e) { if (e.count != null) n += e.count; });
				detail = _('%d servers').format(n);
			}
			list.appendChild(this.selRow(g.cc, name, detail, false));
		}, this));
		unknown.forEach(L.bind(function (d) {
			list.appendChild(this.selRow(d.cc, d.codes.join(', '),
				_('not in the server list'), true));
		}, this));
		if (list)
			this.poolChips.appendChild(list);

		// "Countries" only while every row is a whole country; a country
		// narrowed to cities is a location, not a country picked.
		var allWhole = groups.every(function (g) { return !!g.whole; });
		var summary = '';
		if (groups.length === 1)
			summary = allWhole
				? (total ? _('1 country, about %d servers').format(total) : _('1 country'))
				: (total ? _('1 location, about %d servers').format(total) : _('1 location'));
		else if (groups.length)
			summary = allWhole
				? (total ? _('%d countries, about %d servers').format(groups.length, total)
					: _('%d countries').format(groups.length))
				: (total ? _('%d locations, about %d servers').format(groups.length, total)
					: _('%d locations').format(groups.length));
		this.poolChips.appendChild(this.poolCount);
		dom.content(this.poolCount, nodes(summary));

		var note = '';
		if (!(this.locations || {}).available)
			note = _('The server list is not loaded yet. Use "Update server list" under Advanced settings if it does not appear.');
		else if (!groups.length)
			note = _('Add at least one country or city.');
		dom.content(this.poolNote, nodes(note));
		this.poolNote.classList.toggle('hidden', !note);
		if (this.poolTrigger)
			this.poolTrigger.disabled = !(this.locations || {}).available;
	},

	// One row of the picked-location list: flag, name, detail, remove. The
	// row keeps its own click so the mouse gets the whole row as a hit
	// target, while the name is the button a keyboard reaches; both handlers
	// stop propagation so a click on the name cannot also fire the row.
	selRow: function (cc, name, detail, dead) {
		return E('div', {
			class: 'bw-selrow' + (dead ? ' bw-sel-stale' : ''),
			title: _('Edit or remove'),
			click: L.bind(function (ev) { ev.stopPropagation(); this.poolOpenCountry(cc, true); }, this) },
			nodes([
				this.flagNode(cc),
				E('button', { type: 'button', class: 'bw-rowbtn bw-selname',
					title: name, 'data-bw-focus': 'sel:' + cc,
					click: L.bind(function (ev) {
						ev.stopPropagation();
						if (ev.preventDefault)
							ev.preventDefault();
						this.poolOpenCountry(cc, true);
					}, this) }, nodes(name)),
				E('span', { class: 'bw-seldetail' }, nodes(detail)),
				E('button', { class: 'bw-selx', type: 'button',
					title: _('Remove'), 'data-bw-focus': 'selx:' + cc,
					'aria-label': _('Remove %s').format(name),
					click: L.bind(function (ev) {
						ev.stopPropagation();
						if (ev.preventDefault)
							ev.preventDefault();
						this.poolRemoveCountry(cc);
					}, this) }, nodes('\u00D7'))
			]));
	},

	// ── pickers ──────────────────────────────────────────────────────────

	// Escape closes a panel from anywhere inside it, the filter box
	// included: one rule wherever focus is. Bound to the panel element, which
	// outlives every rebuild of its contents; the flag keeps it to a single
	// listener. The event is stopped, so it cannot also reach the page.
	bindPanelEscape: function (panel, closer) {
		if (!panel || panel._bwEscapeBound)
			return;
		panel._bwEscapeBound = true;
		panel.addEventListener('keydown', L.bind(function (ev) {
			if (!ev || ev.key !== 'Escape')
				return;
			ev.preventDefault();
			ev.stopPropagation();
			this[closer]();
		}, this));
	},

	// Both pickers are inline panels, so nothing dismisses them on its own.
	// One document-level listener, in the capture phase so it runs before
	// the trigger's own handler: the click that opens a panel is still seen
	// while the panel is closed and cannot immediately shut it again.
	bindOutsideClose: function () {
		if (this._outsideBound)
			return;
		this._outsideBound = true;
		document.addEventListener('click', L.bind(function (ev) {
			var t = ev.target;
			var inside = function (node) {
				return node && node.contains && node.contains(t);
			};
			if (this._poolOpen && !inside(this.poolPanel) && !inside(this.poolTrigger))
				this.poolClosePanel();
			if (this._srvOpen && !inside(this.srvPanel) && !inside(this.srvTrigger))
				this.srvClosePanel();
		}, this), true);
	},

	// Opens the panel. Not a toggle: the trigger hides while the panel is
	// open, so its own click can never arrive to close it again. Dismissal
	// is Escape, Close and a click outside.
	poolOpenPanel: function () {
		if (this._poolOpen)
			return;
		this._poolEdit = false;
		this._poolCountry = null;
		this._poolExpanded = {};
		this._poolFilter = '';
		// A view filter, not a setting: it defaults from the requirement and
		// can be turned right back off; nothing of it reaches uci.
		this._poolV6Only = this.requireV6Active();
		this._poolOpen = true;
		this.bindPanelEscape(this.poolPanel, 'poolClosePanel');
		if (this.poolTrigger) this.poolTrigger.classList.add('hidden');
		this.poolPanel.classList.remove('hidden');
		this.poolRenderPanel();
	},

	poolClosePanel: function () {
		// Decided before the panel is hidden: once it is, the element that
		// held focus is no longer rendered and the answer is lost.
		var handBack = this.focusInside(this.poolPanel);
		this._poolOpen = false;
		if (this.poolPanel) this.poolPanel.classList.add('hidden');
		if (this.poolTrigger) this.poolTrigger.classList.remove('hidden');
		if (handBack && this.poolTrigger && this.poolTrigger.focus)
			this.poolTrigger.focus();
	},

	// Open the picker from a selected row: the same accordion, with that
	// country expanded and a "remove this country" row at the end. A country
	// not yet in the set is added whole.
	poolOpenCountry: function (cc, edit) {
		if (!this.poolCountryHas(cc).has)
			this.poolSetWhole(cc);
		this._poolEdit = !!edit;
		this._poolCountry = cc;
		this._poolExpanded = {};
		this._poolExpanded[cc] = true;
		this._poolFilter = '';
		this._poolV6Only = this.requireV6Active();
		this._poolOpen = true;
		this.bindPanelEscape(this.poolPanel, 'poolClosePanel');
		if (this.poolTrigger) this.poolTrigger.classList.add('hidden');
		this.poolPanel.classList.remove('hidden');
		this.poolRenderPanel();
	},

	// Expand or collapse one country's cities in place. Presentation only.
	poolToggleExpand: function (cc) {
		this._poolExpanded = this._poolExpanded || {};
		if (this._poolExpanded[cc])
			delete this._poolExpanded[cc];
		else
			this._poolExpanded[cc] = true;
		this.poolRenderCountryList();
	},

	// The panel: a head with Close, a filter, then the accordion. Two events
	// reach this: a genuine open, where focus belongs in the filter box, and
	// a repaint under the user's hands, where focus stays where it is.
	poolRenderPanel: function () {
		var panel = this.poolPanel;
		if (!panel)
			return;
		var hadFocus = this.focusInside(panel);
		var filt = null;
		this.repaintKeepingFocus(panel, L.bind(function () {
			filt = this.poolRenderPanelBody(panel);
		}, this));
		if (!hadFocus && filt)
			setTimeout(function () { try { filt.focus(); } catch (e) {} }, 0);
	},

	poolRenderPanelBody: function (panel) {
		dom.content(panel, nodes([]));

		var title;
		if (this._poolEdit && this._poolCountry) {
			var cflag = this.countryFlag(this._poolCountry);
			title = (cflag ? cflag + ' ' : '') + this.countryLabel(this._poolCountry);
		} else {
			title = _('Add a location');
		}
		panel.appendChild(E('div', { class: 'bw-pool-head' }, nodes([
			E('span', {}, nodes(title)),
			E('button', { type: 'button', class: 'bw-pool-x', title: _('Close'),
				'data-bw-focus': 'panel-close', 'aria-label': _('Close'),
				click: L.bind(function (ev) { ev.stopPropagation(); this.poolClosePanel(); }, this) },
				nodes('\u2715'))
		])));
		var filt = E('input', { type: 'text', class: 'cbi-input-text bw-pool-filter',
			'data-bw-focus': 'panel-filter', 'aria-label': _('Filter'),
			placeholder: _('Filter'), value: this._poolFilter });
		filt.addEventListener('input', L.bind(function () {
			this._poolFilter = filt.value;
			this.poolRenderCountryList();
		}, this));
		filt.addEventListener('click', function (ev) { ev.stopPropagation(); });
		var row = [ filt ];
		// "IPv6 only", where the question is decided per server. Disabled with
		// the reason in a mode without IPv6 rather than hidden: there it could
		// only empty the list, and a control that vanishes teaches nothing.
		// The box keeps its state while disabled, so a mode round trip
		// restores it.
		if (this.perServerV6()) {
			var v6box = E('input', { type: 'checkbox', 'data-bw-focus': 'panel-v6only',
				change: L.bind(function () {
					this._poolV6Only = v6box.checked;
					this.poolRenderCountryList();
				}, this) });
			v6box.checked = this.v6FilterOn();
			var v6title = _('Show only locations whose servers forward IPv6');
			if (!this.modeIpv6()) {
				v6box.disabled = true;
				v6box.checked = !!this._poolV6Only;
				v6title = _('No %s server forwards IPv6, so this would empty the list.')
					.format(this.hopLabel(this.hopMode()));
			}
			row.push(E('label', { class: 'bw-check bw-pool-v6only', title: v6title }, nodes([
				v6box, _('IPv6 only') ])));
		}
		panel.appendChild(E('div', { class: 'bw-pool-filterrow' }, nodes(row)));
		panel.appendChild(E('div', { class: 'bw-pool-legend' },
			nodes(_('Average server load, and the number of servers in brackets.'))));
		this._poolListEl = E('div', {});
		panel.appendChild(this._poolListEl);
		this.poolRenderCountryList();
		return filt;
	},

	// The metadata half of an accordion row: the average-load dot and
	// figure (only when the tree carries them), then the server count and
	// the IPv6 count label.
	poolMetaKids: function (count, avg, v6row) {
		var kids = [];
		if (typeof avg === 'number') {
			kids.push(E('span', { class: 'bw-dot ' + this.srvLoadClass(avg),
				title: _('Average load of these servers') }));
			kids.push(E('span', { title: _('Average load of these servers') }, nodes('%d%%'.format(avg))));
		}
		kids.push(E('span', { title: _('Number of servers') }, nodes('(%d)'.format(count) + this.v6CountLabel(v6row))));
		return kids;
	},

	poolRenderCountryList: function () {
		var el = this._poolListEl;
		if (!el)
			return;
		// Activating a row re-renders the whole list under the finger that
		// pressed it; focus is carried across by key.
		this.repaintKeepingFocus(el, L.bind(function () {
			this.poolRenderCountryRows(el);
		}, this));
	},

	// One row of the accordion's hit cell: a button that toggles, the mark
	// in its box cell and the rest of the row beside it. aria-pressed carries
	// what the mark says, which a screen reader never sees; "mixed" is what
	// ARIA has for a country with some of its cities picked.
	accHit: function (key, pressed, mark, onToggle, kids) {
		return E('button', { type: 'button', class: 'bw-rowbtn bw-acc-hit',
			'data-bw-focus': key, 'aria-pressed': pressed,
			click: function (ev) { ev.stopPropagation(); onToggle(); } },
			nodes([ E('span', { class: 'box' }, nodes(mark)) ].concat(kids)));
	},

	poolRenderCountryRows: function (el) {
		dom.content(el, nodes([]));
		var f = (this._poolFilter || '').toLowerCase();
		var any = false;
		var hop = this.hopMode();
		var v6only = this.v6FilterOn();
		var v6hidden = 0;
		var v6chidden = 0;
		this.filteredCountries().forEach(L.bind(function (c) {
			if (f && c.name.toLowerCase().indexOf(f) < 0 && c.code.toLowerCase().indexOf(f) < 0)
				return;
			if (v6only && !(c.ipv6_count > 0)) {
				// Dropped, but never silently: counted and reported below.
				v6hidden++;
				return;
			}
			any = true;
			var cc = c.code;
			var st = this.poolCountryHas(cc);
			var open = !!(this._poolExpanded || {})[cc];
			// Whole: a ticked box; some cities: a small square; none: blank.
			// The square (U+25AA) is in the theme font, unlike the half circle
			// that came out as tofu on the router.
			el.appendChild(E('div', { class: 'bw-pool-row bw-acc-row' +
				(st.has ? ' is-in' : '') + (open ? ' bw-acc-open' : '') }, nodes([
				this.accHit('cc:' + cc, st.whole ? 'true' : (st.has ? 'mixed' : 'false'),
					st.whole ? '\u2611' : (st.has ? '\u25AA' : ''),
					L.bind(function () { this.poolToggleWhole(cc); }, this), [
						E('span', { class: 'grow' }, nodes([ this.flagNode(cc), ' ' + c.name ])),
						E('span', { class: 'bw-acc-meta' },
							nodes(this.poolMetaKids(c.gateway_count || 0, this.loadOf(c, hop), c)))
					]),
				c.cities && c.cities.length
					? E('button', { type: 'button', class: 'bw-rowbtn bw-acc-exp',
						'data-bw-focus': 'exp:' + cc,
						'aria-expanded': open ? 'true' : 'false',
						'aria-label': (open ? _('Hide the cities of %s') : _('Show the cities of %s')).format(c.name),
						title: open ? _('Hide cities') : _('Show cities'),
						click: L.bind(function (ev) { ev.stopPropagation(); this.poolToggleExpand(cc); }, this) },
						nodes(open ? '\u25BE' : '\u203A'))
					: E('span', { class: 'bw-acc-exp' })
			])));
			if (!open)
				return;
			(c.cities || []).forEach(L.bind(function (city) {
				if (v6only && !(city.ipv6_count > 0)) {
					v6chidden++;
					return;
				}
				var on = st.whole || !!st.cities[city.code];
				// The city's expand cell is an inert spacer that keeps the
				// column aligned; a tab stop on it would do nothing.
				el.appendChild(E('div', { class: 'bw-pool-row bw-acc-row bw-acc-city' +
					(on ? ' is-in' : '') }, nodes([
					this.accHit('city:' + city.code, on ? 'true' : 'false', on ? '\u2611' : '\u2610',
						L.bind(function () { this.poolToggleCity(cc, city.code); }, this), [
							E('span', { class: 'grow' }, nodes(city.name)),
							E('span', { class: 'bw-acc-meta' },
								nodes(this.poolMetaKids(this.countOf(city, hop), this.loadOf(city, hop), city)))
						]),
					E('span', { class: 'bw-acc-exp' })
				])));
			}, this));
		}, this));
		if (!any)
			el.appendChild(E('div', { class: 'bw-pool-row is-in' }, nodes(_('No matches'))));
		// The narrowing is always said: a location that silently disappeared
		// would make the backend's later "no IPv6 servers in the selected
		// locations" impossible to act on. Countries and cities each get
		// their own line.
		if (v6hidden > 0)
			el.appendChild(E('div', { class: 'bw-pool-row is-in bw-pool-v6hidden' },
				nodes(v6hidden === 1
					? _('1 country is hidden because it has no IPv6 servers.')
					: _('%d countries are hidden because they have no IPv6 servers.').format(v6hidden))));
		if (v6chidden > 0)
			el.appendChild(E('div', { class: 'bw-pool-row is-in bw-pool-v6hidden' },
				nodes(v6chidden === 1
					? _('1 city is hidden because it has no IPv6 servers.')
					: _('%d cities are hidden because they have no IPv6 servers.').format(v6chidden))));
		if (this._poolEdit) {
			var rmcc = this._poolCountry;
			el.appendChild(E('div', { class: 'bw-pool-sep' }));
			el.appendChild(E('div', { class: 'bw-pool-row bw-acc-row bw-pool-remove' }, nodes([
				E('button', { type: 'button', class: 'bw-rowbtn bw-acc-hit',
					'data-bw-focus': 'rm:' + rmcc,
					click: L.bind(function (ev) {
						ev.stopPropagation();
						this.poolRemoveCountry(rmcc);
						this.poolClosePanel();
					}, this) }, nodes([
						E('span', { class: 'box', 'aria-hidden': 'true' }, nodes('\uD83D\uDDD1')),
						E('span', { class: 'grow' }, nodes(_('Remove this country')))
					])),
				E('span', { class: 'bw-acc-exp' })
			])));
		}
	},

	srvLoadClass: function (load) {
		if (typeof load !== 'number')
			return '';
		return load < 50 ? 'bw-dot-lo' : (load < 80 ? 'bw-dot-mid' : 'bw-dot-hi');
	},

	// The server the tunnel is on right now (live status).
	srvCurrentGateway: function () {
		return (this.status && this.status.gateway) || '';
	},

	// Whether server `r` is what `id` names: its id, or one of the aliases
	// the backend also accepts for a pin.
	relayMatches: function (r, id) {
		if (!r || !id)
			return false;
		return r.id === id || (Array.isArray(r.aliases) && r.aliases.indexOf(id) >= 0);
	},

	srvRelayByHost: function (id) {
		var found = null;
		((this._serverData && this._serverData.relays) || []).forEach(L.bind(function (r) {
			if (!found && this.relayMatches(r, id))
				found = r;
		}, this));
		return found;
	},

	// The quick "Lowest load" pick is a pin like any other, so it draws from
	// the same pool the list shows: the requirement and the feature filters.
	srvLowestLoad: function () {
		var best = null;
		((this._serverData && this._serverData.relays) || []).forEach(L.bind(function (r) {
			if (typeof r.load !== 'number')
				return;
			if (!this.srvOffered(r))
				return;
			if (!best || r.load < best.load)
				best = r;
		}, this));
		return best;
	},

	// Whether a server is on offer in the panel: the IPv6 requirement (which
	// the backend enforces) and the feature view filters.
	srvOffered: function (r) {
		if (this.requireV6Active() && !this.relayHasV6(r))
			return false;
		var want = this.featureFilters();
		var feats = Array.isArray(r.features) ? r.features : [];
		var declared = this.declaredFeatures();
		for (var i = 0; i < declared.length; i++)
			if (want[declared[i]] && feats.indexOf(declared[i]) < 0)
				return false;
		return true;
	},

	// The feature filters of the form's provider. They are kept per
	// provider, so a filter ticked for one provider neither follows the user
	// to another one's instance nor is lost on the way back; and only
	// features the provider declares are ever evaluated, so a filter can
	// never narrow the list without its checkbox on screen.
	featureFilters: function () {
		var pid = this.providerId();
		this._srvFeatures = this._srvFeatures || {};
		if (!Object.prototype.hasOwnProperty.call(this._srvFeatures, pid))
			this._srvFeatures[pid] = {};
		return this._srvFeatures[pid];
	},

	// The trigger shows the current pin (load dot, city, name) or "Automatic
	// server". Clear sits beside it, never inside it: a button inside a
	// button is not something a browser or a screen reader handles, and it
	// exists only while something is pinned.
	srvRenderTrigger: function () {
		var t = this.srvTrigger;
		if (!t)
			return;
		this.srvRenderTriggerBody(t);
		if (this.srvClear)
			this.srvClear.classList.toggle('hidden', !this._serverChosen || !!this._srvOpen);
	},

	// Clear the pin from the button beside the trigger. The button hides
	// itself, so the keyboard is handed to the trigger it belonged to.
	srvClearPin: function (ev) {
		if (ev && ev.preventDefault)
			ev.preventDefault();
		if (ev && ev.stopPropagation)
			ev.stopPropagation();
		var handBack = this.focusInside(this.srvClear);
		this.srvSetChosen('');
		if (handBack && this.srvTrigger && this.srvTrigger.focus)
			this.srvTrigger.focus();
	},

	srvRenderTriggerBody: function (t) {
		var id = this._serverChosen;
		if (!id) {
			dom.content(t, nodes(_('Automatic server')));
			return;
		}
		var r = this.srvRelayByHost(id);
		var kids;
		if (r) {
			var flag = this.countryFlag(r.country);
			kids = [
				E('span', { class: 'bw-dot ' + this.srvLoadClass(r.load) }),
				E('span', {}, nodes(' ' + (flag ? flag + ' ' : '') +
					'%s / %s'.format(r.city || '?', r.name || r.id) +
					(r.load != null ? ' (%d%%)'.format(r.load) : '')))
			];
		} else if (this._serverError) {
			// Not found in a list that failed to load says nothing about the set.
			kids = [ E('span', {}, nodes(id)) ];
		} else {
			kids = [ E('span', {}, nodes(_('%s (not in the set)').format(id))) ];
		}
		dom.content(t, nodes(kids));
	},

	// Opens the panel; see poolOpenPanel() for why this is not a toggle.
	srvOpenPanel: function () {
		if (this._srvOpen)
			return;
		this._srvFilter = '';
		this._srvOpen = true;
		this.bindPanelEscape(this.srvPanel, 'srvClosePanel');
		if (this.srvTrigger) this.srvTrigger.classList.add('hidden');
		if (this.srvClear) this.srvClear.classList.add('hidden');
		this.srvPanel.classList.remove('hidden');
		this.srvRenderPanel();
	},

	srvClosePanel: function () {
		var handBack = this.focusInside(this.srvPanel);
		this._srvOpen = false;
		if (this.srvPanel) this.srvPanel.classList.add('hidden');
		if (this.srvTrigger) this.srvTrigger.classList.remove('hidden');
		if (this.srvClear) this.srvClear.classList.toggle('hidden', !this._serverChosen);
		if (handBack && this.srvTrigger && this.srvTrigger.focus)
			this.srvTrigger.focus();
	},

	srvSetChosen: function (id) {
		this._serverChosen = id || '';
		this.markDirty();
		this.updateRotationAvailability();
		this.srvRenderTrigger();
		this.srvClosePanel();
	},

	srvRenderPanel: function () {
		var panel = this.srvPanel;
		if (!panel)
			return;
		var hadFocus = this.focusInside(panel);
		var filt = null;
		this.repaintKeepingFocus(panel, L.bind(function () {
			filt = this.srvRenderPanelBody(panel);
		}, this));
		if (!hadFocus && filt)
			setTimeout(function () { try { filt.focus(); } catch (e) {} }, 0);
	},

	srvRenderPanelBody: function (panel) {
		dom.content(panel, nodes(''));
		panel.appendChild(E('div', { class: 'bw-pool-head' }, nodes([
			E('span', {}, nodes(_('Pick a server'))),
			E('button', { type: 'button', class: 'bw-pool-x', title: _('Close'),
				'data-bw-focus': 'srv-panel-close', 'aria-label': _('Close'),
				click: L.bind(function (ev) { ev.stopPropagation(); this.srvClosePanel(); }, this) },
				nodes('\u2715'))
		])));
		var filt = E('input', { type: 'text', class: 'cbi-input-text bw-pool-filter',
			'data-bw-focus': 'srv-panel-filter', 'aria-label': _('Filter servers'),
			placeholder: _('Filter servers'), value: this._srvFilter });
		filt.addEventListener('input', L.bind(function () {
			this._srvFilter = filt.value;
			this.srvRenderList();
		}, this));
		filt.addEventListener('click', function (ev) { ev.stopPropagation(); });
		// The provider's declared features, as view filters. Undeclared tags
		// get none: nothing says what they mean.
		var filters = this.featureFilters();
		var row = [];
		this.declaredFeatures().forEach(L.bind(function (id) {
			var box = E('input', { type: 'checkbox', 'data-bw-focus': 'srv-feat:' + id,
				change: L.bind(function () {
					filters[id] = box.checked;
					this.srvRenderList();
				}, this) });
			box.checked = !!filters[id];
			row.push(E('label', { class: 'bw-check bw-feat',
				title: _('Show only servers with this feature') }, nodes([ box, this.featureInfo(id).label ])));
		}, this));
		// The filter box takes the whole width; the feature filters follow
		// on a line of their own, so they never split around it.
		panel.appendChild(E('div', { class: 'bw-pool-filterrow' }, nodes([ filt ])));
		if (row.length)
			panel.appendChild(E('div', { class: 'bw-feat-row' }, nodes(row)));
		this._srvListEl = E('div', {});
		panel.appendChild(this._srvListEl);
		this.srvRenderList();
		return filt;
	},

	// Extra nodes a plugin wants on a server row (Proton: the entry country
	// of a Secure Core server).
	describeServer: function (r) {
		var pl = this.plugin();
		if (!pl || typeof pl.describeServer !== 'function')
			return [];
		try {
			var out = pl.describeServer(r, { countryLabel: L.bind(this.countryLabel, this), nodes: nodes });
			return Array.isArray(out) ? out : (out ? [ out ] : []);
		} catch (e) {
			return [];
		}
	},

	srvRenderList: function () {
		var el = this._srvListEl;
		if (!el)
			return;
		dom.content(el, nodes(''));
		// A list that could not be loaded completely says so above whatever it
		// still shows (the last complete one), with the way out next to it.
		if (this._serverError)
			el.appendChild(E('div', { class: 'bw-pool-row is-in bw-srv-error', role: 'alert' }, nodes([
				E('span', { class: 'grow' }, nodes(
					_('The server list could not be loaded: %s').format(this._serverError))),
				E('button', { type: 'button', class: 'cbi-button bw-srv-retry',
					'data-bw-focus': 'srv-retry',
					click: L.bind(function (ev) { ev.stopPropagation(); this.refreshServerList(); }, this) },
					nodes(_('Try again')))
			])));
		var chosen = this._serverChosen;
		var current = this.srvCurrentGateway();
		var f = (this._srvFilter || '').toLowerCase();
		var feats = this.declaredFeatures();

		el.appendChild(E('button', { type: 'button', class: 'bw-rowbtn bw-pool-row bw-srv-quick' +
			(chosen ? '' : ' is-chosen'),
			'data-bw-focus': 'srv:auto', 'aria-pressed': chosen ? 'false' : 'true',
			click: L.bind(function (ev) { ev.stopPropagation(); this.srvSetChosen(''); }, this) }, nodes([
				E('span', { class: 'box' }, nodes(chosen ? '' : '\u2611')),
				E('span', { class: 'grow' }, nodes(_('Automatic: picked from the locations'))),
				chosen ? '' : E('span', { class: 'bw-chosen' }, nodes(_('selected')))
			])));
		var best = this.srvLowestLoad();
		if (best) {
			var bn = this.countryLabel(best.country);
			el.appendChild(E('button', { type: 'button', class: 'bw-rowbtn bw-pool-row bw-srv-quick',
				'data-bw-focus': 'srv:lowest',
				click: L.bind(function (ev) { ev.stopPropagation(); this.srvSetChosen(best.id); }, this) }, nodes([
					E('span', { class: 'box', 'aria-hidden': 'true' }, nodes('\u26A1')),
					E('span', { class: 'grow' }, nodes(_('Lowest load: %s').format(best.city || bn) +
						(best.load != null ? ' (%d%%)'.format(best.load) : ''))),
					E('span', { class: 'bw-dot ' + this.srvLoadClass(best.load) })
				])));
		}
		el.appendChild(E('div', { class: 'bw-pool-sep' }));

		// The IPv6 badge only means something under ipv6_mode 'auto' and where
		// the answer differs per server: that is the one case where it
		// changes what happens to a client's traffic.
		var showV6 = this.perServerV6() && (this.v6Sel ? this.v6Sel.value
			: (uci.get('burrow', this.instance, 'ipv6_mode') || 'block')) === 'auto';
		var onlyV6 = this.requireV6Active();

		var groups = [], byCode = {};
		((this._serverData && this._serverData.relays) || []).forEach(L.bind(function (r) {
			// An ineligible server is not merely unlabelled: it is not on
			// offer, because the backend would refuse it. Groups are built from
			// the surviving rows, so an emptied country does not appear.
			if (!this.srvOffered(r))
				return;
			var cname = this.countryLabel(r.country);
			var hay = (cname + ' / ' + (r.city || '') + ' / ' + (r.name || r.id)).toLowerCase();
			if (f && !this.relayMatches(r, chosen) && hay.indexOf(f) < 0)
				return;
			var g = byCode[r.country];
			if (!g) {
				g = { name: cname, flag: this.countryFlag(r.country), rows: [] };
				byCode[r.country] = g;
				groups.push(g);
			}
			g.rows.push(r);
		}, this));
		groups.forEach(L.bind(function (g) {
			// Sorted by the number the row shows; the tiebreak is numeric-aware
			// so NL#27 does not come before NL#5.
			g.rows.sort(function (a, b) {
				var al = typeof a.load === 'number' ? a.load : 999;
				var bl = typeof b.load === 'number' ? b.load : 999;
				if (al !== bl)
					return al - bl;
				return (a.name || a.id || '').localeCompare(
					b.name || b.id || '', undefined, { numeric: true });
			});
			el.appendChild(E('div', { class: 'bw-srv-grp' }, nodes((g.flag ? g.flag + ' ' : '') +
				'%s (%d)'.format(g.name, g.rows.length))));
			g.rows.forEach(L.bind(function (r) {
				var isCur = current && this.relayMatches(r, current);
				var isPin = this.relayMatches(r, chosen);
				var badges = (Array.isArray(r.features) ? r.features : []).filter(function (x) {
					return feats.indexOf(x) >= 0;
				}).map(L.bind(function (x) {
					return E('span', { class: 'bw-badge bw-feat-badge' }, nodes(this.featureInfo(x).badge));
				}, this));
				// Each tag is its own item of the meta group, so two never run
				// together, and the group wraps under the name instead of
				// squeezing it.
				var meta = [];
				var desc = this.describeServer(r);
				if (desc.length)
					meta.push(E('span', { class: 'bw-tagline' }, nodes(desc)));
				meta = meta.concat(badges);
				if (showV6 && this.relayHasV6(r))
					meta.push(E('span', { class: 'bw-srv-v6',
						title: _('This server forwards IPv6 through the tunnel') }, nodes(_('IPv6'))));
				if (isCur)
					meta.push(E('span', { class: 'bw-srv-cur' }, nodes('\u25CF ' + _('connected now'))));
				if (isPin)
					meta.push(E('span', { class: 'bw-chosen' }, nodes(_('selected'))));
				el.appendChild(E('button', { type: 'button',
					class: 'bw-rowbtn bw-pool-row bw-srv-row' + (isPin ? ' is-chosen' : ''),
					'data-bw-focus': 'srv:' + r.id,
					'aria-pressed': isPin ? 'true' : 'false',
					click: L.bind(function (ev) { ev.stopPropagation(); this.srvSetChosen(r.id); }, this) }, nodes([
						E('span', { class: 'bw-dot ' + this.srvLoadClass(r.load) }),
						E('span', { class: 'bw-srv-main' }, nodes([
							E('span', { class: 'bw-srv-name' }, nodes('%s / %s'.format(r.city || '?', r.name || r.id))),
							E('span', { class: 'bw-srv-meta' }, nodes(meta))
						])),
						E('span', { class: 'bw-srv-load', title: _('Server load') },
							nodes(r.load != null ? _('%d%% load').format(r.load) : ''))
					])));
			}, this));
		}, this));

		if (chosen && !this.srvChosenOfferable())
			el.appendChild(E('div', { class: 'bw-pool-row is-in' }, nodes(
				(this.srvRelayByHost(chosen) && onlyV6 && !this.relayHasV6(this.srvRelayByHost(chosen)))
					? _('%s (does not forward IPv6)').format(chosen)
					: _('%s (not in the set)').format(chosen))));
		else if (!groups.length)
			// Say which emptiness this is: "No matches" under an active
			// requirement would send the user to widen a filter that is not
			// the problem.
			el.appendChild(E('div', { class: 'bw-pool-row is-in' },
				nodes((onlyV6 && !f) ? _('No server in these locations forwards IPv6.')
					: _('No matches'))));
	},

	// ── card chrome ──────────────────────────────────────────────────────

	// One header line for every card: led, label, detail, actions. An
	// explicit grid, never flex-wrap: the detail is the only column that
	// flexes, so a long server name is ellipsised in its own column instead
	// of pushing the buttons onto a second row.
	//
	// `primary` is always visible. `secondary` is inline from 34em and behind
	// More below it. More is built only when there is something to reveal.
	cardLine: function (card, led, label, detail, primary, secondary) {
		var kids = [
			E('span', { class: 'bw-led ' + led }),
			E('span', { class: 'bw-line-label' }, nodes(label)),
			E('span', { class: 'bw-grow', title: detail || '' }, nodes(detail || ''))
		];
		var acts = (primary || []).slice();
		if ((secondary || []).length)
			acts.push(E('button', { class: 'cbi-button bw-kebab', type: 'button',
				'aria-expanded': (card && card.classList && card.classList.contains('bw-acts-open')) ? 'true' : 'false',
				'data-bw-focus': 'kebab',
				click: L.bind(function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					card.classList.toggle('bw-acts-open');
				}, this) }, nodes(_('More'))));
		if (acts.length)
			kids.push(E('span', { class: 'bw-acts' }, nodes(acts)));
		if ((secondary || []).length)
			kids.push(E('span', { class: 'bw-sec' }, nodes(secondary)));
		return E('div', { class: 'bw-line' }, nodes(kids));
	},

	// Repaint `container` without throwing away the keyboard. dom.content()
	// replaces a container's children, and a browser blurs whatever it
	// removes, even when the same node goes straight back in. Controls carry
	// a stable data-bw-focus key describing what they do, not where they
	// sit; when the key is gone, focus goes to `fallback` if one is offered.
	repaintKeepingFocus: function (container, build, fallback) {
		var doc = container && container.ownerDocument;
		var active = doc && doc.activeElement;
		var key = null;
		if (active && active !== container && container.contains &&
			container.contains(active) && active.getAttribute)
			key = active.getAttribute('data-bw-focus');
		build();
		if (key == null)
			return;
		var back = container.querySelector &&
			container.querySelector('[data-bw-focus="' + key + '"]');
		if (!back && fallback && fallback.focus)
			back = fallback;
		if (back && back.focus)
			back.focus();
	},

	// Whether the keyboard is currently somewhere inside this element. Asked
	// before hiding a panel: hiding a focused element blurs it.
	focusInside: function (el) {
		var doc = el && el.ownerDocument;
		var active = doc && doc.activeElement;
		return !!(active && el.contains && el.contains(active));
	},

	// Cards are repainted by the status poll, and a repaint assigns
	// className wholesale. The open-menu flag is carried across, or a menu
	// the user has just opened shuts by itself within five seconds.
	keepOpenFlag: function (card, cls) {
		return (card && card.classList && card.classList.contains('bw-acts-open'))
			? cls + ' bw-acts-open' : cls;
	},

	// A labelled fact. Label and value are separate elements, so the value
	// can ellipsise on its own.
	fact: function (label, value) {
		return E('div', { class: 'bw-fact' }, nodes([
			E('b', {}, nodes(label)), E('span', {}, nodes(value))
		]));
	},

	// ── tabs ─────────────────────────────────────────────────────────────

	// The tab the page opens on: the one the address names (#instances,
	// #providers), else the one this browser showed last, else Instances.
	// Storage may be missing or refuse (a private window); the page works
	// the same without it.
	initialTab: function () {
		var h = '';
		try {
			h = String(window.location.hash || '').replace(/^#/, '');
		} catch (e) {}
		if (TABS.indexOf(h) >= 0)
			return h;
		var s = null;
		try {
			s = window.localStorage.getItem(TAB_KEY);
		} catch (e) {}
		return TABS.indexOf(s) >= 0 ? s : 'instances';
	},

	// The theme's own tab menu (cbi-tabmenu, cbi-tab, cbi-tab-disabled),
	// with the roles a screen reader needs to read it as tabs. The links
	// carry the address of their tab, so one can be opened in a new window
	// or bookmarked.
	buildTabMenu: function () {
		this.tabLinks = {};
		this.tabItems = {};
		var titles = { instances: _('Instances'), providers: _('Providers') };
		return E('ul', { class: 'cbi-tabmenu', role: 'tablist' }, nodes(TABS.map(L.bind(function (id) {
			var a = E('a', { href: '#' + id, role: 'tab', id: 'bw-tab-' + id,
				'aria-controls': 'bw-panel-' + id, 'data-bw-focus': 'tab:' + id,
				click: L.bind(function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					this.showTab(id, true);
				}, this),
				keydown: L.bind(this.tabKey, this, id) }, nodes(titles[id]));
			this.tabLinks[id] = a;
			this.tabItems[id] = E('li', { role: 'presentation' }, nodes(a));
			return this.tabItems[id];
		}, this))));
	},

	// Left and Right (Home and End) move between the tabs, as a tab list
	// does; Tab itself leaves the list for the open panel.
	tabKey: function (id, ev) {
		var at = TABS.indexOf(id);
		var to = null;
		if (ev.key === 'ArrowRight')
			to = TABS[(at + 1) % TABS.length];
		else if (ev.key === 'ArrowLeft')
			to = TABS[(at + TABS.length - 1) % TABS.length];
		else if (ev.key === 'Home')
			to = TABS[0];
		else if (ev.key === 'End')
			to = TABS[TABS.length - 1];
		if (to == null)
			return;
		if (ev.preventDefault)
			ev.preventDefault();
		this.showTab(to, true);
		if (this.tabLinks[to] && this.tabLinks[to].focus)
			this.tabLinks[to].focus();
	},

	// Show one tab. `remember`: a choice of the user's, written to the
	// address (without a jump or a history entry) and to this browser.
	showTab: function (id, remember) {
		if (TABS.indexOf(id) < 0)
			id = 'instances';
		this.tab = id;
		TABS.forEach(L.bind(function (t) {
			var on = (t === id);
			if (this.tabItems && this.tabItems[t])
				this.tabItems[t].className = on ? 'cbi-tab' : 'cbi-tab-disabled';
			if (this.tabLinks && this.tabLinks[t]) {
				this.tabLinks[t].setAttribute('aria-selected', on ? 'true' : 'false');
				this.tabLinks[t].setAttribute('tabindex', on ? '0' : '-1');
			}
			if (this.tabPanels && this.tabPanels[t])
				this.tabPanels[t].classList.toggle('hidden', !on);
		}, this));
		if (!remember)
			return;
		try {
			window.localStorage.setItem(TAB_KEY, id);
		} catch (e) {}
		try {
			if (window.history && window.history.replaceState)
				window.history.replaceState(null, '', '#' + id);
		} catch (e) {}
	},

	// ── providers ────────────────────────────────────────────────────────

	// The instances that use a provider, by name.
	providerInstances: function (pid) {
		return (this.instances || []).filter(function (st) {
			return (st.provider || uci.get('burrow', st.instance, 'provider') || '') === pid;
		}).map(function (st) { return st.instance; });
	},

	// A list of names in a sentence: "a", "a and b", "a, b and c".
	nameList: function (list) {
		if (list.length < 2)
			return list.join('');
		return _('%s and %s').format(list.slice(0, -1).join(', '), list[list.length - 1]);
	},

	// The order of the Providers tab and of the provider choice: providers
	// that instances use, then the ones ready to use (signed in, or without
	// a sign-in), then the rest, by name within each group. Nothing here
	// knows any provider: the order follows from state alone, however many
	// are installed.
	providerRanked: function (ids) {
		var self = this;
		var rank = function (pid) {
			if (self.providerInstances(pid).length)
				return 0;
			var p = self.prov(pid) || {};
			if (self.usable(pid) && ((p.session || {}).logged_in === true || (p.caps || {}).login === 'none'))
				return 1;
			return 2;
		};
		return (ids || this.providerOrder()).map(function (pid) {
			return { pid: pid, rank: rank(pid), name: String(self.providerLabel(pid)) };
		}).sort(function (a, b) {
			if (a.rank !== b.rank)
				return a.rank - b.rank;
			var c = a.name.localeCompare(b.name);
			return c || (a.pid < b.pid ? -1 : (a.pid > b.pid ? 1 : 0));
		}).map(function (e) { return e.pid; });
	},

	// What the Providers tab says about one provider, as data: the light, one
	// short line, the explanation shown in its detail, the actions of its
	// row, and whether it needs the user. A session expiry is not an outage:
	// the tunnels and rotation keep working from the cache, so it stays calm.
	providerStatus: function (pid) {
		var p = this.prov(pid) || {};
		var label = this.providerLabel(pid);
		var st = p.session || {};
		var out = { led: 'bw-led-ok', short: '', explain: null, actions: [], attention: false };
		var signIn = function (lbl, step) {
			return { key: 'login', label: lbl, cls: 'cbi-button cbi-button-apply',
				fn: [ 'showLoginModal', pid, step ] };
		};
		var signOut = { key: 'sign-out', label: _('Sign out'), cls: 'cbi-button cbi-button-remove',
			fn: [ 'confirmLogout', pid ] };

		if (p.unavailable || !p.caps) {
			out.led = 'bw-led-bad';
			out.short = _('unavailable');
			out.explain = _('The provider package could not be loaded: %s').format((p.problems || []).join('; ') || '?');
			out.attention = true;
			return out;
		}
		if (!p.plugin) {
			out.led = 'bw-led-bad';
			out.short = _('no web interface plugin');
			out.explain = (p.pluginProblem === 'version')
				? _('The web interface plugin of this provider was written for another version of burrow. Update the provider package and luci-app-burrow together.')
				: _('The web interface plugin of this provider is missing. Reinstall the provider package.');
			out.attention = true;
			return out;
		}
		if (p.caps.login === 'none') {
			// Nothing to sign in to: the plugin says what there is, if it can.
			var said = this.pluginSummary(pid);
			out.short = said || _('no sign-in needed');
			var act = this.pluginRowAction(pid);
			if (act)
				out.actions.push({ key: 'row-action', label: act.label, cls: 'cbi-button cbi-button-action',
					handler: act.handler });
			return out;
		}
		if (st.logged_in === true) {
			out.short = st.expires_at ? _('signed in, session until %s').format(fmtDay(st.expires_at))
				: _('signed in');
			if (st.account)
				out.short = st.account + ', ' + out.short;
			// What signing out does not do at the provider (Nord: the token
			// stays valid there), said next to the Sign out button.
			out.explain = this.signOutNote(pid);
			out.actions.push({ key: 'update-list', label: _('Update server list'), cls: 'cbi-button',
				fn: [ 'handleRefreshLocations', pid ] });
			out.actions.push(signOut);
			return out;
		}
		out.attention = true;
		if (st.action === 'second_factor') {
			out.led = 'bw-led-warn';
			out.short = _('second factor required');
			out.explain = _('The password was accepted. Enter the code from your authenticator to finish signing in.');
			out.actions.push(signIn(_('Enter code'), 'second_factor'));
		} else if (st.action && st.action !== 'login' && this.statusAction(pid, st.action)) {
			var sa = this.statusAction(pid, st.action);
			out.led = 'bw-led-warn';
			out.short = sa.detail || sa.label;
			out.explain = sa.explain || null;
			if (sa.handler)
				out.actions.push({ key: 'login', label: sa.label, cls: 'cbi-button cbi-button-apply',
					handler: sa.handler });
		} else if (st.expires_at && st.expires_at * 1000 <= Date.now()) {
			out.led = 'bw-led-warn';
			out.short = _('session expired');
			out.explain = _('The tunnels keep running, but the server list cannot be updated and this router cannot register with the provider again. Sign in again to restore that.');
			out.actions.push(signIn(_('Sign in again'), ''));
		} else {
			out.led = 'bw-led-bad';
			out.short = _('not signed in');
			out.explain = p.caps.servers_need_login
				? _('%s needs your account to fetch the server list and register this router.').format(label)
				: _('%s needs your account to register this router.').format(label);
			out.actions.push(signIn(_('Sign in'), ''));
		}
		// A session the provider keeps but cannot use (an action other than
		// the sign-in form or a pending second factor, e.g. Mullvad's
		// account_expired): whatever the plugin offers for it, the user can
		// always sign out, and so sign in with another account.
		if (st.action && st.action !== 'login' && st.action !== 'second_factor')
			out.actions.push(signOut);
		return out;
	},

	// The plugin's short line for a provider without a sign-in (WireGuard:
	// how many files are imported), or null.
	pluginSummary: function (pid) {
		var pl = this.plugin(pid);
		if (!pl || typeof pl.summary !== 'function')
			return null;
		try {
			var s = pl.summary(this.providerApi(pid));
			return (typeof s === 'string' && s) ? s : null;
		} catch (e) {
			return null;
		}
	},

	// The plugin's own action for the row of a provider without a sign-in
	// (WireGuard: Import), or null: { label, handler }.
	pluginRowAction: function (pid) {
		var pl = this.plugin(pid);
		if (!pl || typeof pl.rowAction !== 'function')
			return null;
		try {
			var a = pl.rowAction(this.providerApi(pid));
			return (a && a.label && typeof a.handler === 'function') ? a : null;
		} catch (e) {
			return null;
		}
	},

	// The Providers tab and, on the Instances tab, the lines about providers
	// that need the user. Called on every status poll: each row is built
	// once and repaints itself keeping focus, and a plugin's settings block
	// is put into its row once, so a poll never throws away a fetched list
	// or an unsaved choice.
	renderBand: function () {
		this.renderAttention();
		if (!this.provListEl)
			return;
		this._provRows = this._provRows || {};
		var ids = this.providerRanked();
		var rows = ids.map(L.bind(function (pid) {
			var r = this.providerRow(pid);
			this.paintProviderRow(pid, r);
			return r.wrap;
		}, this));
		if (!ids.length)
			rows = [ E('p', { class: 'bw-prov-none' },
				nodes(_('No provider package is installed, so no instance can connect.'))) ];
		// Rows are kept and only moved when the order changes (a provider
		// signed in, or got its first instance). Moving a row takes it out of
		// the page for a moment, which blurs whatever is focused in it; that
		// element is still the same one, so it gets the focus back.
		var prev = this._provOrder || [];
		var same = prev.length === rows.length && rows.every(function (c, i) { return c === prev[i]; });
		this._provOrder = rows;
		if (same)
			return;
		var doc = this.provListEl.ownerDocument;
		var active = doc && doc.activeElement;
		var had = active && this.provListEl.contains && this.provListEl.contains(active);
		dom.content(this.provListEl, nodes(rows));
		if (had && active.focus)
			active.focus();
	},

	// One provider's row, built once: the head that is repainted, and the
	// detail with its lines and the plugin's settings block.
	providerRow: function (pid) {
		var r = this._provRows[pid];
		if (r)
			return r;
		r = { head: E('div', { class: 'bw-prov-row' }),
			lines: E('div', { class: 'bw-prov-lines' }) };
		var kids = [ r.lines ];
		var block = this.usable(pid) ? this.providerSettings(pid) : null;
		if (block && block.node) {
			kids.push(E('div', { class: 'bw-prov-settings' }, nodes([ block.node ])));
			// The settings' own Save and Discard: they write this provider's
			// options only, and are there only while something is edited.
			r.saveErr = E('div', { class: 'bw-err hidden', role: 'alert' });
			var save = E('button', { class: 'cbi-button cbi-button-save', 'data-bw-focus': 'prov-save',
				click: L.bind(function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					return this.saveProviderSettings(pid);
				}, this) }, nodes(_('Save settings of %s').format(this.providerLabel(pid))));
			var discard = E('button', { class: 'cbi-button', 'data-bw-focus': 'prov-discard',
				click: L.bind(function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					this.discardProviderSettings(pid);
				}, this) }, nodes(_('Discard')));
			r.saveBtns = [ save, discard ];
			r.saveEl = E('div', { class: 'bw-prov-save hidden' }, nodes([ r.saveErr, save, ' ', discard ]));
			kids.push(r.saveEl);
		}
		r.detail = E('div', { class: 'bw-prov-detail hidden', id: 'bw-prov-detail-' + pid,
			role: 'region', 'aria-label': _('%s details').format(this.providerLabel(pid)) }, nodes(kids));
		r.wrap = E('div', { class: 'bw-prov', 'data-provider': pid }, nodes([ r.head, r.detail ]));
		this._provRows[pid] = r;
		return r;
	},

	paintProviderRow: function (pid, r) {
		var s = this.providerStatus(pid);
		var open = !!(this._provOpen || {})[pid];
		var users = this.providerInstances(pid);
		var label = this.providerLabel(pid);
		var acts = r.acts = s.actions.map(L.bind(function (a) {
			return E('button', { class: a.cls, 'data-bw-focus': a.key,
				click: a.handler ? L.bind(a.handler, this)
					: ui.createHandlerFn.apply(ui, [ this ].concat(a.fn)) }, nodes(a.label));
		}, this));
		var head = [
			E('button', { type: 'button', class: 'bw-rowbtn bw-prov-exp', 'data-bw-focus': 'exp',
				'aria-expanded': open ? 'true' : 'false', 'aria-controls': 'bw-prov-detail-' + pid,
				click: L.bind(function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					this.setProviderOpen(pid, !(this._provOpen || {})[pid]);
				}, this) }, nodes([
				E('span', { class: 'bw-prov-chev', 'aria-hidden': 'true' }, nodes(open ? '▾' : '▸')),
				E('span', { class: 'bw-led ' + s.led }),
				E('span', { class: 'bw-prov-name' }, nodes(label))
			])),
			E('span', { class: 'bw-prov-info' }, nodes([
				E('span', { class: 'bw-prov-state' + (s.attention ? ' bw-prov-attn' : '') }, nodes(s.short)),
				E('span', { class: 'bw-prov-count', title: users.length ? this.nameList(users) : '' },
					nodes(users.length === 0 ? _('no instances')
						: (users.length === 1 ? _('1 instance') : _('%d instances').format(users.length))))
			])),
			E('span', { class: 'bw-prov-act' }, nodes(acts))
		];
		r.wrap.className = 'bw-prov' + (open ? ' bw-prov-open' : '');
		r.detail.classList.toggle('hidden', !open);
		this.repaintKeepingFocus(r.head, function () {
			dom.content(r.head, nodes(head));
		});
		// The detail: what the row's short line cannot say. The account line
		// is the plugin's (plan, paid time), the same as the status card's.
		var lines = [];
		if (s.explain)
			lines.push(E('div', { class: 'bw-prov-line' }, nodes(s.explain)));
		var acct = this.accountFact(pid);
		if (acct)
			lines.push(E('div', { class: 'bw-facts' }, nodes([ this.fact(_('Account'), acct) ])));
		if (users.length)
			lines.push(E('div', { class: 'bw-facts' }, nodes([ this.fact(_('Instances'), this.nameList(users)) ])));
		this.repaintKeepingFocus(r.lines, function () {
			dom.content(r.lines, nodes(lines));
		});
	},

	// Open or close a provider's detail.
	setProviderOpen: function (pid, open) {
		this._provOpen = this._provOpen || {};
		if (open)
			this._provOpen[pid] = true;
		else
			delete this._provOpen[pid];
		var r = (this._provRows || {})[pid];
		if (r)
			this.paintProviderRow(pid, r);
	},

	// From a line on the Instances tab to the provider's row: the tab opens,
	// the row's detail opens, and the keyboard lands on the row's first
	// action (Sign in, Enter code, …) or on the row itself.
	openProvider: function (pid) {
		this.showTab('providers', true);
		this.setProviderOpen(pid, true);
		var r = (this._provRows || {})[pid];
		if (!r)
			return;
		var first = (r.acts || [])[0];
		var target = first || r.head.querySelector('[data-bw-focus="exp"]');
		if (target && target.focus)
			target.focus();
		try {
			if (r.wrap.scrollIntoView)
				r.wrap.scrollIntoView({ block: 'nearest' });
		} catch (e) {}
	},

	// The Instances tab's lines about providers that need the user before an
	// instance of theirs can work: one per provider, with the way there.
	// A provider nothing uses is left to the Providers tab.
	renderAttention: function () {
		if (!this.attnEl)
			return;
		var lines = [];
		if (!this.providerOrder().length)
			lines.push(E('div', { class: 'alert-message warning bw-attn' }, nodes([
				E('span', { class: 'bw-attn-text' }, nodes(
					_('No provider package is installed. Install one (burrow-<provider>) to connect to a VPN service.')))
			])));
		this.providerRanked().forEach(L.bind(function (pid) {
			var users = this.providerInstances(pid);
			if (!users.length)
				return;
			var s = this.providerStatus(pid);
			if (!s.attention)
				return;
			lines.push(E('div', { class: 'alert-message warning bw-attn', 'data-provider': pid }, nodes([
				E('span', { class: 'bw-attn-text' }, nodes(
					_('%s: %s. Used by %s.').format(this.providerLabel(pid), s.short, this.nameList(users)))),
				E('button', { class: 'cbi-button', 'data-bw-focus': 'attn:' + pid,
					click: L.bind(function (ev) {
						if (ev && ev.preventDefault)
							ev.preventDefault();
						this.openProvider(pid);
					}, this) }, nodes(_('Open in Providers')))
			])));
		}, this));
		this.repaintKeepingFocus(this.attnEl, L.bind(function () {
			dom.content(this.attnEl, nodes(lines));
		}, this));
	},

	// The plugin's sentence about what signing out leaves in place at the
	// provider, or null.
	signOutNote: function (pid) {
		var pl = this.plugin(pid);
		return (pl && typeof pl.signOutNote === 'string' && pl.signOutNote) ? pl.signOutNote : null;
	},

	// A session action the core does not know, as the plugin renders it.
	statusAction: function (pid, action) {
		var pl = this.plugin(pid);
		if (!pl || typeof pl.statusAction !== 'function')
			return null;
		try {
			return pl.statusAction(action, this.providerApi(pid)) || null;
		} catch (e) {
			return null;
		}
	},

	// ── provider settings ────────────────────────────────────────────────

	// The section that holds shared options: 'globals' when the config has
	// one, 'main' otherwise, the same rule the backend reads by.
	globalsSection: function () {
		return uci.get('burrow', 'globals') ? 'globals' : 'main';
	},

	// The section an account-scope option of provider `pid` lives in: its
	// account's, while the provider has exactly one; otherwise the shared
	// section, where this page kept such options before it knew accounts.
	accountSection: function (pid) {
		var found = (uci.sections('burrow', 'account') || []).filter(function (s) {
			return s && s.provider === pid;
		});
		return (found.length === 1) ? found[0]['.name'] : this.globalsSection();
	},

	// The declaration of one of a provider's options (§11 of the contract).
	optionDecl: function (pid, name) {
		var found = null;
		(this.caps(pid).options || []).forEach(function (o) {
			if (o && o.name === name)
				found = o;
		});
		return found;
	},

	// Whether `value` passes an option's declaration: type, values,
	// min/max and pattern, the same rules the backend applies before it
	// falls back to the default. An empty string is the default's spelling.
	optionValid: function (pid, name, value) {
		var d = this.optionDecl(pid, name);
		if (!d)
			return false;
		var v = (value == null) ? '' : String(value);
		if (v === '')
			return true;
		if (/[\r\n]/.test(v))
			return false;
		if (d.type === 'bool')
			return v === '0' || v === '1';
		if (d.type === 'int') {
			if (!/^-?[0-9]+$/.test(v))
				return false;
			var n = parseInt(v, 10);
			return !((d.min != null && n < d.min) || (d.max != null && n > d.max));
		}
		if (d.type === 'enum')
			return Array.isArray(d.values) && d.values.indexOf(v) >= 0;
		var re = patternOf(d.pattern);
		return !d.pattern || (re ? re.test(v) : false);
	},

	// What a plugin gets to reach the backend and the configuration with,
	// at the provider's level: its globals options, saved with the Save of
	// its row on the Providers tab. An instance-scoped option is not reached
	// from here (get answers nothing, set does nothing): it belongs to the
	// instance form, through renderInstanceSettings and instanceApi().
	providerApi: function (pid) {
		var self = this;
		return this.pluginApi(pid, function (name) {
			var d = self.optionDecl(pid, name);
			return (!d || d.scope !== 'instance') ? self.accountSection(pid) : null;
		}, function (name) { self.markProviderDirty(pid, name); }, {
			// set() fills the draft the row's Save sends, by option name.
			set: function (name, v) {
				var d = self._provDraft && self._provDraft[pid];
				if (d)
					d[name] = (v == null) ? '' : String(v);
			},
			// get() reads what is saved: what this page saved since it
			// loaded, which uci in this page does not know, else uci.
			get: function (name) {
				var saved = (self._provSaved || {})[pid] || {};
				return Object.prototype.hasOwnProperty.call(saved, name) ? saved[name] : undefined;
			}
		});
	},

	// The same for the provider's options of the selected instance: only
	// instance-scoped ones, only while that instance uses this provider
	// (another provider's instance never reads them), and an edit marks the
	// instance form.
	instanceApi: function (pid) {
		var self = this;
		return this.pluginApi(pid, function (name) {
			var d = self.optionDecl(pid, name);
			return (d && d.scope === 'instance' && self.providerId() === pid) ? self.instance : null;
		}, function () { self.markDirty(); });
	},

	// `section(name)`: where option `name` is read and written, or null when
	// it is out of reach. `dirty(name)`: what an edit marks.
	// `own`: { set(name, value), get(name) } where set() puts a value and
	// what get() answers first (undefined: ask uci); uci alone when absent.
	pluginApi: function (pid, section, dirty, own) {
		var self = this;
		return {
			provider: pid,
			// The account this api is bound to (contract 2). Not known on a
			// page that lists providers, not accounts: null, and a plugin
			// that decides by it decides as if it could be any.
			account: null,
			devices: function () { return callDevices(pid); },
			removeDevice: function (id) { return callRemoveDevice(pid, id); },
			refreshSession: function () { return callRefreshSession(pid); },
			uci: uci,
			config: 'burrow',
			nodes: nodes,
			option: function (name) { return pid + '_' + name; },
			section: section,
			get: function (name) {
				var sec = section(name);
				if (!sec)
					return undefined;
				var mine = own ? own.get(name) : undefined;
				return (mine !== undefined) ? mine : uci.get('burrow', sec, pid + '_' + name);
			},
			set: function (name, v) {
				var sec = section(name);
				if (!sec)
					return;
				if (own)
					own.set(name, v);
				else if (v == null || v === '')
					uci.unset('burrow', sec, pid + '_' + name);
				else
					uci.set('burrow', sec, pid + '_' + name, String(v));
			},
			valid: function (name, v) { return self.optionValid(pid, name, v); },
			declaration: function (name) { return self.optionDecl(pid, name); },
			rpc: function (method, args) {
				return callProviderRpc(pid, method, args || {});
			},
			rpcWrite: function (method, args) {
				return callProviderRpcWrite(pid, method, args || {});
			},
			// `name`: the option whose control was edited.
			markDirty: function (name) { if (!self._building) dirty(name); },
			notice: function (t, k, ms) { return self.notice(t, k, ms); },
			repaintKeepingFocus: function (c, b, f) { return self.repaintKeepingFocus(c, b, f); },
			// The provider's row on the Providers tab: open its detail (where
			// the settings block is), and redraw it after something its
			// summary() reads has changed.
			openDetails: function () { self.setProviderOpen(pid, true); },
			repaintRow: function () { self.renderBand(); }
		};
	},

	// The plugin's settings block for one provider, built once and kept:
	// cards are repainted on every status poll, and rebuilding the block
	// there would throw away a fetched list and an unsaved choice on a timer.
	providerSettings: function (pid) {
		this._settings = this._settings || {};
		if (Object.prototype.hasOwnProperty.call(this._settings, pid))
			return this._settings[pid];
		var pl = this.plugin(pid);
		var block = null;
		if (pl && typeof pl.renderSettings === 'function') {
			try {
				block = pl.renderSettings(this.providerApi(pid)) || null;
			} catch (e) {
				block = null;
			}
		}
		this._settings[pid] = block;
		return block;
	},

	// ── a provider's own settings: Save and Discard in its row ───────────

	// An edit in a provider's settings block. It concerns that provider
	// only: the instance form is not marked, and the row offers a Save and a
	// Discard of its own. Each edit takes a revision, per option, so a save
	// can tell the edits it sent from the ones made while it ran.
	markProviderDirty: function (pid, name) {
		this._provDirty = this._provDirty || {};
		this._provRev = this._provRev || {};
		this._provEdits = this._provEdits || {};
		var rev = this._provRev[pid] = (this._provRev[pid] || 0) + 1;
		var edits = this._provEdits[pid] = this._provEdits[pid] || {};
		edits[(typeof name === 'string' && name) ? name : '*'] = rev;
		this._provDirty[pid] = true;
		this.paintProviderSave(pid);
	},

	// The provider's globals options edited after revision `since`; an edit
	// the plugin did not name counts for all of them.
	providerEditsSince: function (pid, since) {
		var edits = (this._provEdits || {})[pid] || {};
		var all = (this.caps(pid).options || []).filter(function (o) {
			return o && o.name && o.scope !== 'instance';
		}).map(function (o) { return o.name; });
		if ((edits['*'] || 0) > since)
			return all;
		return all.filter(function (name) { return (edits[name] || 0) > since; });
	},

	// The row's Save and Discard, shown while its settings have unsaved
	// edits, with the reason a save was refused; both are out of reach while
	// a save runs.
	paintProviderSave: function (pid, problem) {
		var r = (this._provRows || {})[pid];
		if (!r || !r.saveEl)
			return;
		var dirty = !!(this._provDirty || {})[pid];
		var busy = !!(this._provSaving || {})[pid];
		r.saveEl.classList.toggle('hidden', !dirty && !busy);
		(r.saveBtns || []).forEach(function (b) { b.disabled = busy; });
		if (problem !== undefined) {
			dom.content(r.saveErr, nodes(problem || ''));
			r.saveErr.classList.toggle('hidden', !problem);
		}
	},

	// Writes this provider's settings, and only them: no instance is
	// validated, collected or reconnected. The block's collect() fills a
	// draft of the row's own, which burrow's set_provider_options checks
	// against the provider's declarations and commits by itself. Nothing is
	// staged in this browser's uci session, so no other save can carry the
	// draft and a refused one leaves nothing to take back. Its options take
	// effect when the backend next reads them (Proton's client version: the
	// next request).
	saveProviderSettings: function (pid) {
		var block = (this._settings || {})[pid];
		this._provSaving = this._provSaving || {};
		if (!block || this._provSaving[pid])
			return Promise.resolve();
		var problem = (typeof block.validate === 'function') ? (block.validate() || null) : null;
		if (problem) {
			this.paintProviderSave(pid, problem);
			return Promise.resolve();
		}
		// The edits up to here are what this save sends.
		var rev = (this._provRev || {})[pid] || 0;
		this._provDraft = this._provDraft || {};
		this._provDraft[pid] = {};
		var draft = this._provDraft[pid];
		try {
			if (typeof block.collect === 'function')
				block.collect();
		} finally {
			delete this._provDraft[pid];
		}
		var label = this.providerLabel(pid);
		var self = this;
		this._provSaving[pid] = true;
		this.paintProviderSave(pid, null);
		var sent = Object.keys(draft).length
			? Promise.resolve(callSetProviderOptions(pid, draft))
			: Promise.resolve({ ok: true, options: {} });
		return sent.then(function (res) {
			// A refusal by rpcd itself (no permission, no such method) comes
			// back as a bare status number, not as an answer.
			if (!res || typeof res !== 'object' || res.ok !== true) {
				var why = (typeof res === 'number') ? _('the router refused the call (status %d)').format(res)
					: (res && res.error) ? String(res.error) : _('no response');
				throw new Error(why);
			}
			// What is saved now, as burrow wrote it: the block's new baseline.
			self._provSaved = self._provSaved || {};
			var saved = self._provSaved[pid] = self._provSaved[pid] || {};
			var written = (res.options && typeof res.options === 'object') ? res.options : draft;
			Object.keys(written).forEach(function (name) {
				saved[name] = (written[name] == null) ? '' : String(written[name]);
			});
			delete self._provSaving[pid];
			// An edit made while this save ran is newer than what was sent:
			// it stays on its control, and the row stays unsaved.
			var newer = self.providerEditsSince(pid, rev);
			self.resetProviderBlock(pid, newer);
			if (!newer.length)
				delete (self._provDirty || {})[pid];
			self.paintProviderSave(pid, null);
			self.notice(_('The settings of %s are saved.').format(label), 'info', 4000);
		}).catch(function (e) {
			delete self._provSaving[pid];
			self.paintProviderSave(pid, _('Save failed: %s').format((e && e.message) ? e.message : e));
		});
	},

	// The block back on uci, except the options in `keep`.
	resetProviderBlock: function (pid, keep) {
		var block = (this._settings || {})[pid];
		this._building = true;
		try {
			if (block && typeof block.reset === 'function')
				block.reset(keep || []);
		} finally {
			this._building = false;
		}
	},

	// Puts the provider's settings back on what is saved. The draft lived in
	// the row alone, so there is nothing else to take back.
	discardProviderSettings: function (pid) {
		if ((this._provSaving || {})[pid])
			return;
		this.resetProviderBlock(pid, []);
		delete (this._provDirty || {})[pid];
		this.paintProviderSave(pid, null);
	},

	// ── connection status ────────────────────────────────────────────────

	// The action row, gated by state so it never offers something the
	// backend would refuse: nothing but Refresh without a key; only Enable
	// for an instance that is switched off; otherwise Reconnect, Rotate and
	// Disable. "Disable", because the button turns the instance off and the
	// daemon will not bring it back.
	actionButtons: function (st, disp) {
		var refresh = E('button', { class: 'cbi-button', 'data-bw-focus': 'refresh',
			click: ui.createHandlerFn(this, 'refreshStatus') }, nodes(_('Refresh status')));

		// An expired key registration stops the tunnel until it is renewed,
		// so renewing it is the action, whatever else the state offers.
		if (st.action_required === 'renew_key')
			return {
				primary: [ E('button', { class: 'cbi-button cbi-button-apply',
					'data-bw-focus': 'renew',
					click: ui.createHandlerFn(this, 'handleRenewKey') }, nodes(_('Renew key'))) ],
				secondary: [ refresh ]
			};

		if (!st.configured)
			return { primary: [ refresh ], secondary: [] };

		if (st.enabled === false)
			return {
				primary: [ E('button', { class: 'cbi-button cbi-button-apply',
					'data-bw-focus': 'connect',
					click: ui.createHandlerFn(this, 'handleConnect') }, nodes(_('Enable'))) ],
				secondary: [ refresh ]
			};

		var secondary = [ refresh ];
		// Rotation cannot work on a pinned server, so that case drops the
		// button. Otherwise it is greyed while there is no live tunnel: a
		// control that appears and disappears under the poll is worse.
		if (!st.fixed) {
			var live = (disp === 'connected' || disp === 'degraded');
			secondary.push(E('button', { class: 'cbi-button', disabled: !live || null,
				'data-bw-focus': 'rotate',
				click: ui.createHandlerFn(this, 'handleRotateNow') }, nodes(_('Rotate now'))));
		}
		// Reversible, so not drawn like Delete or Sign out.
		secondary.push(E('button', { class: 'cbi-button',
			'data-bw-focus': 'disable',
			title: _('Takes the tunnel down and returns its networks to normal routing; the settings stay, and Enable brings it back'),
			click: ui.createHandlerFn(this, 'handleDisconnect') }, nodes(_('Disable'))));

		return {
			primary: [ E('button', { class: 'cbi-button cbi-button-apply',
				'data-bw-focus': 'connect',
				click: ui.createHandlerFn(this, 'handleConnect') }, nodes(_('Reconnect'))) ],
			secondary: secondary
		};
	},

	// The account line of the state card: the plugin's wording when it has
	// one, the plan otherwise.
	accountFact: function (pid) {
		var info = (this.accounts || {})[pid];
		if (!info)
			return null;
		var pl = this.plugin(pid);
		if (pl && typeof pl.renderAccount === 'function') {
			try {
				var v = pl.renderAccount(info, this.providerApi(pid));
				return v ? v : null;
			} catch (e) {
				return null;
			}
		}
		var parts = [];
		if (info.plan)
			parts.push(info.plan);
		if (info.devices_max != null)
			parts.push(_('up to %s devices').format(info.devices_max));
		return parts.length ? parts.join(', ') : null;
	},

	updateStatusBand: function () {
		if (!this.stateEl)
			return;
		var st = this.status || {};
		var cls = 'bw-card bw-state';

		// One source of truth for the state: the instances table and this
		// card must never disagree.
		var disp = this.dispState(st);
		var titles = {
			connected:      _('Connected'),
			connecting:     _('Connecting…'),
			degraded:       _('Degraded'),
			disconnected:   _('Disconnected'),
			disabled:       _('Disabled'),
			error:          _('Error'),
			not_configured: _('Not set up yet')
		};
		var leds = {
			connected: 'bw-led-ok',
			connecting: 'bw-led-warn',
			degraded: 'bw-led-warn',
			// Switched off on purpose: worth noticing, not a fault.
			disabled: 'bw-led-warn'
		};
		var title = titles[disp] || this.stateInfo(disp).label;
		var led = leds[disp] || 'bw-led-bad';
		if (disp === 'degraded')
			cls += ' bw-acct-warn';

		// The header's flexing column: where the tunnel is, in one line,
		// ordered by what identifies it, because at 320px only its beginning
		// is read. With several tunnels it also says which one.
		var head = [];
		if ((this.instances || []).length > 1)
			head.push(this.instance);
		if (st.gateway)
			head.push(st.gateway);
		if (st.location && st.location.country) {
			var where = this.locationNames(st.location.country, st.location.city)
				.filter(Boolean).join(' / ');
			var flag = this.countryFlag(st.location.country);
			if (where)
				head.push((flag ? flag + ' ' : '') + where);
		}
		if (st.endpoint)
			head.push(st.endpoint);

		var facts = [];
		var pid = st.provider || this.providerId();
		if (pid && this.providerOrder().length > 1)
			facts.push(this.fact(_('Provider'), this.providerLabel(pid)));
		// Whose traffic this is: a connected tunnel says nothing about a
		// client until it is known which networks go through it.
		if (st.configured !== false && this.instance)
			facts.push(this.fact(_('Networks'), this.instanceNetworks(this.instance) || _('none yet')));
		var hs = this.fmtHandshake(st.latest_handshake_seconds);
		if (hs)
			facts.push(this.fact(_('Handshake'), hs));
		// IPv6 is the one routing decision that changes from server to
		// server, so the card says what it is doing right now, and when it is
		// doing nothing, that the server is the reason rather than a setting.
		var v6 = st.ipv6 || {};
		var v6note = null;
		if (v6.mode === 'auto') {
			if (v6.active)
				facts.push(this.fact(_('IPv6'), _('through the tunnel')));
			else if (v6.reason === 'ipv6_required_unavailable') {
				var unmet = this.ipv6Unmet(st);
				v6note = unmet.line + (unmet.exposure ? ' ' + unmet.exposure : '');
			}
			else if (v6.reason === 'gateway_no_ipv6')
				facts.push(this.fact(_('IPv6'), _('blocked, this server does not forward it')));
		}
		if (st.rotation && st.rotation.enabled)
			facts.push(this.fact(_('Rotation'), this.rotationFact()));
		var reg = st.registration || {};
		if (reg.present && reg.days_left != null)
			facts.push(this.fact(_('Key'), reg.expired ? _('expired')
				: _('expires in %d days').format(reg.days_left)));
		if (disp === 'connected') {
			var ipKey = this.instance + '|' + (st.gateway || '');
			if (this.extIp && this.extIp.key === ipKey)
				facts.push(this.fact(_('External IP'), this.extIp.ip));
			else
				this.maybeFetchExternalIp(ipKey);
		}
		var acct = pid ? this.accountFact(pid) : null;
		if (acct)
			facts.push(this.fact(_('Plan'), acct));

		// Sentences, not facts: what the card has to say in full because
		// acting on it depends on the wording.
		var notes = [];
		if (st.action_required === 'set_provider' || st.action_required === 'set_account')
			notes.push(_('This instance has no usable provider. Choose one below and save.'));
		else if (st.action_required === 'renew_key')
			notes.push(_('The key registration of this instance has expired, so the tunnel cannot come up. Renew key registers it again with the provider.'));
		// A hop mode with its own caveat says so (Proton: Tor).
		var hopNote = st.hop_mode && this.plugin(pid) && this.plugin(pid).hopModes &&
			this.plugin(pid).hopModes[st.hop_mode] && this.plugin(pid).hopModes[st.hop_mode].statusNote;
		if (hopNote)
			notes.push(hopNote);
		if (v6note)
			notes.push(v6note);
		// Said only while it is true, and only while IPv6 really is on the
		// tunnel: clients still holding their old address is exactly what a
		// user cannot see from here.
		if (v6.active && v6.clients_settling)
			notes.push(_('Clients are moving to the tunnel address; one that was asleep may take a few minutes.'));
		// From the LAN a working kill switch looks exactly like a broken
		// connection, so it is named whenever it is the reason.
		if (disp !== 'connected' && st.routing && st.routing.killswitch)
			notes.push(_('The kill switch is blocking LAN traffic.'));

		var acts = this.actionButtons(st, disp);

		this.stateEl.className = this.keepOpenFlag(this.stateEl, cls);
		var kids = [ this.cardLine(this.stateEl, led, title,
			head.join(', ') || _('No tunnel yet.'), acts.primary, acts.secondary) ];
		if (facts.length)
			kids.push(E('div', { class: 'bw-facts' }, nodes(facts)));
		notes.forEach(function (n) {
			kids.push(E('div', { class: 'bw-state-note' }, nodes(n)));
		});
		this.repaintKeepingFocus(this.stateEl, L.bind(function () {
			dom.content(this.stateEl, nodes(kids));
		}, this));
	},

	// The relative time only; the rotation section carries the full stamp.
	rotationFact: function () {
		var r = ((this.status || {}).rotation) || {};
		if (!r.next_run)
			return _('on schedule');
		var diff = Math.floor((r.next_run * 1000 - Date.now()) / 1000);
		if (diff < 90)
			return _('due now');
		var h = Math.floor(diff / 3600), m = Math.floor((diff % 3600) / 60);
		return h > 0 ? _('in %dh %dm').format(h, m) : _('in %dm').format(m);
	},

	// The tunnel's public IP, once per instance and server: a live lookup
	// through the tunnel, cached until the tunnel moves. A key that just
	// failed backs off for a minute instead of being retried on every poll,
	// which would keep rpcd busy on a tunnel that passes no traffic.
	maybeFetchExternalIp: function (key) {
		if (this._extIpPending === key)
			return;
		var fail = this._extIpFail;
		if (fail && fail.key === key && (Date.now() - fail.at) < 60000)
			return;
		this._extIpPending = key;
		callExternalIp(this.instance).then(L.bind(function (res) {
			if (this._extIpPending !== key)
				return;
			this._extIpPending = null;
			if (res && res.ip) {
				this._extIpFail = null;
				this.extIp = { key: key, ip: res.ip };
				this.updateStatusBand();
			} else {
				this._extIpFail = { key: key, at: Date.now() };
			}
		}, this)).catch(L.bind(function () {
			this._extIpPending = null;
			this._extIpFail = { key: key, at: Date.now() };
		}, this));
	},

	// The previous exit address would be worse than none.
	forgetExternalIp: function () {
		this.extIp = null;
		this._extIpPending = null;
		this._extIpFail = null;
	},

	// Plan and quota: live calls, refreshed only on demand (page load,
	// sign-in, connect), never on the status poll.
	loadAccount: function (pid) {
		var self = this;
		pid = pid || this.providerId();
		var p = this.prov(pid);
		if (!p || !p.session || p.session.logged_in !== true)
			return Promise.resolve();
		this.accounts = this.accounts || {};
		return callAccount(pid).then(function (res) {
			self.accounts[pid] = (res && res.ok && res.account) ? res.account : null;
			self.updateStatusBand();
		}).catch(function () {});
	},

	refreshStatus: function () {
		var self = this;
		var ids = this.providerOrder();
		var inst = this.instance;
		return Promise.all([
			callStatus(inst).catch(function () { return null; }),
			callInstances().catch(function () { return null; }),
			Promise.all(ids.map(function (id) {
				return self.usable(id) ? callSessionState(id).catch(function () { return null; }) : null;
			}))
		]).then(function (res) {
			if (res[1] && res[1].instances)
				self.instances = res[1].instances;
			// The status of the instance that was selected when the poll
			// started; another one selected meanwhile takes its row of the
			// fresh instance list instead, never the previous one's status.
			if (inst === self.instance) {
				if (res[0] && !res[0].error)
					self.status = res[0];
			} else {
				self.status = self.statusOf(self.instance) || self.status;
			}
			ids.forEach(function (id, i) {
				if (res[2][i])
					self.setSession(id, res[2][i]);
			});
			self.updateInstancesTable();
			self.updateStatusBand();
			self.renderBand();
			// "Next rotation" is a countdown: recompute it on every tick.
			if (self.rotNextSpan)
				dom.content(self.rotNextSpan, nodes(self.nextRotationText()));
		});
	},

	// The status poll is suspended while an apply runs: two pollers compete
	// for the one rpcd worker the apply needs, and a card repainted from
	// half-applied state contradicts the banner still on screen.
	pauseStatusPoll: function () {
		this._applyRuns = (this._applyRuns || 0) + 1;
		if (this._applyRuns === 1 && this._statusPoll)
			poll.remove(this._statusPoll);
	},

	resumeStatusPoll: function () {
		this._applyRuns = Math.max(0, (this._applyRuns || 0) - 1);
		if (this._applyRuns === 0 && this._statusPoll)
			poll.add(this._statusPoll, STATUS_POLL_S);
	},

	// Starts an apply and resolves with the result the synchronous `apply`
	// returns. Never rejects on a backend-reported failure, only on a
	// watcher that cannot reach the router at all.
	applyAsync: function (instance) {
		var self = this;
		var deadline = Date.now() + APPLY_TIMEOUT_MS;
		this.pauseStatusPoll();
		return callApplyStart(instance).then(function (res) {
			if (res && (res.started || res.already_running))
				return self.waitForApply(deadline);
			if (!res || !res.error)
				return self.waitForApply(deadline);
			// A refused start is usually "one is already running" from another
			// tab or a rotation: if something is running, that is the apply
			// the user wanted anyway.
			return callApplyStatus().then(function (st) {
				return (st && st.state === 'running')
					? self.waitForApply(deadline) : { error: res.error };
			}, function () { return { error: res.error }; });
		}).then(function (result) {
			self.resumeStatusPoll();
			return result;
		}, function (err) {
			self.resumeStatusPoll();
			throw err;
		});
	},

	// Probes apply_status until the job leaves 'running'. Anything that is
	// not a finished job becomes an error rather than an optimistic success.
	waitForApply: function (deadline) {
		return new Promise(function (resolve, reject) {
			var probe = function () {
				callApplyStatus().then(function (st) {
					var state = st && st.state;
					if (state === 'done' || state === 'failed')
						return resolve((st && st.result) ||
							{ error: (st && st.error) || _('the apply finished without reporting a result') });
					if (state !== 'running')
						// 'idle' after a successful start means the job record is
						// gone: an rpcd restart, or the worker died mid-apply.
						return resolve({ error: _('the apply stopped reporting progress') });
					if (Date.now() >= deadline)
						return resolve({ error: _('the apply is still running after %d seconds. Check the system log.')
							.format(Math.round(APPLY_TIMEOUT_MS / 1000)) });
					window.setTimeout(probe, APPLY_POLL_MS);
				}, function (e) {
					// One lost probe is not a failed apply: rpcd may be busy with
					// the apply itself.
					if (Date.now() >= deadline)
						return reject(e);
					window.setTimeout(probe, APPLY_POLL_MS);
				});
			};
			window.setTimeout(probe, APPLY_POLL_MS);
		});
	},

	handleConnect: function () {
		var self = this;
		var n = this.notice(_('Connecting. This verifies a real WireGuard handshake and can take a few seconds.'), 'info');
		this.forgetExternalIp();
		return this.applyAsync(this.instance).then(function (res) {
			self.dismiss(n);
			// An IPv6 refusal is an error, not a passing warning: the user asked
			// for something the servers could not give, and the tunnel is down
			// because of it.
			if (res && res.ipv6_required)
				self.notice(res.error || _('the IPv6 requirement could not be met'), 'error');
			else if (!res || res.error)
				self.notice((res && res.error) || _('apply failed'), 'warning');
			else if (res.state === 'success')
				self.notice(_('Connected via %s.').format(res.gateway || '?'), 'info', 4000);
			else if (res.state === 'partial_failure')
				// The interface is up but no handshake came back.
				self.notice(_('The interface came up on %s, but the server never answered the handshake. Traffic may not pass. Try reconnecting or pick another location.')
					.format(res.gateway || '?'), 'warning');
			else
				self.notice(res.error || _('the tunnel did not come up'), 'warning');
			return self.refreshStatus().then(function () { return self.loadAccount(); });
		}).catch(function (e) {
			self.dismiss(n);
			self.notice(_('Connect failed: %s').format(e), 'error');
		});
	},

	handleDisconnect: function () {
		var self = this;
		var n = this.notice(_('Disconnecting…'), 'info');
		this.forgetExternalIp();
		return callDisconnect(this.instance).then(function (res) {
			self.dismiss(n);
			if (res && res.error)
				self.notice(_('Disconnect failed: %s').format(res.error), 'error');
			else
				self.notice(_('Instance disabled. Its networks are back on normal routing, IPv6 included. Enable restores the VPN.'), 'info', 6000);
			return self.refreshStatus();
		}).catch(function (e) {
			self.dismiss(n);
			self.notice(_('Disconnect failed: %s').format(e), 'error');
		});
	},

	// Renew the instance's key registration with its provider, then show
	// what the status says about it now.
	handleRenewKey: function () {
		var self = this;
		var inst = this.instance;
		var n = this.notice(_('Renewing the key registration…'), 'info');
		return callKeyRenew(inst).then(function (res) {
			self.dismiss(n);
			var err = (!res || typeof res !== 'object') ? _('no response')
				: (res.ok === true ? null
					: ((res.error && typeof res.error === 'object') ? res.error.message : res.error) || _('the renewal failed'));
			if (err)
				self.notice(_('The key could not be renewed: %s').format(err), 'error');
			else
				self.notice(_('The key registration of "%s" was renewed.').format(inst), 'info', 6000);
			return self.refreshStatus();
		}).catch(function (e) {
			self.dismiss(n);
			self.notice(_('The key could not be renewed: %s').format(e), 'error');
		});
	},

	handleRotateNow: function () {
		var self = this;
		var n = this.notice(_('Rotating…'), 'info');
		return callRotateNow(this.instance).then(function (res) {
			self.dismiss(n);
			if (res && res.error)
				self.notice(res.error, 'warning');
			else if (res && res.skipped)
				self.notice(res.reason || _('nothing to rotate to'), 'info', 4000);
			else if (res && res.server)
				self.notice(_('Rotated to %s.').format(res.server), 'info', 4000);
			self.forgetExternalIp();
			return self.refreshStatus();
		}).catch(function (e) {
			self.dismiss(n);
			self.notice(_('Rotation failed: %s').format(e), 'error');
		});
	},

	// ── sections ─────────────────────────────────────────────────────────

	// LuCI's own two-column form markup, so the page lines up with every
	// other LuCI page.
	row: function (labelText, fieldNodes, descText) {
		var field = E('div', { class: 'cbi-value-field' }, nodes(fieldNodes));
		if (descText)
			field.appendChild(E('div', { class: 'cbi-value-description' }, nodes(descText)));
		return E('div', { class: 'cbi-value' }, nodes([
			E('label', { class: 'cbi-value-title' }, nodes(labelText)),
			field
		]));
	},

	// The provider row: plain text for an instance that has one, a select
	// for one that does not yet (a fresh install's 'main').
	buildProviderRow: function () {
		var saved = uci.get('burrow', this.instance, 'provider') || '';
		this.providerSel = null;
		if (saved && !this.formProvider)
			return this.row(_('Provider'), [ E('span', {}, nodes(this.providerLabel(saved))) ],
				this.usable(saved) ? null : _('This provider cannot be used from this page: its row on the Providers tab says why.'));
		this.providerSel = this.providerSelect(this.formProvider || '', {
			change: L.bind(function () { this.onProviderPick(this.providerSel.value); }, this)
		});
		return this.row(_('Provider'), [ this.providerSel ],
			_('The VPN service this instance uses. It cannot be changed once the instance has connected.'));
	},

	onProviderPick: function (pid) {
		this.formProvider = pid || '';
		this._building = false;
		this.markDirty();
		var dirty = this._dirty;
		// Retargeted like a switch of instance; see selectInstance().
		this.formTicket();
		var loading = this.ensureLocations();
		this.showFormLoading();
		return loading.then(L.bind(function (current) {
			if (!current)
				return;
			dom.content(this.formNode, nodes(this.buildFormSections()));
			this._dirty = dirty;
			this.markDirty();
		}, this));
	},

	buildConnection: function () {
		var pid = this.providerId();
		var providerRow = this.buildProviderRow();
		// The persisted state is read here rather than in render(), because
		// the whole form is rebuilt on discard and must start from uci again.
		this.hopValue = uci.get('burrow', this.instance, 'hop_mode') || '';
		this._serverChosen = uci.get('burrow', this.instance, 'fixed_server') || '';
		this.poolEntries = [];
		this.hopSeg = null;
		this.hopButtons = {};
		this.poolChips = null;
		this.srvTrigger = null;
		this.srvClear = null;
		this.entrySel = null;

		if (!pid || !this.usable(pid)) {
			return E('fieldset', { class: 'cbi-section' }, nodes([
				E('legend', {}, nodes(_('Connection'))),
				E('div', { class: 'cbi-section-node' }, nodes([
					providerRow,
					this.row('', [ E('span', { class: 'bw-inline-note' },
						nodes(pid ? _('Locations and servers appear once this provider can be used.')
							: _('Choose the provider first; its locations and servers appear then.'))) ])
				]))
			]));
		}

		var seed = uci.get('burrow', this.instance, 'locations') || [];
		if (typeof seed === 'string')
			seed = seed.length ? [ seed ] : [];
		seed.forEach(L.bind(function (code) {
			var e = this.poolResolve(code);
			if (e)
				this.poolEntries.push(e);
		}, this));

		// The hop modes as a segmented control, built from what the provider
		// declares and labelled by its plugin. The first declared mode is the
		// default. Each mode is a real button, so Tab reaches it and Enter or
		// Space picks it; aria-pressed says which one is on, which the fill
		// alone does not tell a screen reader.
		var modes = this.hopModes();
		this.hopSeg = E('div', { class: 'bw-seg', role: 'group', 'aria-label': _('Hop mode') },
			nodes(modes.map(L.bind(function (m) {
				var b = E('button', { type: 'button', 'data-bw-focus': 'hop:' + m.id,
					'aria-pressed': 'false',
					click: L.bind(function (ev) {
						if (ev && ev.preventDefault)
							ev.preventDefault();
						this.setHopMode(m.id);
					}, this) }, nodes(this.hopLabel(m.id)));
				this.hopButtons[m.id] = b;
				return b;
			}, this))));
		this.hopNote = E('div', { class: 'cbi-value-description' });

		this.poolChips = E('div', { class: 'bw-pool' });
		this.poolCount = E('span', { class: 'bw-pool-count' });
		this.poolNote = E('div', { class: 'cbi-value-description' });
		// type=button keeps these from submitting the surrounding LuCI form,
		// and the click is stopped so it never reaches the outside-click close.
		this.poolTrigger = E('button', { type: 'button', class: 'cbi-button bw-pool-trigger',
			click: L.bind(function (ev) {
				ev.preventDefault();
				ev.stopPropagation();
				this.poolOpenPanel();
			}, this) }, nodes('+ ' + _('Add a location')));
		this.poolPanel = E('div', { class: 'bw-pool-panel bw-pool-acc hidden' });
		this.poolWrap = E('div', { class: 'bw-pool-wrap' }, nodes([ this.poolTrigger, this.poolPanel ]));

		this.srvTrigger = E('button', { type: 'button', class: 'cbi-button bw-pool-trigger bw-srv-trigger',
			click: L.bind(function (ev) {
				ev.preventDefault();
				ev.stopPropagation();
				this.srvOpenPanel();
			}, this) }, nodes(_('Automatic server')));
		this.srvClear = E('button', { type: 'button', class: 'bw-srv-x hidden',
			'data-bw-focus': 'srv-clear', title: _('Back to automatic'),
			'aria-label': _('Clear the pinned server'),
			click: L.bind(this.srvClearPin, this) }, nodes('\u00D7'));
		this.srvPanel = E('div', { class: 'bw-pool-panel bw-srv-panel hidden' });
		this.srvWrap = E('span', { class: 'bw-pool-wrap' }, nodes([ this.srvTrigger, this.srvClear, this.srvPanel ]));

		this.entryRow = this.buildEntryRow();

		// Initial repaint: the same hooks a user edit would trigger.
		this.updateHopNote();
		this.rebuildPoolWidget();
		this.refreshServerList();
		this.updateEntryRow();

		var rows = [ providerRow ];
		if (modes.length > 1)
			rows.push(this.row(_('Hop mode'), [ this.hopSeg, this.hopNote ]));
		rows.push(this.row(_('Locations'), [
			E('div', {}, nodes([ this.poolChips ])),
			this.poolWrap,
			this.poolNote
		], _('The places this instance picks its servers from, for the first connection and for every rotation. Picking a country adds all of it; the arrow at its right end shows its cities, to narrow it to some of them.')));
		rows.push(this.entryRow);
		rows.push(this.row(_('Server'), [ this.srvWrap ],
			_('Automatic picks a server from the set and works with rotation. Pinning a specific server locks it and turns automatic rotation off.')));

		return E('fieldset', { class: 'cbi-section' }, nodes([
			E('legend', {}, nodes(_('Connection'))),
			E('div', { class: 'cbi-section-node' }, nodes(rows))
		]));
	},

	// Where the tunnel may enter, for a hop mode whose entry server the core
	// selects (contract: hop mode entry 'select'). A native multiple select
	// of the countries that carry the mode; nothing selected means any.
	buildEntryRow: function () {
		var saved = uci.get('burrow', this.instance, 'entry_locations') || [];
		if (typeof saved === 'string')
			saved = saved.length ? [ saved ] : [];
		this.entrySel = E('select', { class: 'cbi-input-select', multiple: 'multiple', size: '6',
			'data-bw-focus': 'entry-locations',
			change: L.bind(this.markDirty, this) });
		this._entrySaved = saved;
		this._entryFilled = false;
		var row = this.row(_('Entry locations'), [ this.entrySel ],
			_('Where the tunnel enters before it reaches the exit. Nothing selected lets any country carry it.'));
		return row;
	},

	updateEntryRow: function () {
		if (!this.entrySel || !this.entryRow)
			return;
		var info = this.hopInfo(this.hopMode());
		var on = !!(info && info.entry === 'select');
		this.entryRow.classList.toggle('hidden', !on);
		// The saved set on the first fill, what is selected on every later one.
		var keep = this._entryFilled ? this.entryValues() : (this._entrySaved || []);
		this._entryFilled = true;
		var opts = this.filteredCountries().map(L.bind(function (c) {
			var o = E('option', { value: c.code }, nodes(c.name));
			o.selected = keep.indexOf(c.code) >= 0;
			return o;
		}, this));
		dom.content(this.entrySel, nodes(opts));
	},

	entryValues: function () {
		var out = [];
		var opts = this.entrySel ? (this.entrySel.options || this.entrySel.children || []) : [];
		Array.prototype.forEach.call(opts, function (o) {
			if (o && o.selected)
				out.push(o.value);
		});
		return out;
	},

	// The instance's form, from uci. The provider settings on the Providers
	// tab are not part of it: they have their own Save and Discard. The
	// options of the instance that its provider declares (renderInstance
	// Settings) are, in a section of their own, built afresh with the form.
	buildFormSections: function () {
		this.refs = {};
		this._formLoading = false;
		// Building the form fires the same change paths as user input; the
		// guard keeps programmatic construction from marking it dirty.
		this._building = true;
		var sections = [ this.formHeading(), this.buildConnection(), this.buildInstanceSettings(),
			this.buildRoutingSection(), this.buildRotation(), this.buildAdvanced() ];
		// Sync the pin-dependent rows once every section exists.
		this.updateRotationAvailability();
		this._building = false;
		return sections;
	},

	// The provider's options of this instance (Mullvad: the port), as the
	// plugin renders them, or nothing. Saved, validated and discarded with
	// the instance's form.
	buildInstanceSettings: function () {
		this._instSettings = null;
		var pid = this.providerId();
		var pl = (pid && this.usable(pid)) ? this.plugin(pid) : null;
		if (!pl || typeof pl.renderInstanceSettings !== 'function')
			return '';
		var block = null;
		try {
			block = pl.renderInstanceSettings(this.instanceApi(pid)) || null;
		} catch (e) {
			block = null;
		}
		if (!block || !block.node)
			return '';
		this._instSettings = block;
		return E('fieldset', { class: 'cbi-section bw-inst-settings', 'data-provider': pid }, nodes([
			E('legend', {}, nodes(_('%s settings').format(this.providerLabel(pid)))),
			E('div', { class: 'cbi-section-node' }, nodes([ block.node ]))
		]));
	},

	input: function (key, type, value, attrs) {
		var el = E('input', Object.assign({
			type: type || 'text',
			class: 'cbi-input-text',
			value: (value != null ? value : '')
		}, attrs || {}));
		el.addEventListener('input', L.bind(this.markDirty, this));
		el.addEventListener('change', L.bind(this.markDirty, this));
		this.refs[key] = el;
		return el;
	},

	// The routing panel. In a detected manual scheme it is informational;
	// otherwise it drives the backend's stamped routing.
	buildRoutingSection: function () {
		var self = this;
		var g = function (o, d) { return uci.get('burrow', self.instance, o) || d; };
		var rt = (this.status || {}).routing || {};
		var body = E('div', { class: 'cbi-section-node' });
		this.autoRouting = null;
		this.steerBoxes = {};
		this.steerRow = null;
		this.v6Sel = null;
		this.v6Only = null;
		this.v6OnlyRow = null;

		var iface = (this.status || {}).interface || g('interface', 'burrow');
		var tbl = g('routing_table', '') || iface;
		body.appendChild(this.row(_('Interface and table'), [
			E('span', { class: 'bw-inline-note' },
				nodes(_('Interface %s, routing table %s. Both can be changed under Advanced settings.').format(iface, tbl)))
		]));

		if (rt.mode === 'manual') {
			var what = [];
			if (rt.user_routes)
				what.push(_('%d custom routes or rules').format(rt.user_routes));
			var table = g('routing_table', '');
			if (table)
				what.push(_('routing table "%s"').format(table));
			body.appendChild(this.row(_('Mode'), [
				E('div', {}, nodes([
					E('span', {}, nodes(_('Manual: %s detected. burrow leaves routing and the firewall untouched.')
						.format(what.join(', ') || _('a custom configuration')))),
					E('div', { class: 'cbi-value-description' },
						nodes(_('Remove your own routes and rules that reference this interface to manage routing from here.')))
				]))
			]));
			if (rt.ipv6_wan)
				body.appendChild(this.row('', [ E('span', { class: 'bw-inline-note' },
					nodes(_('IPv6 is active on the WAN and bypasses the VPN unless your rules cover it.'))) ]));
		} else {
			this.autoRouting = E('input', { type: 'checkbox', change: L.bind(this.onRoutingToggle, this) });
			// Absent means off, exactly as the backend reads it: a second
			// instance must not claim the whole LAN by default.
			this.autoRouting.checked = (g('auto_routing', '0') === '1');
			this.ksBox = E('input', { type: 'checkbox', change: L.bind(this.markDirty, this) });
			this.ksBox.checked = (g('killswitch', '0') === '1');
			// Three-valued: 'auto' routes IPv6 into the tunnel on the servers
			// that forward it and keeps prohibiting it on the others. A
			// provider without IPv6 gets Block and Off only.
			var c6 = this.caps().ipv6;
			var hasV6 = (c6 === 'per_server' || c6 === 'all');
			var v6mode = g('ipv6_mode', 'block');
			if ([ 'block', 'auto', 'off' ].indexOf(v6mode) < 0 || (v6mode === 'auto' && !hasV6))
				v6mode = 'block';
			// Short names: the select shows the whole value; what each one does
			// is the help text below it.
			var v6opts = [ E('option', { value: 'block' }, nodes(_('Block'))) ];
			if (hasV6)
				v6opts.push(E('option', { value: 'auto' }, nodes(_('Automatic'))));
			v6opts.push(E('option', { value: 'off' }, nodes(_('Off'))));
			this.v6Sel = E('select', { class: 'cbi-input-select bw-fit', change: L.bind(this.onRoutingToggle, this) }, nodes(v6opts));
			this.v6Sel.value = v6mode;
			this.v6Warn = E('div', { class: 'cbi-value-description bw-inline-note hidden' },
				nodes(_('IPv6 stays outside the tunnel and can reveal your address.')));
			if (this.perServerV6()) {
				// Automatic follows whatever server the tunnel lands on; this
				// narrows the selection so it only lands on one that forwards
				// IPv6. Off by default: it costs servers.
				this.v6Only = E('input', { type: 'checkbox', change: L.bind(this.onRoutingToggle, this) });
				this.v6Only.checked = (g('require_ipv6', '0') === '1');
				this.v6OnlyNote = E('div', { class: 'cbi-value-description bw-inline-note hidden' }, nodes(''));
			}
			this.v6Note = E('div', { class: 'cbi-value-description bw-inline-note hidden' }, nodes(''));

			var current = uci.get('burrow', this.instance, 'source_network');
			var currentList = Array.isArray(current) ? current : (current ? [ current ] : []);
			// Two instances steering one network give it two policy rules at
			// the same priority and one shared IPv6 addressing record, so
			// whichever is torn down first re-addresses the other's clients.
			// The page writes uci directly, so the choice is refused here.
			var takenBy = this.networkOwners();
			var nets = rt.networks || [];
			this.steerWrap = E('div', { class: 'bw-inline', style: 'gap:1em' }, nodes(nets.map(L.bind(function (n) {
				var owner = takenBy[n];
				var cb = E('input', { type: 'checkbox', change: L.bind(this.onRoutingToggle, this) });
				cb.checked = currentList.indexOf(n) >= 0;
				// Never lock a box this instance already owns, or the network
				// could not be handed back.
				cb.disabled = !!owner && !cb.checked;
				this.steerBoxes[n] = cb;
				var label = E('label', { class: 'bw-check' }, nodes([ cb, n ]));
				if (cb.disabled)
					label.appendChild(E('span', { class: 'bw-inline-note' },
						nodes(_('(steered by %s)').format(owner))));
				return label;
			}, this))));

			body.appendChild(this.row(_('Traffic routing'), [
				E('label', { class: 'bw-check' }, nodes([ this.autoRouting, _('Route all LAN traffic through the VPN') ]))
			], _('Sends the whole LAN zone through this instance, using a firewall zone and a default route; turning it off removes both. While it is on, Steered networks does not apply.')));
			this.steerRow = this.row(_('Steered networks'), [ this.steerWrap ],
				_('Without "Route all LAN traffic", only the networks ticked here go through this instance; the others keep using your internet connection directly.'));
			if (nets.length)
				body.appendChild(this.steerRow);
			// The label names the networks it covers, kept current by
			// onRoutingToggle(): this instance's, never another's.
			this.ksLabel = E('span', {}, nodes(_('Block LAN internet access while the VPN is down')));
			this.ksRow = this.row(_('Kill switch'), [
				E('label', { class: 'bw-check' }, nodes([ this.ksBox, this.ksLabel ]))
			], _('Covers only the networks this instance routes. Networks of other instances, and the router itself, are not affected.'));
			var v6help = (c6 === 'per_server')
				? _('Block, the default, lets no IPv6 past the router: an IPv6 path around the tunnel would reveal your address as plainly as no VPN at all. Automatic sends IPv6 through the tunnel on the servers that forward it and keeps blocking it on the rest, so it never falls back to your internet provider. Off leaves IPv6 alone.')
				: (c6 === 'all'
					? _('Block, the default, lets no IPv6 past the router: an IPv6 path around the tunnel would reveal your address as plainly as no VPN at all. Automatic sends IPv6 through the tunnel; this provider forwards it on every server. Off leaves IPv6 alone.')
					: _('This provider does not carry IPv6. Block, the default, keeps it from going around the tunnel, which would reveal your address as plainly as no VPN at all. Off leaves IPv6 alone.'));
			this.v6Row = this.row(_('IPv6'), [ this.v6Sel, this.v6Note, this.v6Warn ], v6help);
			body.appendChild(this.ksRow);
			body.appendChild(this.v6Row);
			if (this.v6Only) {
				this.v6OnlyRow = this.row('', [
					E('label', { class: 'bw-check' }, nodes([ this.v6Only,
						_('Only use servers that forward IPv6') ])),
					this.v6OnlyNote
				], _('Narrows the server list, rotation and the watchdog to servers with IPv6. Some locations have none; there the VPN does not connect rather than quietly give you a server without IPv6.'));
				body.appendChild(this.v6OnlyRow);
			}
			this.onRoutingToggle(true);
		}

		return E('fieldset', { class: 'cbi-section' }, nodes([
			E('legend', {}, nodes(_('Traffic routing'))),
			body
		]));
	},

	// Logical networks another instance already steers, mapped to its name.
	networkOwners: function () {
		var out = {};
		(this.instances || []).forEach(L.bind(function (st) {
			var name = st.instance;
			if (!name || name === this.instance)
				return;
			var sn = uci.get('burrow', name, 'source_network');
			var list = Array.isArray(sn) ? sn : (sn ? [ sn ] : []);
			list.forEach(function (n) { out[n] = name; });
		}, this));
		return out;
	},

	steeredNetworks: function () {
		var out = [];
		for (var k in (this.steerBoxes || {}))
			if (this.steerBoxes[k].checked)
				out.push(k);
		return out;
	},

	// Why 'auto' would be inert under the routing on the form, or '' when it
	// would bite. Mirrors the backend: 'auto' hands clients IPv6 only
	// through the policy rules steered routing creates, so it needs
	// auto_routing off, a steered network and a routing table. The
	// conditions are named separately because the fix differs per condition.
	v6AutoInert: function () {
		if (this.autoRouting && this.autoRouting.checked)
			return 'auto_routing';
		if (!this.steeredNetworks().length)
			return 'no_steered';
		var ref = (this.refs || {}).routing_table;
		var table = ref ? (ref.value || '').trim()
			: (uci.get('burrow', this.instance, 'routing_table') || '');
		if (!table)
			return 'no_table';
		return '';
	},

	onRoutingToggle: function (init) {
		if (init !== true)
			this.markDirty();
		var auto = this.autoRouting && this.autoRouting.checked;
		var on = auto || this.steeredNetworks().length > 0;
		if (this.steerRow) this.steerRow.classList.toggle('hidden', !!auto);
		if (this.ksRow) this.ksRow.classList.toggle('hidden', !on);
		if (this.ksLabel) {
			var steered = this.steeredNetworks();
			dom.content(this.ksLabel, nodes(auto
				? _('Block internet access for the LAN zone while this VPN is down')
				: _('Block internet access for %s while this VPN is down').format(
					steered.length > 1
						? _('%s and %s').format(steered.slice(0, -1).join(', '), steered[steered.length - 1])
						: (steered[0] || _('the steered networks')))));
		}
		if (this.v6Row) this.v6Row.classList.toggle('hidden', !on);
		var rt = (this.status || {}).routing || {};
		var mode = this.v6Sel ? this.v6Sel.value : 'block';
		// Where 'auto' cannot bite it is not offered, and the control is moved
		// to what the save will store, with the reason named. A missing
		// routing table is the exception: the save fills it in.
		var inert = this.v6Sel ? this.v6AutoInert() : '';
		var deadOpt = (inert === 'auto_routing' || inert === 'no_steered');
		var autoOpt = this.v6Sel ? this.v6Sel.querySelector('option[value="auto"]') : null;
		if (autoOpt)
			autoOpt.disabled = deadOpt;
		if (deadOpt && mode === 'auto' && this.v6Sel) {
			this.v6Sel.value = 'block';
			mode = 'block';
			// With nothing steered the IPv6 row is hidden, so its note cannot
			// say this; said on initialization too, because normalizing a
			// saved 'auto' without a word is the silent downgrade this avoids.
			if (inert === 'no_steered')
				this.notice(_('Automatic IPv6 works only with at least one steered network. With none ticked, the mode is set to Block.'),
					'warning', 8000);
		}
		var note = '';
		if (inert === 'auto_routing')
			note = _('Automatic IPv6 needs steered networks. While all LAN traffic goes through the VPN, IPv6 is blocked.');
		else if (inert === 'no_table' && mode === 'auto')
			note = _('Automatic IPv6 needs a routing table to steer into. Set one under Advanced settings; until it exists, IPv6 stays blocked.');
		else if (mode === 'auto' && this.ipv6Unmet())
			note = this.ipv6Unmet().note;
		else if (mode === 'auto' && rt.ipv6_gateway === false)
			note = _('This server does not forward IPv6, so it stays blocked until the next one that does.');
		// st.ipv6.active, not rt.ipv6_tunnel: the rule can be installed and
		// correct while the tunnel is down, and nothing goes through it then.
		else if (mode === 'auto' && ((this.status || {}).ipv6 || {}).active)
			note = _('IPv6 is going through the tunnel on this server.');
		if (this.v6Note) {
			this.v6Note.textContent = note;
			this.v6Note.classList.toggle('hidden', !(on && note));
		}
		if (this.v6Warn)
			this.v6Warn.classList.toggle('hidden', !(on && mode === 'off' && rt.ipv6_wan));
		this.updateV6Only(mode, on, init === true);
	},

	// The "only IPv6 servers" control: when it may be used, and why not.
	// Availability mirrors the backend's require_ipv6_active(). Disabled
	// with the reason rather than hidden, and the stored value is left alone
	// while it is unavailable, so a round trip through another hop mode does
	// not forget it; the backend ignores it meanwhile.
	updateV6Only: function (mode, on, init) {
		if (!this.v6Only || !this.v6OnlyRow) {
			if (this._srvOpen)
				this.srvRenderPanel();
			this.srvRenderTrigger();
			return;
		}
		var hop = this.hopMode();
		var why = '';
		if (!this.modeIpv6(hop))
			why = _('No %s server forwards IPv6, so this cannot apply in this mode.').format(this.hopLabel(hop));
		else if (mode !== 'auto')
			why = _('Needs the Automatic IPv6 mode. In Block and Off, IPv6 is not routed whichever server is picked.');
		this.v6Only.disabled = (why !== '');
		this.v6OnlyRow.classList.toggle('hidden', !on);
		this.v6OnlyNote.textContent = why;
		this.v6OnlyNote.classList.toggle('hidden', !(on && why));
		// Turning the requirement on can strand a pinned server without IPv6:
		// dropped on the same terms as a pin left behind by a region change,
		// only on a real edit, never while the saved configuration loads.
		if (!init && this._serverChosen && !this.srvChosenOfferable()) {
			var lost = this._serverChosen;
			this.srvSetChosen('');
			this.notice(_('%s does not forward IPv6 and is no longer pinned.').format(lost),
				'warning', 8000);
		}
		if (this._srvOpen)
			this.srvRenderPanel();
		this.srvRenderTrigger();
	},

	// Whether the pinned server is one the picker may still offer: present in
	// the list and not excluded by the requirement.
	srvChosenOfferable: function () {
		var r = this.srvRelayByHost(this._serverChosen);
		if (!r)
			return false;
		return !this.requireV6Active() || this.relayHasV6(r);
	},

	buildRotation: function () {
		var enabled = (uci.get('burrow', this.instance, 'rotation_enabled') === '1');
		var mode = uci.get('burrow', this.instance, 'rotation_mode') || 'interval';
		var interval = uci.get('burrow', this.instance, 'rotation_interval') || '360';
		var time = uci.get('burrow', this.instance, 'rotation_time') || '04:30';

		this.rotEnable = E('input', { type: 'checkbox', change: L.bind(this.onRotationToggle, this) });
		this.rotEnable.checked = enabled;

		this.rotModeInterval = E('input', { type: 'radio', name: 'bw-rotmode', value: 'interval', change: L.bind(this.onRotationToggle, this) });
		this.rotModeTime = E('input', { type: 'radio', name: 'bw-rotmode', value: 'time', change: L.bind(this.onRotationToggle, this) });
		(mode === 'time' ? this.rotModeTime : this.rotModeInterval).checked = true;

		this.rotInterval = E('select', { class: 'cbi-input-select', change: L.bind(this.markDirty, this) });
		[ [ '60', _('Every hour') ], [ '180', _('Every 3 hours') ], [ '360', _('Every 6 hours') ],
		  [ '720', _('Every 12 hours') ], [ '1440', _('Every 24 hours') ] ].forEach(L.bind(function (o) {
			this.rotInterval.appendChild(E('option', { value: o[0], selected: (o[0] === interval) || null }, nodes(o[1])));
		}, this));
		this.rotInterval.value = interval;

		this.rotTime = E('input', { type: 'time', class: 'cbi-input-text', value: time, style: 'width:auto', change: L.bind(this.markDirty, this) });
		this.refs.rotation_interval = this.rotInterval;
		this.refs.rotation_time = this.rotTime;

		this.rotFixedNote = E('div', { class: 'cbi-value-description bw-inline-note hidden' }, nodes(_('Automatic rotation is unavailable while a specific server is pinned.')));
		this.rotModeRow = this.row(_('Schedule'), [
			E('div', { class: 'bw-radio-group' }, nodes([
				E('label', {}, nodes([ this.rotModeInterval, _('Every few hours') ])),
				E('label', {}, nodes([ this.rotModeTime, _('At a set time') ]))
			]))
		]);
		this.rotIntervalRow = this.row(_('Rotation interval'), [ this.rotInterval ]);
		this.rotTimeRow = this.row(_('Rotation time'), [ this.rotTime ], _('Router local time'));
		this.rotNextSpan = E('span', {}, nodes(this.nextRotationText()));
		this.rotNextRow = this.row(_('Next rotation'), [ this.rotNextSpan ]);

		var section = E('fieldset', { class: 'cbi-section', id: 'bw-rotation' }, nodes([
			E('legend', {}, nodes(_('Automatic rotation'))),
			E('div', { class: 'cbi-section-node' }, nodes([
				this.row(_('Automatic rotation'), [
					E('label', { class: 'bw-check' }, nodes([ this.rotEnable, _('Change server automatically on a schedule') ])),
					this.rotFixedNote
				]),
				this.rotModeRow, this.rotIntervalRow, this.rotTimeRow, this.rotNextRow
			]))
		]));

		this.onRotationToggle();
		return section;
	},

	nextRotationText: function () {
		var r = ((this.status || {}).rotation) || {};
		if (!r.enabled)
			return _('Disabled');
		if (!r.next_run)
			return _('On schedule');
		var d = new Date(r.next_run * 1000);
		var diff = Math.floor((d.getTime() - Date.now()) / 1000);
		if (diff < 90)
			return '%s (%s)'.format(fmtStamp(r.next_run), _('due now'));
		var h = Math.floor(diff / 3600), m = Math.floor((diff % 3600) / 60);
		var rel = h > 0 ? _('in %dh %dm').format(h, m) : _('in %dm').format(m);
		return '%s (%s)'.format(fmtStamp(r.next_run), rel);
	},

	onRotationToggle: function () {
		this.markDirty();
		var on = this.rotEnable && this.rotEnable.checked && !this._serverChosen;
		var timeMode = this.rotModeTime && this.rotModeTime.checked;
		if (this.rotModeRow) this.rotModeRow.classList.toggle('hidden', !on);
		if (this.rotIntervalRow) this.rotIntervalRow.classList.toggle('hidden', !on || timeMode);
		if (this.rotTimeRow) this.rotTimeRow.classList.toggle('hidden', !on || !timeMode);
		if (this.rotNextRow) this.rotNextRow.classList.toggle('hidden', !on);
	},

	// With a pinned server there is nothing to rotate between and the
	// watchdog never fires, so those controls are disabled or hidden rather
	// than silently ignored.
	updateRotationAvailability: function () {
		var fixed = this._serverChosen;
		if (this.rotEnable) {
			this.rotEnable.disabled = !!fixed;
			if (fixed)
				this.rotEnable.checked = false;
		}
		if (this.rotFixedNote)
			this.rotFixedNote.classList.toggle('hidden', !fixed);
		if (this.maxRetriesRow)
			this.maxRetriesRow.classList.toggle('hidden', !!fixed);
		if (this.wdRow)
			this.wdRow.classList.toggle('hidden', !!fixed);
		this.onRotationToggle();
	},

	// The DNS variants the provider declares, with their addresses: the
	// page shows what will actually be pushed.
	dnsOptions: function () {
		var pl = this.plugin();
		var out = [ [ 'off', _('Off: use the system resolver') ] ];
		(this.caps().dns || []).forEach(function (d) {
			if (!d || !d.id || d.id === 'off')
				return;
			var label = (pl && pl.dns && pl.dns[d.id]) || d.id;
			var addrs = (d.v4 || []).concat(d.v6 || []);
			out.push([ d.id, label, addrs.length ? addrs.join(', ')
				: (d.from_registration ? _('from the key registration') : '') ]);
		});
		return out;
	},

	buildAdvanced: function () {
		var self = this;
		var g = function (o, d) { return uci.get('burrow', self.instance, o) || d; };
		var gs = function (o, d) { return uci.get('burrow', self.globalsSection(), o) || d; };
		// The server-list cache options are shared by all instances. Said on
		// the other instances: editing them here changes something global.
		var shared = function (text) {
			if (self.instance === self.globalsSection())
				return text;
			var note = _('Shared by all instances.');
			return text ? text + ' ' + note : note;
		};
		this.cacheRow = E('span', {}, nodes(this.cacheSummary()));

		// MTU with a recommendation derived from the WAN (WAN MTU minus 80).
		var rtx = (this.status || {}).routing || {};
		var recMtu = rtx.recommended_mtu;
		var curMtu = g('mtu', '');
		var atRec = recMtu && curMtu !== '' && parseInt(curMtu, 10) === recMtu;
		var mtuInput = this.input('mtu', 'number', g('mtu', ''),
			{ min: 1280, max: 1500, style: 'width:90px', placeholder: recMtu ? ('' + recMtu) : '1420' });
		var mtuCtl = [ mtuInput ];
		if (atRec) {
			mtuCtl.push(' ');
			mtuCtl.push(E('span', { style: 'color:var(--success-color-medium,#3c8c3c);font-weight:600' },
				nodes(_('recommended value'))));
		} else if (recMtu) {
			mtuCtl.push(' ');
			mtuCtl.push(E('button', { class: 'cbi-button', click: L.bind(function (ev) {
				ev.preventDefault();
				mtuInput.value = recMtu;
				this.markDirty();
			}, this) }, nodes(_('Use recommended'))));
		}
		var mtuDesc = atRec
			? _('This is the recommended MTU for your WAN (MTU %d). Empty means the system default (1420).').format(rtx.wan_mtu || 0)
			: (recMtu
				? _('Recommended %d for your WAN (MTU %d). Empty means the default (1420). Lower it if sites hang or throughput is poor; LTE and 5G often need less.').format(recMtu, rtx.wan_mtu || 0)
				: _('WireGuard interface MTU. Empty means the system default (1420).'));

		this.wdBox = E('input', { type: 'checkbox', change: L.bind(this.markDirty, this) });
		this.wdBox.checked = (g('watchdog', '0') === '1');

		var dnsList = this.dnsOptions();
		var dnsMode = g('vpn_dns', 'off');
		if (!dnsList.some(function (o) { return o[0] === dnsMode; }))
			dnsMode = 'off';
		// The option is the resolver's name; its addresses are said on the
		// line below, for the one selected, so the select never cuts a name.
		this.dnsAddrs = E('div', { class: 'bw-dns-addrs' }, nodes(''));
		var showAddrs = L.bind(function () {
			var o = dnsList.filter(L.bind(function (x) { return x[0] === this.dnsSel.value; }, this))[0];
			dom.content(this.dnsAddrs, nodes((o && o[2]) ? _('Addresses: %s').format(o[2]) : ''));
			this.dnsAddrs.classList.toggle('hidden', !(o && o[2]));
		}, this);
		this.dnsSel = E('select', { class: 'cbi-input-select bw-fit', change: L.bind(function () {
			showAddrs();
			this.markDirty();
		}, this) }, nodes(dnsList.map(function (o) { return E('option', { value: o[0] }, nodes(o[1])); })));
		this.dnsSel.value = dnsMode;
		showAddrs();

		var pid = this.providerId();
		var body = E('div', { class: 'cbi-section-node' }, nodes([
			this.row(_('Interface name'), [ this.input('interface', 'text', g('interface', 'burrow')) ],
				_('Name of the managed WireGuard interface. Changing it after setup recreates the tunnel under the new name and leaves the old interface\'s firewall and routing objects behind.')),
			this.row(_('Routing table'), [ this.input('routing_table', 'text', g('routing_table', ''), { placeholder: 'main' }) ],
				_('Custom routing table. Empty means the interface name when steering, otherwise the main table.')),
			this.row(_('MTU'), mtuCtl, mtuDesc),
			this.row(_('Connection wait (seconds)'), [ this.input('verify_timeout', 'number', g('verify_timeout', '8'), { min: 2, max: 30, style: 'width:80px' }) ],
				_('How long to wait for a WireGuard handshake before giving up on a server')),
			this.maxRetriesRow = this.row(_('Max server attempts'), [ this.input('max_retries', 'number', g('max_retries', '10'), { min: 1, max: 50, style: 'width:80px' }) ],
				_('How many candidate servers a rotation may try')),
			this.wdRow = this.row(_('Auto-reconnect (watchdog)'), [
				E('label', { class: 'bw-check' }, nodes([ this.wdBox, _('Reconnect automatically when the tunnel goes stale') ]))
			], _('Based on the handshake only, with no external probe. Off while a specific server is pinned.')),
			this.row(_('Cache directory'), [ this.input('cache_dir', 'text', gs('cache_dir', ''), { placeholder: '/tmp' }) ],
				shared(_('Where downloaded server lists are stored. Empty means /tmp.'))),
			this.row(_('Server cache'), [
				E('div', { class: 'bw-inline' }, nodes([
					this.cacheRow,
					pid ? E('button', { class: 'cbi-button', click: L.bind(this.refreshCache, this) }, nodes(_('Update server list'))) : ''
				]))
			], pid ? _('The server list of %s.').format(this.providerLabel(pid)) : ''),
			this.row(_('DNS'), [ this.dnsSel, this.dnsAddrs ],
				_('Which resolver to use while connected. The provider\'s resolvers only work through the tunnel.'))
		]));

		if (this._serverChosen) {
			this.maxRetriesRow.classList.add('hidden');
			this.wdRow.classList.add('hidden');
		}

		return E('details', { class: 'bw-advanced cbi-section' }, nodes([
			E('summary', {}, nodes(_('Advanced settings'))),
			body
		]));
	},

	cacheSummary: function () {
		var l = this.locations || {};
		if (!l.available)
			return _('Server list not loaded');
		// A stamp that is not a date is shown as it came: it is still
		// what the backend said.
		var when = l.cached_at ? (fmtStamp(l.cached_at) || l.cached_at) : '';
		var count = (l.stats && l.stats.gateways) ? l.stats.gateways : 0;
		var txt = when ? _('%d servers, updated %s').format(count, when) : _('%d servers').format(count);
		if (l.state === 'stale')
			txt += ' ' + _('(stale)');
		return txt;
	},

	refreshCache: function (ev) {
		var btn = ev.target;
		btn.disabled = true;
		dom.content(this.cacheRow, nodes(_('Refreshing…')));
		return this.handleRefreshLocations(this.providerId()).then(L.bind(function () {
			btn.disabled = false;
			if (this.cacheRow)
				dom.content(this.cacheRow, nodes(this.cacheSummary()));
		}, this)).catch(L.bind(function (e) {
			btn.disabled = false;
			if (this.cacheRow)
				dom.content(this.cacheRow, nodes(this.cacheSummary()));
			this.notice(_('Refresh failed: %s').format(e), 'error');
		}, this));
	},

	buildActions: function () {
		this.saveBtn = E('button', {
			class: 'cbi-button cbi-button-save',
			disabled: true,
			click: L.bind(this.save, this)
		}, nodes(_('Save and reconnect')));
		this.discardBtn = E('button', {
			class: 'cbi-button',
			disabled: true,
			click: L.bind(this.discard, this)
		}, nodes(_('Discard changes')));
		return E('div', { class: 'cbi-page-actions' }, nodes([ this.saveBtn, ' ', this.discardBtn ]));
	},

	discard: function () {
		// A discard that answers after the user has moved on (another
		// instance selected, another provider picked, the form rebuilt) is
		// over before it touches anything: not the form, not its dirty flag,
		// not the Save and Discard buttons, and it asks for no locations,
		// which would make the newer form's own request look stale.
		var still = this.formTicket();
		// An edit made after Discard was pressed is newer than the discard
		// and is kept: the discard is over without touching the form.
		var rev = this._editRev || 0;
		var self = this;
		var unedited = function () { return still() && (self._editRev || 0) === rev; };
		// uci.load() is cached, so unload first or the rebuild would render
		// the very changes being discarded.
		uci.unload('burrow');
		return uci.load('burrow').then(L.bind(function () {
			if (!unedited())
				return false;
			this.formProvider = this.defaultFormProvider();
			return this.ensureLocations();
		}, this)).then(L.bind(function (current) {
			if (!current || !unedited())
				return;
			dom.content(this.formNode, nodes(this.buildFormSections()));
			this._dirty = false;
			if (this.saveBtn) this.saveBtn.disabled = true;
			if (this.discardBtn) this.discardBtn.disabled = true;
		}, this));
	},

	// ── save ─────────────────────────────────────────────────────────────

	collectIntoUci: function () {
		var inst = this.instance;
		var setv = function (o, v, section) {
			var sec = section || inst;
			if (v == null || v === '')
				uci.unset('burrow', sec, o);
			else
				uci.set('burrow', sec, o, v);
		};
		[ 'interface', 'routing_table', 'verify_timeout', 'max_retries', 'mtu' ].forEach(L.bind(function (k) {
			if (this.refs[k]) setv(k, (this.refs[k].value || '').trim());
		}, this));
		if (this.refs.cache_dir)
			setv('cache_dir', (this.refs.cache_dir.value || '').trim(), this.globalsSection());

		// The provider's options of this instance write their own `<id>_*`.
		var ib = this._instSettings;
		if (ib && typeof ib.collect === 'function')
			ib.collect();

		if (this.formProvider && !uci.get('burrow', inst, 'provider'))
			uci.set('burrow', inst, 'provider', this.formProvider);

		if (this.hopSeg)
			uci.set('burrow', inst, 'hop_mode', this.hopMode());

		if (this.poolChips) {
			// Every code is written back, including ones the page could not
			// resolve against the server list. rebuildPoolRows() is what makes
			// that safe: a code hidden only by the hop mode is kept for a mode
			// round trip, and a code absent from the list entirely is shown,
			// marked and removable. Filtering here instead would mean that
			// saving anything against a stale, partial or still-loading list
			// silently deleted locations the user never touched.
			var codes = (this.poolEntries || []).map(function (e) { return e.code; });
			if (codes.length)
				uci.set('burrow', inst, 'locations', codes);
			else
				uci.unset('burrow', inst, 'locations');
			uci.unset('burrow', inst, 'country_code');
			uci.unset('burrow', inst, 'city_code');
			setv('fixed_server', this._serverChosen || '');
		}

		if (this.entrySel && this.entryRow && !this.entryRow.classList.contains('hidden')) {
			var entries = this.entryValues();
			if (entries.length)
				uci.set('burrow', inst, 'entry_locations', entries);
			else
				uci.unset('burrow', inst, 'entry_locations');
		}

		// Routing toggles exist only when no manual scheme was detected; a
		// manual setup's options are never written.
		if (this.autoRouting) {
			var autoOn = this.autoRouting.checked;
			var steered = autoOn ? [] : this.steeredNetworks();
			uci.set('burrow', inst, 'auto_routing', autoOn ? '1' : '0');
			uci.set('burrow', inst, 'killswitch', (this.ksBox && this.ksBox.checked) ? '1' : '0');
			// Where the backend would ignore 'auto', the 'block' it behaves as
			// is stored, never an 'auto' the control no longer shows. A missing
			// routing table is filled in below instead.
			var v6 = (this.v6Sel && this.v6Sel.value) || 'block';
			var v6inert = this.v6AutoInert();
			uci.set('burrow', inst, 'ipv6_mode',
				(v6 === 'auto' && (v6inert === 'auto_routing' || v6inert === 'no_steered')) ? 'block' : v6);
			// Stored as ticked even where it cannot currently apply; the
			// backend runs the same availability rule. A provider without
			// per-server IPv6 has no control, and the stored value is left.
			if (this.v6Only)
				uci.set('burrow', inst, 'require_ipv6', this.v6Only.checked ? '1' : '0');
			if (steered.length) {
				uci.set('burrow', inst, 'source_network', steered);
				// Steering needs a routing table; default to the interface name.
				var rtb = this.refs.routing_table ? (this.refs.routing_table.value || '').trim()
					: (uci.get('burrow', inst, 'routing_table') || '');
				if (!rtb) {
					var ifn = this.refs.interface ? (this.refs.interface.value || '').trim() : '';
					ifn = ifn || uci.get('burrow', inst, 'interface') || 'burrow';
					uci.set('burrow', inst, 'routing_table', ifn);
					if (this.refs.routing_table)
						this.refs.routing_table.value = ifn;
				}
			} else {
				uci.unset('burrow', inst, 'source_network');
			}
		}
		if (this.dnsSel)
			uci.set('burrow', inst, 'vpn_dns', this.dnsSel.value || 'off');

		var fixed = this._serverChosen || '';
		var rotOn = this.rotEnable && this.rotEnable.checked && !fixed;
		uci.set('burrow', inst, 'rotation_enabled', rotOn ? '1' : '0');
		if (rotOn) {
			var timeMode = this.rotModeTime && this.rotModeTime.checked;
			setv('rotation_mode', timeMode ? 'time' : 'interval');
			setv('rotation_interval', this.rotInterval ? this.rotInterval.value : '360');
			setv('rotation_time', this.rotTime ? this.rotTime.value : '04:30');
		}

		// Written unconditionally; the backend ignores it while a server is
		// pinned.
		uci.set('burrow', inst, 'watchdog', (this.wdBox && this.wdBox.checked) ? '1' : '0');
	},

	// What stops a save, said both at the top of the page and next to the
	// control, or null.
	saveProblem: function () {
		if (this._formLoading)
			return _('The settings of this instance are still loading.');
		if (!this.providerId())
			return _('Choose the provider of this instance first.');
		if (this.poolChips) {
			// A location set that resolves to nothing in the current mode
			// would leave the backend with no candidates at all.
			var valid = (this.poolEntries || []).filter(function (e) { return e.count != null; });
			if (!valid.length)
				return _('Pick at least one location that has servers in this mode.');
		}
		var ib = this._instSettings;
		return (ib && typeof ib.validate === 'function') ? (ib.validate() || null) : null;
	},

	save: function () {
		var self = this;
		var problem = this.saveProblem();
		if (problem) {
			this.notice(problem, 'warning');
			return;
		}
		this.collectIntoUci();
		if (this.saveBtn)
			this.saveBtn.disabled = true;
		if (this.discardBtn)
			this.discardBtn.disabled = true;
		var p = this.notice(_('Saving configuration…'), 'info');
		// The instance being saved, and the form it was saved from. The apply
		// runs for that instance whatever is selected by then, and the form
		// is only touched again while it is still the one on screen: a user
		// who moved to another instance during a long apply keeps the edits
		// made there.
		var inst = this.instance;
		var still = this.formTicket();
		// The form as it was saved: an edit after this point is not in uci,
		// and nothing on completion may clear it, mark it saved or rebuild
		// the form over it.
		var rev = this._editRev || 0;
		var unedited = function () { return still() && (self._editRev || 0) === rev; };

		return uci.save().then(function () {
			return callUciApply(0, false);
		}).then(function () {
			if (unedited()) {
				self._dirty = false;
				self.formProvider = self.defaultFormProvider();
			}
			self.clearChangeIndicator();
			self.dismiss(p);
			p = self.notice(_('Applying and reconnecting…'), 'info');
			if (inst === self.instance)
				self.forgetExternalIp();
			return self.applyAsync(inst);
		}).then(function (res) {
			self.dismiss(p);
			if (res && res.error)
				self.notice(_('Apply failed: %s').format(res.error), 'error');
			else if (res && res.state === 'success')
				self.notice(_('Connected via %s.').format(res.gateway || '?'), 'info', 4000);
			else if (res && res.state === 'partial_failure')
				// Settings are saved and the interface is up; only the
				// handshake is missing.
				self.notice(_('Settings saved, but the server never answered the handshake. The interface is up. Try reconnecting or pick another location.'), 'warning');
			else
				self.notice(_('Could not connect: %s')
					.format((res && res.error) || _('unknown error')), 'error');
			// Rebuild the whole form: a saved change can flip the detected
			// routing mode, and the panel's shape follows it.
			return self.refreshStatus().then(function () {
				if (unedited())
					dom.content(self.formNode, nodes(self.buildFormSections()));
				else if (still())
					// The result above is the saved configuration's; the edits
					// made since stay on the form, dirty, for the next Save.
					self.notice(_('Your changes made while it was applying are not saved yet.'), 'info', 8000);
			});
		}).catch(function (e) {
			self.dismiss(p);
			self.notice(_('Save failed: %s').format(e), 'error');
		});
	},

	render: function (data) {
		data = data || {};
		var provs = data.providers || [];
		this.providers = {};
		this.providerIds = [];
		provs.forEach(L.bind(function (p) {
			this.providers[p.id] = p;
			this.providerIds.push(p.id);
		}, this));
		this.instances = data.instances || [];
		this.accounts = {};
		this._settings = {};
		this._provDirty = {};
		this._provRows = {};
		this._provOrder = [];
		this._provOpen = {};
		// The first instance is the one the page opens on.
		this.instance = this.instances.length ? this.instances[0].instance : 'main';
		this.status = this.statusOf(this.instance) || {};
		this.formProvider = data.formProvider || '';
		this.locations = data.locations || {};
		this.locationsFor = data.locationsFor || null;
		this.forgetExternalIp();
		this._serversReq = 0;
		this._locSeq = 0;
		this._locAccepted = 0;
		this._dirty = false;

		// The lines about providers that need the user, above the instances.
		this.attnEl = E('div', { class: 'bw-attn-list' });
		// The state card is repainted by a background poll, so a screen
		// reader is told it changed.
		this.stateEl = E('div', { class: 'bw-state', 'aria-live': 'polite' });
		this.instancesNode = E('div', {});
		this.formNode = E('div', {});
		dom.content(this.formNode, nodes(this.buildFormSections()));
		this.provListEl = E('div', { class: 'bw-prov-list' });

		var tabMenu = this.buildTabMenu();
		this.tabPanels = {
			instances: E('div', { id: 'bw-panel-instances', role: 'tabpanel',
				'aria-labelledby': 'bw-tab-instances' }, nodes([
				this.attnEl,
				this.stateEl,
				this.instancesNode,
				this.formNode,
				// The instance form's Save and Discard: on this tab only, since
				// they save and reconnect the selected instance.
				this.buildActions()
			])),
			providers: E('div', { id: 'bw-panel-providers', role: 'tabpanel',
				'aria-labelledby': 'bw-tab-providers' }, nodes([
				E('fieldset', { class: 'cbi-section' }, nodes([
					E('legend', {}, nodes(_('VPN providers'))),
					E('div', { class: 'cbi-section-node' }, nodes([
						this.provListEl,
						E('p', { class: 'bw-prov-more' }, nodes(
							_('Other providers come as packages named burrow-<name>. Install one and reload this page.')))
					]))
				]))
			]))
		};

		var body = E('div', {}, nodes([
			E('style', { type: 'text/css' }, nodes(STYLE)),
			E('h2', {}, nodes(_('burrow'))),
			tabMenu,
			this.tabPanels.instances,
			this.tabPanels.providers
		]));

		this.showTab(this.initialTab(), false);
		// A link or a typed address that changes only the hash.
		try {
			if (!this._hashBound && window.addEventListener) {
				this._hashBound = true;
				window.addEventListener('hashchange', L.bind(function () {
					var h = '';
					try {
						h = String(window.location.hash || '').replace(/^#/, '');
					} catch (e) {}
					if (TABS.indexOf(h) >= 0)
						this.showTab(h, true);
				}, this));
			}
		} catch (e) {}

		this.bindOutsideClose();
		this.renderBand();
		this.updateInstancesTable();
		this.updateStatusBand();
		// Limits arrive out of band; the plan line appears once known.
		this.providerOrder().forEach(L.bind(function (pid) {
			this.loadAccount(pid);
		}, this));
		// The bound function is kept because poll.remove() matches on
		// identity, and an apply takes this poller off the queue meanwhile.
		this._applyRuns = 0;
		this._statusPoll = L.bind(this.refreshStatus, this);
		poll.add(this._statusPoll, STATUS_POLL_S);
		return body;
	}
});
