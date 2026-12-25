// SPDX-License-Identifier: MIT
// burrow overview: instances, their connection, routing, rotation and status,
// and the provider accounts the user added (several of one service if need
// be), each instance on one of them.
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
// Everything a provider does for the user is done for one of the accounts
// the user added (config account): its session, its server list as its plan
// sees it, its own calls. The page always names the account; rpcd refuses a
// bare provider once that provider has two accounts.
var callAccounts = rpc.declare({ object: 'burrow', method: 'accounts' });
var callCreateAccount = rpc.declare({ object: 'burrow', method: 'create_account', params: [ 'provider', 'label' ] });
var callRenameAccount = rpc.declare({ object: 'burrow', method: 'rename_account', params: [ 'account', 'label' ] });
var callDeleteAccount = rpc.declare({ object: 'burrow', method: 'delete_account', params: [ 'account' ] });
// Moving an instance to another account: `preview` answers what its settings
// become and changes nothing; `confirm` answers what that plan asked.
var callSetInstanceAccount = rpc.declare({
	object: 'burrow', method: 'set_instance_account', params: [ 'instance', 'account', 'confirm', 'preview' ]
});
var callSessionState = rpc.declare({ object: 'burrow', method: 'session_state', params: [ 'account' ] });
var callLocations = rpc.declare({ object: 'burrow', method: 'locations', params: [ 'account' ] });
// Without `offset` the reply is the whole list, or { error, paged } when that
// does not fit one ubus message; with it, one page that carries `next` until
// the last. fetchServerPages() decides which.
var callServers = rpc.declare({
	object: 'burrow', method: 'servers', params: [ 'account', 'locations', 'hop_mode', 'offset' ]
});
var callLogin = rpc.declare({ object: 'burrow', method: 'login', params: [ 'account', 'payload' ] });
var callLogout = rpc.declare({ object: 'burrow', method: 'logout', params: [ 'account' ] });
var callAccount = rpc.declare({ object: 'burrow', method: 'account', params: [ 'account' ] });
// A plugin's account calls, through its `api`, which is bound to one account.
var callDevices = rpc.declare({ object: 'burrow', method: 'devices', params: [ 'account' ] });
var callRemoveDevice = rpc.declare({ object: 'burrow', method: 'remove_device', params: [ 'account', 'id' ] });
var callRefreshSession = rpc.declare({ object: 'burrow', method: 'refresh_session', params: [ 'account' ] });
var callProviderRpc = rpc.declare({
	object: 'burrow', method: 'provider_rpc', params: [ 'account', 'method', 'args' ]
});
var callProviderRpcWrite = rpc.declare({
	object: 'burrow', method: 'provider_rpc_write', params: [ 'account', 'method', 'args' ]
});
var callRefreshLocations = rpc.declare({ object: 'burrow', method: 'refresh_locations', params: [ 'account' ] });
var callRefreshStatus = rpc.declare({ object: 'burrow', method: 'refresh_status', params: [ 'account' ] });
var callExternalIp = rpc.declare({ object: 'burrow', method: 'external_ip', params: [ 'instance' ] });
// An apply is a key registration over HTTPS and then a real handshake probe
// per candidate server (a process tunnel: its credentials, and a check that
// traffic passes through it), routinely 20 s and more. Called synchronously it
// would hold the single rpcd worker for that whole time, so the page starts
// the job and watches it; `apply` itself stays in the backend for the CLI.
var callApplyStart = rpc.declare({ object: 'burrow', method: 'apply_start', params: [ 'instance' ] });
var callApplyStatus = rpc.declare({ object: 'burrow', method: 'apply_status' });
var callDisconnect = rpc.declare({ object: 'burrow', method: 'disconnect', params: [ 'instance' ] });
var callRotateNow = rpc.declare({ object: 'burrow', method: 'rotate_now', params: [ 'instance' ] });
// Renews the instance's key registration (a process tunnel: its
// credentials) at the provider now. A reconnect would not: it reuses the
// registration it has.
var callKeyRenew = rpc.declare({ object: 'burrow', method: 'key_renew', params: [ 'instance' ] });
// Drops the instance's key registration and takes its tunnel down, keeping
// its settings: what a provider whose devices only one instance may use
// needs before the instance registers another one (reregisterInstance).
var callClearCredentials = rpc.declare({ object: 'burrow', method: 'clear_credentials', params: [ 'instance' ] });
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
	object: 'burrow', method: 'set_provider_options', params: [ 'account', 'values' ]
});
var callCreateInstance = rpc.declare({
	object: 'burrow', method: 'create_instance', params: [ 'instance', 'account' ]
});
var callDeleteInstance = rpc.declare({
	object: 'burrow', method: 'delete_instance', params: [ 'instance' ]
});

// The contract version this page was written for. A plugin written for
// another one is refused, because its members may mean something else.
var CONTRACT_VERSION = 2;

// An account id as the core gives them out (burrow.common
// validate_account_id): the provider's id and a number.
var ACCOUNT_RE = /^[a-z][a-z0-9]{1,15}[0-9]{1,5}$/;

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
	// Closed, the chooser shows the flag, "Country, City" and the full id on
	// a line of its own: wrapping, never cut off.
	'.bw-srv-trigger{display:flex;align-items:center;gap:.6em;max-width:100%;width:26em;height:auto;min-height:2.4em;text-align:left;white-space:normal;line-height:1.35}' +
	'.bw-srv-text{flex:1;min-width:0;display:flex;flex-direction:column}' +
	'.bw-srv-place{overflow-wrap:anywhere}' +
	// A server id: the one place a fixed-width face helps, telling ids that
	// differ by a digit apart. The system's own, no web font.
	'.bw-sid{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92em;overflow-wrap:anywhere}' +
	// The groups of the Connection section: a plain subheading each.
	'.bw-grp{font-size:1.08em;line-height:1.3;font-weight:600;margin:1.3em 0 0;padding:0 0 .35em;border-bottom:2px solid var(--border-color-medium,#ddd);display:flex;flex-wrap:wrap;align-items:baseline;gap:.15em .7em}' +
	'.bw-grp.hidden{display:none}' +
	'.bw-grp small{font-weight:normal;font-size:.82em;color:var(--text-color-medium,#888)}' +
	'.bw-route{margin-top:.45em;color:var(--text-color-medium,#666);font-size:.92em}' +
	'.bw-help{display:flex;gap:.45em;align-items:flex-start;margin-top:.35em;color:var(--text-color-medium,#666);font-size:.92em}' +
	'.bw-q{flex:none;width:1.5em;height:1.5em;border-radius:50%;border:1px solid var(--primary-color-medium,#0069d6);background:transparent;color:var(--primary-color-medium,#0069d6);font:inherit;font-weight:700;font-size:.85em;line-height:1;padding:0;margin:0;cursor:pointer}' +
	'.bw-q[aria-expanded="true"]{background:var(--primary-color-medium,#0069d6);color:#fff}' +
	'.bw-more{margin-top:.45em;padding:.5em .75em;border-left:3px solid var(--primary-color-medium,#0069d6);background:rgba(0,105,214,.08);max-width:70ch;font-size:.92em}' +
	'.bw-more.hidden{display:none}' +
	'.bw-live{margin:.55em 0 .2em;color:var(--success-color-medium,#3c8c3c);font-size:.92em}' +
	'.bw-live.hidden{display:none}' +
	'.bw-live.bw-live-off{color:var(--text-color-medium,#888)}' +
	// The chooser: the tools on top, the list scrolling, the footer always
	// in view.
	'.bw-pool-panel.bw-srv-panel{width:30em;max-height:none;overflow:visible;padding:0;flex-direction:column}' +
	'.bw-srv-panel:not(.hidden){display:flex}' +
	'.bw-srv-panel .bw-pool-head{padding:.45em .5em .25em .7em}' +
	'.bw-srv-tools{padding:0 .5em .45em;border-bottom:1px solid var(--border-color-medium,#ddd)}' +
	'.bw-srv-tools .bw-pool-filterrow{margin:0 0 .35em}' +
	'.bw-srv-tools .bw-feat-row{margin:0}' +
	'.bw-srv-list{max-height:22em;overflow:auto;padding:.25em}' +
	'.bw-srv-count{padding:.3em .45em;color:var(--text-color-medium,#888);font-size:.9em}' +
	'.bw-srv-foot{border-top:1px solid var(--border-color-medium,#ddd);padding:.45em .5em;display:flex;flex-wrap:wrap;gap:.45em;align-items:center;justify-content:flex-end}' +
	'.bw-srv-sel{flex:1 1 100%;color:var(--text-color-medium,#888);font-size:.92em}' +
	'.bw-tree-row{display:flex;align-items:center;gap:.5em;min-height:2.5em;padding:0 .45em;border-radius:.3em;box-sizing:border-box}' +
	'.bw-tree-row:hover{background:rgba(0,105,214,.1)}' +
	'.bw-tree-exp{flex:1;min-width:0;display:flex;align-items:center;gap:.45em;background:none;border:0;padding:0;margin:0;font:inherit;color:inherit;text-align:left;cursor:pointer;min-height:2.5em}' +
	'.bw-tree-arw{width:1em;flex:none;color:var(--text-color-medium,#888)}' +
	'.bw-tree-n{flex:none;color:var(--text-color-medium,#888);font-size:.9em;font-variant-numeric:tabular-nums}' +
	'.bw-tree-city{padding-left:1.9em}' +
	'label.bw-tree-srv{padding-left:3.2em;cursor:pointer;font-weight:normal;margin:0;width:100%}' +
	'label.bw-tree-srv.bw-tree-one{padding-left:1.9em}' +
	'label.bw-tree-srv.bw-tree-flat{padding-left:.45em}' +
	'.bw-tree-srv input{flex:none;margin:0}' +
	'.bw-srv-sub{display:block;font-size:.88em;color:var(--text-color-medium,#888)}' +
	'.bw-tag{flex:none;font-size:.85em;color:var(--text-color-medium,#888);border:1px solid var(--border-color-medium,#ddd);border-radius:3px;padding:0 .35em;white-space:nowrap}' +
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
	// The expander holds the light, the label and the service: it may
	// shrink and wrap, so a long label of up to 32 characters wraps between
	// words on a phone rather than widening the page.
	'.bw-prov-exp{display:flex;align-items:center;flex-wrap:wrap;gap:.1em .5em;flex:0 1 auto;min-width:0;' +
		'max-width:100%;white-space:normal;cursor:pointer;padding:.1em .2em}' +
	'.bw-prov-name,.bw-prov-svc{min-width:0;overflow-wrap:anywhere}' +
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
	// The service beside an account's label, quieter than the label: two
	// accounts of one service read as two accounts, not two services.
	'.bw-prov-svc{color:var(--text-color-medium,#666);font-weight:normal}' +
	'.bw-prov-manage{display:flex;flex-wrap:wrap;gap:.35em;margin:.3em 0 .5em}' +
	'.bw-prov-manage .cbi-button{margin:0}' +
	'.bw-prov-add{margin-top:.6em}' +
	// The plan of a change of account, and the instances in the way of a
	// removal: plain lists, the theme's spacing.
	'.bw-plan,.bw-inuse{margin:.4em 0 .6em 1.2em;padding:0}' +
	'.bw-plan li,.bw-inuse li{margin:.15em 0}' +
	'.bw-inuse{list-style:none;margin-left:0}' +
	'.bw-no-account .cbi-button{margin:0}' +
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

// How burrow.relay says that the package of the relay is not there.
var RELAY_MISSING = 'the relay is not installed on this router';
// How it begins why a relay could not be stopped yet.
var RELAY_STOPPING = 'it could not be stopped: ';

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
// parse `s` as HTML. A message containing `linux-vpn-gui@<version>` loses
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
// A date of another year says its year: "Dec 17" for a plan that ends
// years ahead reads as one that ended yesterday.
function fmtDay(epoch) {
	if (!epoch)
		return '?';
	var d = new Date(epoch * 1000);
	var opts = { day: 'numeric', month: 'short' };
	if (d.getFullYear() !== new Date().getFullYear())
		opts.year = 'numeric';
	try {
		return d.toLocaleDateString(undefined, opts);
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
			callInstances().catch(function () { return { instances: [] }; }),
			callAccounts().catch(function () { return { accounts: [] }; })
			// The plan calls are not here: each is a live round trip to the
			// provider, and it would sit in the critical path of every page
			// load. They are made after render and the cards update.
		]).then(L.bind(function (r) {
			var list = (r[1] && Array.isArray(r[1].providers)) ? r[1].providers : [];
			var accts = this.accountRecords(r[3]);
			return Promise.all([
				Promise.all(list.map(L.bind(this.loadProvider, this))),
				Promise.all(accts.map(function (a) {
					if (a.held || a.available === false)
						return a;
					return callSessionState(a.id).catch(function () { return null; }).then(function (st) {
						a.session = (st && typeof st === 'object' && !st.error) ? st : null;
						return a;
					});
				}))
			]).then(function (got) {
				return { providers: got[0], accounts: got[1], instances: (r[2] && r[2].instances) || [] };
			});
		}, this)).then(L.bind(function (data) {
			var first = data.instances.length ? data.instances[0] : null;
			var aid = first ? (first.account || uci.get('burrow', first.instance, 'account') || '') : '';
			var known = function (id) {
				return data.accounts.some(function (a) { return a.id === id; });
			};
			// An instance without an account with exactly one account to give
			// it: that one is the form's choice from the start, as the account
			// select shows it.
			if (!aid || !known(aid)) {
				aid = '';
				var usable = data.accounts.filter(function (a) {
					var p = data.providers.filter(function (x) { return x.id === a.provider; })[0];
					return !a.held && a.available !== false && p && !p.unavailable && p.caps && p.plugin;
				});
				if (usable.length === 1)
					aid = data.formAccount = usable[0].id;
			}
			if (!aid)
				return data;
			return callLocations(aid).catch(function () { return { available: false }; })
				.then(function (loc) {
					data.locations = loc || {};
					data.locationsFor = aid;
					return data;
				});
		}, this));
	},

	// The `accounts` answer as a list of records the page keeps: only ids as
	// the core gives them out, each once.
	accountRecords: function (res) {
		var seen = {};
		return ((res && Array.isArray(res.accounts)) ? res.accounts : []).filter(function (a) {
			if (!a || typeof a !== 'object' || typeof a.id !== 'string' || !ACCOUNT_RE.test(a.id) || seen[a.id])
				return false;
			seen[a.id] = true;
			return true;
		}).map(function (a) {
			return Object.assign({}, a, {
				label: (typeof a.label === 'string' && a.label) ? a.label : a.id,
				instances: Array.isArray(a.instances) ? a.instances : [],
				session: a.session || null
			});
		});
	},

	// One installed provider: its rpcd description and its plugin. A
	// provider the backend cannot load, or whose plugin is missing or
	// written for another contract version, is kept with the reason, so the
	// page can say why its accounts cannot be used rather than leave it out.
	loadProvider: function (p) {
		var rec = {
			id: p.id, name: p.name || p.id, caps: p.capabilities || null,
			rpc: p.rpc || [], contract_version: p.contract_version,
			unavailable: !!p.unavailable, problems: p.problems || [],
			plugin: null, pluginProblem: null
		};
		if (rec.unavailable || !rec.caps)
			return Promise.resolve(rec);
		return (L.require ? L.require('burrow.provider.' + p.id) : Promise.reject(new Error('no loader')))
			.then(function (pl) {
				if (!pl || pl.contract_version !== rec.contract_version || rec.contract_version !== CONTRACT_VERSION) {
					rec.pluginProblem = 'version';
					return rec;
				}
				rec.plugin = pl;
				return rec;
			}, function () {
				rec.pluginProblem = 'missing';
				return rec;
			});
	},

	// ── accounts ─────────────────────────────────────────────────────────

	acct: function (aid) {
		return (aid && Object.prototype.hasOwnProperty.call(this.accts || {}, aid)) ? this.accts[aid] : null;
	},

	accountOrder: function () {
		return (this.accountIds || []).slice();
	},

	accountProvider: function (aid) {
		var a = this.acct(aid);
		return (a && a.provider) || '';
	},

	accountLabel: function (aid) {
		var a = this.acct(aid);
		return a ? a.label : (aid || '');
	},

	// "Work (Proton VPN)": the account's label, with the service it is an
	// account of when the label does not say so already.
	accountTitle: function (aid) {
		var label = this.accountLabel(aid);
		var pname = this.providerLabel(this.accountProvider(aid));
		return (!pname || String(pname) === String(label)) ? label : _('%s (%s)').format(label, pname);
	},

	// An account an instance can use from this page: not being removed, its
	// provider installed, loaded and with a matching plugin.
	accountUsable: function (aid) {
		var a = this.acct(aid);
		return !!(a && !a.held && a.available !== false && this.usable(a.provider));
	},

	// The instances that name an account, as theirs or as the target of an
	// unfinished change.
	accountInstances: function (aid) {
		var out = [];
		(this.instances || []).forEach(function (st) {
			var own = st.account || uci.get('burrow', st.instance, 'account') || '';
			var pending = st.account_pending || uci.get('burrow', st.instance, 'account_pending') || '';
			if (own === aid || pending === aid)
				out.push(st.instance);
		});
		return out;
	},

	// Put a fresh `accounts` answer in place. What the page keeps per account
	// (its session, its row, its plugin, its sign-in, its settings) stays for
	// the ids still listed and goes for the ones that are not: an answer that
	// arrives for an account no longer listed has nothing left to land on.
	setAccounts: function (list) {
		var old = this.accts || {};
		var next = {};
		var ids = [];
		list.forEach(function (a) {
			if (old[a.id] && !a.session)
				a.session = old[a.id].session;
			next[a.id] = a;
			ids.push(a.id);
		});
		Object.keys(old).forEach(L.bind(function (id) {
			if (!next[id])
				this.forgetAccount(id);
		}, this));
		this.accts = next;
		this.accountIds = ids;
	},

	forgetAccount: function (aid) {
		[ '_provRows', '_provOpen', '_settings', '_plugins', '_logins', '_acctInfo', '_provDirty', '_provRev',
			'_provEdits', '_provSaved', '_provSaving', '_provDraft' ].forEach(L.bind(function (k) {
			if (this[k])
				delete this[k][aid];
		}, this));
		if (this._provRows)
			this._provOrder = [];
	},

	// The accounts list arrives from several requests (the poll, a reload
	// after a change) that may answer in any order. Each takes a number when
	// it is sent; a change of the accounts (add, rename, remove) takes one
	// when its call settles, answered or failed. A list is put in place only
	// when it was asked for after every change settled so far and after the
	// list already in place, so an answer from before or during a removal
	// can never bring the removed account back, even before the reload that
	// follows the removal has answered.
	accountsRequest: function () {
		this._acctSeq = (this._acctSeq || 0) + 1;
		return this._acctSeq;
	},

	accountsChanging: function () {
		this._acctChanged = this.accountsRequest();
	},

	// Put the `accounts` answer of request `seq` in place, or drop it. True
	// when it was put in place.
	acceptAccounts: function (seq, res) {
		if (!res || typeof res !== 'object' || !Array.isArray(res.accounts))
			return false;
		if (seq <= (this._acctApplied || 0) || seq <= (this._acctChanged || 0))
			return false;
		this._acctApplied = seq;
		this.setAccounts(this.accountRecords(res));
		return true;
	},

	// Read the accounts again (after an add, a rename, a removal) and fetch
	// the session of each new one, then repaint what shows them.
	reloadAccounts: function () {
		var self = this;
		var seq = this.accountsRequest();
		return callAccounts().then(function (res) {
			self.acceptAccounts(seq, res);
			return Promise.all(self.accountOrder().map(function (aid) {
				var a = self.acct(aid);
				if (!a || a.session || a.held || a.available === false)
					return null;
				return callSessionState(aid).catch(function () { return null; }).then(function (st) {
					self.setSession(aid, st);
				});
			}));
		}).then(function () {
			self.renderBand();
			self.updateInstancesTable();
			self.updateStatusBand();
		});
	},

	// Keep the form's account choice with the accounts as they are now: an
	// instance bound to an account gets its options refreshed (states,
	// accounts added, held or gone), keeping its value and the keyboard; an
	// instance without one also gets its choice made when exactly one
	// account can be used, or dropped when the one picked cannot be any
	// more, and its form rebuilt when either changes, or when the first
	// usable account appears where the form had none to offer.
	syncFormAccounts: function () {
		if (!this.formNode || this._formLoading || this._building || !this.instance)
			return null;
		if (this.boundAccount()) {
			this.fillAccountSelect();
			return null;
		}
		var before = this.formAccount || '';
		if (before && !this.accountUsable(before))
			this.formAccount = '';
		if (!this.formAccount)
			this.formAccount = this.defaultFormAccount();
		var offer = this.creatableAccounts().length > 0;
		if (this.formAccount === before && offer === !!this.accountSel) {
			this.fillAccountSelect();
			return null;
		}
		var dirty = this._dirty;
		this.formTicket();
		var loading = this.ensureLocations();
		this.showFormLoading();
		return loading.then(L.bind(function (current) {
			if (!current)
				return;
			dom.content(this.formNode, nodes(this.buildFormSections()));
			this._dirty = dirty;
		}, this));
	},

	// ── the form's account and its provider ──────────────────────────────

	// The account the form is about: the one picked in the form for an
	// instance that has none yet, else the selected instance's.
	accountId: function () {
		if (this.formAccount)
			return this.formAccount;
		var a = uci.get('burrow', this.instance, 'account');
		if (a)
			return a;
		return ((this.status || {}).account) || '';
	},

	// The selected instance's saved account, when it is one the page knows.
	// An instance without one (or whose account is gone) picks one in its
	// form and saves it; one with an account moves to another through
	// set_instance_account.
	boundAccount: function () {
		var a = uci.get('burrow', this.instance, 'account') || '';
		return this.acct(a) ? a : '';
	},

	// The provider of the form's account.
	providerId: function () {
		return this.accountProvider(this.accountId());
	},

	// The form's account choice for the selected instance when the form is
	// built from uci: none for an instance bound to an account, and for one
	// that is not, the only account it can use when there is exactly one. A
	// select with a single option has nothing to change, so the choice it
	// shows has to be the form's state from the start, or an accountless
	// instance could never be configured.
	defaultFormAccount: function () {
		if (this.boundAccount())
			return '';
		var ids = this.creatableAccounts();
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

	// Whether a server of provider `id` (the form's by default) stands for
	// its whole location, a pool the service balances behind one address
	// (capability `pooled`): the page then counts locations, not servers.
	pooled: function (id) {
		return this.caps(id).pooled === true;
	},

	// Whether the tunnel of provider `id` (the form's by default) is a
	// process on a TUN of its own rather than a WireGuard interface. The
	// provider's capability says so, never a status field: an instance
	// that is down, or not set up yet, reads the same. A provider the page
	// has no capabilities of (its package removed, or not loadable) cannot
	// say: then the kind instance `inst` (the form's by default; null for
	// none) was stored with decides, so such an instance is never taken
	// for a WireGuard one and saved as one.
	processTunnel: function (id, inst) {
		if (this.providerLoaded(id)) {
			var t = this.caps(id).tunnel;
			return !!(t && typeof t === 'object' && t.kind === 'process');
		}
		var name = (inst === undefined) ? this.instance : inst;
		return !!name && uci.get('burrow', name, 'tunnel') === 'process';
	},

	// Whether provider `id` (the form's by default) is loaded, with its
	// capabilities.
	providerLoaded: function (id) {
		var p = this.prov(id);
		return !!(p && !p.unavailable && p.caps);
	},

	// A process instance in the form whose provider is not loaded: its
	// routing and resolver are shown as stored and left as they are.
	processProviderGone: function () {
		return this.processTunnel() && !this.providerLoaded();
	},

	// The same for instance `inst`, through the provider of its account.
	instanceProcess: function (inst) {
		var aid = uci.get('burrow', inst, 'account') || '';
		return this.processTunnel(aid ? (this.accountProvider(aid) || '') : '', inst);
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

	// What can carry the tunnel to the server besides plain UDP
	// (capabilities.transports), none for most providers, and none for a
	// process tunnel: that is the provider's own program.
	transports: function () {
		var t = this.processTunnel() ? null : this.caps().transports;
		return Array.isArray(t) ? t : [];
	},

	transportInfo: function (id) {
		return this.transports().filter(function (t) { return t.id === id; })[0] || null;
	},

	// The label provider `pid` (the form's by default) gives transport `id`,
	// falling back to the id as a hop mode does.
	transportLabel: function (id, pid) {
		if (id === 'udp')
			return 'UDP';
		var pl = this.plugin(pid);
		var t = pl && pl.transports && pl.transports[id];
		return (t && t.label) || id;
	},

	// Why the transport chosen in the form cannot be saved, or null: the
	// provider does not offer it, or not in the chosen hop mode. The plugin
	// may say the latter in its own words (`limit`).
	transportProblem: function () {
		var id = this.transportSel ? this.transportSel.value : 'udp';
		if (id === 'udp')
			return null;
		var t = this.transportInfo(id);
		if (!t)
			return _('%s does not offer the transport %s: choose another one.')
				.format(this.providerLabel(this.providerId()), this.transportLabel(id));
		var hop = this.hopMode();
		if (!Array.isArray(t.hop_modes) || t.hop_modes.indexOf(hop) >= 0)
			return null;
		var pl = this.plugin();
		return (pl && pl.transports && pl.transports[id] && pl.transports[id].limit) ||
			_('%s does not work with the %s hop mode: choose UDP, or another hop mode.')
				.format(this.transportLabel(id), this.hopLabel(hop));
	},

	// The hop mode is the user's first choice and every mode stays pickable:
	// the transport gives way. One that does not carry the mode is greyed in
	// the list; the chosen one stays chosen, says why at the field and stops
	// a save until either of the two is changed.
	updateTransport: function () {
		if (!this.transportSel)
			return;
		var hop = this.hopMode();
		var chosen = this.transportSel.value;
		this.transportOptions.forEach(L.bind(function (o) {
			var t = this.transportInfo(o.value);
			o.node.disabled = o.value !== chosen && !!t && Array.isArray(t.hop_modes) && t.hop_modes.indexOf(hop) < 0;
		}, this));
		var why = this.transportProblem();
		dom.content(this.transportWhy, nodes(why || ''));
		this.transportWhy.classList.toggle('hidden', !why);
	},

	// The Transport row, or null: for a provider that declares transports,
	// and for a stored one that could not be taken away otherwise.
	buildTransport: function () {
		var stored = uci.get('burrow', this.instance, 'transport') || 'udp';
		if (!this.transports().length && stored === 'udp')
			return null;
		var ids = [ 'udp' ].concat(this.transports().map(function (t) { return t.id; }));
		if (ids.indexOf(stored) < 0)
			ids.push(stored);
		this.transportOptions = ids.map(L.bind(function (id) {
			return { value: id, node: E('option', { value: id }, nodes(this.transportLabel(id))) };
		}, this));
		this.transportSel = E('select', { class: 'cbi-input-select', id: 'bw-transport', 'data-bw-focus': 'transport',
			change: L.bind(function () {
				this.updateTransport();
				this.markDirty();
			}, this) }, nodes(this.transportOptions.map(function (o) { return o.node; })));
		this.transportSel.value = stored;
		this.transportWhy = E('div', { class: 'bw-err bw-transport-why hidden' });
		return this.row(_('Transport'), [ this.transportSel, this.transportWhy ],
			_('For networks that block WireGuard: slower than UDP, and it needs the package burrow-relay.'), 'bw-transport');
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

	// How long ago a process tunnel last passed a check through it; null
	// for an age that is not one.
	fmtChecked: function (sec) {
		if (typeof sec !== 'number' || !isFinite(sec) || sec < 0)
			return null;
		if (sec < 90)
			return _('%d s ago').format(sec);
		return _('%d min ago').format(Math.floor(sec / 60));
	},

	// A count the core may not have been able to read (null), as words.
	fmtCount: function (n) {
		return (typeof n === 'number' && isFinite(n)) ? String(n) : _('unknown');
	},

	// The engine of a process instance, in one line: since when it runs,
	// how often it was restarted and what its guards dropped; or that it
	// does not run, with the reason when no note of the card gives it; or
	// that its state is not known. The drop counter is the router's, so
	// an instance switched off (`off`) is given none.
	engineFact: function (en, withReason, off) {
		var blocked = _('blocked packets: %s').format(this.fmtCount(en.blocked_packets));
		var drops = (!off && typeof en.blocked_packets === 'number' && en.blocked_packets > 0) ? [ blocked ] : [];
		if (en.running !== true && en.running !== false)
			return [ _('unknown') ].concat(drops).join(' · ');
		if (en.running !== true)
			return [ (withReason && typeof en.reason === 'string' && en.reason)
				? _('not running: %s').format(en.reason) : _('not running') ]
				.concat(drops).join(' · ');
		var since = (typeof en.since === 'number' && en.since > 0) ? fmtStamp(en.since) : null;
		return [ since ? _('running since %s').format(since) : _('running'),
			_('restarted %s×').format(this.fmtCount(en.restarts || 0)), blocked ].join(' · ');
	},

	// The protection of a process instance, in a word: only what the core
	// confirms reads as confirmed.
	// Where the core holds the networks blocked with their guards
	// confirmed, that is what is said: "confirmed" beside a tunnel that is
	// down would read as all is well.
	protectionFact: function (st) {
		var prot = (st.protection && typeof st.protection === 'object') ? st.protection : {};
		if (this.protectionUnreadable(st) || typeof prot.confirmed !== 'boolean')
			return _('unknown');
		if (prot.confirmed && this.processBlocked(st))
			return _('its networks are blocked');
		return prot.confirmed ? _('confirmed') : _('not confirmed');
	},

	// The core's reason a process instance's engine does not run, or ''.
	engineStop: function (st) {
		var en = (st.engine && typeof st.engine === 'object') ? st.engine : {};
		return (en.running !== true && typeof en.reason === 'string') ? en.reason : '';
	},

	// Whether the core could not read what is published for the instance,
	// so its protection is unknown.
	protectionUnreadable: function (st) {
		return /^the publication's state cannot be read/.test(this.engineStop(st));
	},

	// Whether the core holds the networks of a process instance blocked:
	// its guards are published and activated while the engine is down (the
	// reasons that come after the activation), or published while their
	// activation is retried. Never for an instance switched off, a draft,
	// one with nothing claimed or a state that cannot be read.
	processBlocked: function (st) {
		var en = (st.engine && typeof st.engine === 'object') ? st.engine : {};
		var prot = (st.protection && typeof st.protection === 'object') ? st.protection : {};
		if (st.enabled !== true || en.running !== false)
			return false;
		return prot.confirmed === true || /^protection_not_activated\b/.test(this.engineStop(st));
	},

	// The sentence that names what the kill switch blocks: the networks the
	// core claims for instance `name` (its steered networks, whatever its
	// stored all-LAN option says, less those the core refused it in `st`).
	killSwitchLine: function (name, st) {
		var v = name ? uci.get('burrow', name, 'source_network') : null;
		var refused = this.refusedClaims(st || {});
		var list = (Array.isArray(v) ? v : (v ? [ v ] : [])).filter(function (n) { return refused[n] == null; });
		var nets = !list.length ? null : (list.length === 1) ? list[0]
			: _('%s and %s').format(list.slice(0, -1).join(', '), list[list.length - 1]);
		return nets ? _('The kill switch is blocking %s.').format(nets) : _('The kill switch is blocking its networks.');
	},

	// What settles a stored profile the core refuses for `why`, its first
	// problem: the control that holds it, or a plain Save, which writes the
	// one shape the tunnel runs in.
	profileRemedy: function (why) {
		if (/source network/.test(why))
			return _('Choose Steered networks under Traffic routing and save.');
		if (/^routes or rules of your own|^nohostroute/.test(why))
			return _('Remove them from its interface in the router\'s network settings, then save.');
		if (/^(routing table|a routing table)\b/.test(why))
			return _('Correct them under Advanced settings and save.');
		return _('Save the settings of this instance again: they are saved in the one shape its tunnel runs in.');
	},

	// Reasons of the core for an engine that does not run, said in plain
	// words: [ the start of the core's reason, the line ]. The core's own
	// words stay with it.
	engineReasons: function () {
		return [
			// burrow.reconcile: the TUN the engine attaches to.
			[ 'not ready to attach: ', _('The tunnel\'s network device is not there yet. burrow tries again on its own; if this stays, the router\'s reason says why.') ],
			// burrow.apply: a detached apply skipped, or ended, while the
			// apply lock was held (another apply, a device being removed).
			[ 'the apply worker stopped unexpectedly', _('The apply stopped before it finished. This happens when another apply or the removal of a device runs at the same moment; try again in a moment.') ],
			// burrow.relay: the one reason a relay gives that is settled
			// outside this page. The status card says the same.
			[ RELAY_MISSING, this.relayMissingLine() ]
		];
	},

	// The line of engineReasons() for core reason `why` (found anywhere in
	// it: an apply names the server first), or null.
	engineReasonLine: function (why) {
		var hit = this.engineReasons().filter(function (r) { return String(why || '').indexOf(r[0]) >= 0; })[0];
		return hit ? hit[1] : null;
	},

	// Error `err` of an apply, in plain words where engineReasons() has a
	// line for it, the core's words after it; otherwise as it is. A Connect
	// stopped because the protection of its networks is not on yet
	// (burrow.process connect, step 5) says so, and whether the router
	// finishes connecting by itself; the core's reason follows once.
	engineReasonText: function (err) {
		var m = /^protection_not_activated: ([\s\S]*)$/.exec(String(err || ''));
		if (m) {
			var owed = m[1].indexOf('the router finishes connecting by itself') >= 0;
			var why = m[1].replace(/; its networks stay blocked[\s\S]*$/, '');
			return [ /offload/.test(why)
				? _('Its networks stay blocked while the connections the firewall offloads (flow offloading) drain.')
				: _('Its networks stay blocked: their protection is not on yet.'),
			owed ? _('burrow keeps trying by itself and finishes connecting once they are protected.')
				: _('burrow keeps trying to switch it on; connect again once it is on.'),
			_('The router\'s reason: %s').format(why) ].join(' ');
		}
		var line = this.engineReasonLine(err);
		return line ? line + ' ' + _('The router\'s reason: %s').format(err) : err;
	},

	// The instance a refused claim names as holding the network, when that
	// instance is on this page; null otherwise.
	claimHolder: function (why) {
		var m = /\bis claimed by instance (\S+)$/.exec(why || '');
		if (!m)
			return null;
		return (this.instances || []).some(function (x) { return x && x.instance === m[1]; }) ? m[1] : null;
	},

	// The networks a process instance asked for and was refused, mapped to
	// the core's reason.
	refusedClaims: function (st) {
		var out = {};
		var prot = (st && st.protection && typeof st.protection === 'object') ? st.protection : {};
		(Array.isArray(prot.missing) ? prot.missing : []).forEach(function (line) {
			var m = (typeof line === 'string') ? /^(\S+) is refused: (.*)$/.exec(line) : null;
			if (m)
				out[m[1]] = m[2];
		});
		var c = /^claim refused: (\S+) (.*)$/.exec(this.engineStop(st || {}));
		if (c && !out[c[1]])
			out[c[1]] = c[2];
		return out;
	},

	// What the card says of a process instance as the core reports it:
	// one sentence in plain words with what to do (`line`), the core's own
	// words below it (`detail`), and whether the line says the networks are
	// blocked (`blocked`); null when there is nothing to say. That the
	// networks are blocked is said only where the core holds them so.
	processNote: function (st) {
		var en = (st.engine && typeof st.engine === 'object') ? st.engine : {};
		var prot = (st.protection && typeof st.protection === 'object') ? st.protection : {};
		var missing = (Array.isArray(prot.missing) ? prot.missing : []).filter(function (x) { return typeof x === 'string'; });
		var name = st.instance || this.instance;
		var why = this.engineStop(st);
		var act = (prot.activation && typeof prot.activation === 'object') ? prot.activation : null;
		var blocked = this.killSwitchLine(name, st);
		var m;
		// A draft has nothing set up: the card says what it still needs.
		if (st.configured !== true && st.enabled === false)
			return null;
		if (st.enabled === false)
			return { line: (prot.confirmed === true)
				? _('Disabled: its networks use your internet connection directly once it has stopped.')
				: _('Disabled: its networks use your internet connection directly.'), detail: null, blocked: false };
		if (en.running === true) {
			if (prot.confirmed === true)
				return null;
			if (prot.confirmed === false)
				return { line: _('Warning: the protection of its networks is not confirmed while the tunnel runs. If the tunnel stops, their traffic may use your internet connection directly.'),
					detail: missing.join('; ') || null, blocked: false };
			return { line: _('Whether its networks are protected is unknown.'), detail: missing.join('; ') || null, blocked: false };
		}
		// An engine the core gives no state of is neither running nor
		// stopped: nothing is said to hold.
		if (en.running !== false)
			return { line: _('Whether the tunnel is running is unknown.'), detail: [ why ].concat(missing).filter(Boolean).join('; ') || null,
				blocked: false };
		if ((m = /^claim refused: (\S+) (.*)$/.exec(why))) {
			var holder = this.claimHolder(m[2]);
			return { line: holder
				? _('%s is already steered by %s, so this instance cannot take it. Untick it under Steered networks here or in %s, then connect again.').format(m[1], holder, holder)
				: _('This instance cannot take %s for the reason below. Untick it under Steered networks, or remove that reason, then connect again.').format(m[1]),
			detail: why, blocked: false };
		}
		if ((m = /^protection_not_activated(?:: (.*))?$/.exec(why))) {
			var next = act && act.next_attempt;
			var valid = typeof next === 'number' && isFinite(next) && next > 0;
			return { line: [ _('Could not switch protection on safely.'), blocked,
				valid ? _('Next automatic attempt at %s.').format(fmtTime(next)) : _('The router tries again by itself.') ].join(' '),
			detail: m[1] || (act && act.reason) || null, blocked: true };
		}
		if (this.protectionUnreadable(st))
			return { line: _('The state of its protection cannot be read, so whether its networks are blocked is unknown.'),
				detail: why, blocked: false };
		if (why === 'no network is claimed')
			return this.instanceNetworks(name)
				? { line: _('None of its networks is protected: no network is claimed by this instance.'), detail: null, blocked: false }
				: null;
		var held = this.processBlocked(st);
		// A refused profile is said with what settles it, whether or not
		// its networks are held blocked meanwhile.
		if ((m = /^profile invalid: (.*)$/.exec(why)))
			return { line: [ _('The router refuses the settings of this instance.') ].concat(held ? [ blocked ] : [])
				.concat([ this.profileRemedy(m[1]) ]).join(' '),
			detail: held ? m[1] : [ m[1] ].concat(missing).join('; '), blocked: held };
		var plain = this.engineReasonLine(why);
		if (plain)
			return { line: [ plain ].concat(held ? [ blocked ] : []).join(' '),
				detail: [ why ].concat(missing).join('; '), blocked: held };
		if (!held)
			return why ? { line: _('The tunnel is not running.'), detail: [ why ].concat(missing).join('; '), blocked: false } : null;
		if ((m = /^uplink unsupported: (.*)$/.exec(why)))
			return { line: [ _('The tunnel cannot run over this internet connection.'), blocked,
				_('Reach the server over another uplink, or disable the instance to give its networks back.') ].join(' '),
			detail: m[1], blocked: true };
		if (why)
			return { line: [ _('The tunnel is not running.'), blocked ].join(' '), detail: why, blocked: true };
		return null;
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

	// Instances of different accounts live side by side: every instance has
	// its own key, interface and schedule, and an account is shared by all
	// of its instances.
	// The instances list's cell for where an instance runs: its gateway's
	// id, or for a pooled provider the city (the id as a tooltip).
	gatewayCell: function (st) {
		var loc = st.location || {};
		if (!this.pooled(st.provider) || !loc.country)
			return E('span', {}, nodes(st.gateway));
		var names = this.locationNames(loc.country, loc.city);
		return E('span', { title: st.gateway }, nodes(names[1] || names[0]));
	},

	updateInstancesTable: function () {
		if (!this.instancesNode)
			return;
		var rows = [];
		var several = this.accountOrder().length > 1;

		(this.instances || []).forEach(L.bind(function (st) {
			var info = this.stateInfo(this.dispState(st));
			var selected = (st.instance === this.instance);
			var r = st.rotation || {};
			var next = '';
			var rotOn = this.rotationInForce(st);
			if (rotOn && r.next_run)
				next = _('next rotation %s').format(fmtTime(r.next_run));
			else if (rotOn)
				next = _('rotation on schedule');
			var aid = st.account || uci.get('burrow', st.instance, 'account') || '';
			var alabel = this.acct(aid) ? this.accountLabel(aid) : (st.account_label || '');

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
					(several || !alabel) ? E('span', { class: 'bw-inst-dim bw-inst-prov' },
						nodes(alabel || _('no account'))) : '',
					st.gateway ? this.gatewayCell(st) : '',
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
					E('button', {
						class: 'cbi-button cbi-button-remove',
						'data-bw-focus': 'del:' + st.instance,
						title: _('Deletes the instance, its tunnel and its settings'),
						click: L.bind(this.showDeleteInstanceModal, this, st.instance)
					}, nodes(_('Delete')))
				]))
			])));
		}, this));

		// The status poll rebuilds the table every few seconds: a control
		// that had the keyboard gets it back.
		this.repaintKeepingFocus(this.instancesNode, L.bind(function () {
			dom.content(this.instancesNode, nodes(E('fieldset', { class: 'cbi-section' }, nodes([
				E('legend', {}, nodes(_('VPN instances'))),
				E('div', { class: 'cbi-section-node' }, nodes([
					E('div', {}, nodes(rows.length ? rows : [ E('p', { class: 'bw-inst-none' },
						nodes(_('No VPN instance yet. Add instance creates one: it runs its own tunnel on one of your accounts.'))) ])),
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
		this.formAccount = this.defaultFormAccount();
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
	// The tree is an account's: a provider's list as that account's plan
	// sees it, or the account's own list. Three paths ask rpcd for it and
	// put it on the page: ensureLocations() (switching instance or account,
	// discard, delete), afterLogin() and handleRefreshLocations(). They share
	// one ordering: every request takes a number when it is sent, and an
	// answer is put in place only when no later request's answer is already
	// there and the form is still on that account. An older answer never
	// overwrites a newer tree, whichever path either came from.

	locRequest: function (aid) {
		this._locSeq = (this._locSeq || 0) + 1;
		return { seq: this._locSeq, aid: aid };
	},

	// Put an answer in place, or refuse it. True when it was put in place.
	locAccept: function (ticket, loc) {
		if (ticket.seq <= (this._locAccepted || 0))
			return false;
		if (ticket.aid !== this.accountId())
			return false;
		this._locAccepted = ticket.seq;
		this.locations = loc || {};
		this.locationsFor = ticket.aid;
		this.keepTree(ticket.aid, this.locations);
		return true;
	},

	// Load the server tree of the form's account when the one on hand is
	// another account's. Resolves to whether the caller is still the latest
	// to ask for this form and the form's account's tree is in place: an
	// answer that arrives after the user has moved on (to another instance,
	// account or form) is dropped, together with the rebuild the caller
	// would make from it. A newer tree of the same account that another
	// path put in place meanwhile is just as good.
	ensureLocations: function () {
		var aid = this.accountId();
		var inst = this.instance;
		var req = this._locReq = (this._locReq || 0) + 1;
		var current = L.bind(function () {
			return req === this._locReq && inst === this.instance && aid === this.accountId();
		}, this);
		if (!aid || !this.acct(aid) || aid === this.locationsFor)
			return Promise.resolve().then(current);
		var ticket = this.locRequest(aid);
		return callLocations(aid).catch(function () { return { available: false }; })
			.then(L.bind(function (loc) {
				if (!current())
					return false;
				// Only an answer taken as the form's list decides: one that a
				// newer list overtook says nothing about the account now.
				var taken = this.locAccept(ticket, loc);
				if (taken && loc && loc.available === false && loc.state === 'missing')
					this.fetchMissingList(aid);
				return this.locationsFor === aid;
			}, this));
	},

	// An account whose provider has no server list on the router yet (a
	// provider just installed, an account just added or moved to): the list
	// is fetched the way Update server list fetches it, once per account and
	// page, and the form says it is loading meanwhile. handleRefreshLocations
	// fills the picker when the list arrives and says a failure in words. A
	// provider that lists servers only for a signed-in account waits for the
	// sign-in, which fetches the list itself.
	fetchMissingList: function (aid) {
		this._listFetches = this._listFetches || {};
		if (Object.prototype.hasOwnProperty.call(this._listFetches, aid) || !this.accountUsable(aid))
			return this._listFetches[aid] || Promise.resolve();
		var a = this.acct(aid);
		if (this.caps(a.provider).servers_need_login === true && !(a.session && a.session.logged_in === true))
			return Promise.resolve();
		var self = this;
		var done = function () {
			self._listLoading = self._listLoading || {};
			delete self._listLoading[aid];
			if (aid === self.accountId() && self.poolChips)
				self.rebuildPoolWidget();
		};
		this._listLoading = this._listLoading || {};
		this._listLoading[aid] = true;
		if (aid === this.accountId() && this.poolChips)
			this.rebuildPoolWidget();
		this._listFetches[aid] = Promise.resolve(this.handleRefreshLocations(aid)).then(done, function (e) {
			done();
			self.notice(_('The server list could not be updated: %s').format((e && e.message) || e), 'warning');
		});
		return this._listFetches[aid];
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

	// The installed providers an account can be added for: loaded, with a
	// plugin, by name.
	creatableProviders: function () {
		var self = this;
		return this.providerOrder().filter(function (id) { return self.usable(id); }).sort(function (a, b) {
			return String(self.providerLabel(a)).localeCompare(String(self.providerLabel(b))) || (a < b ? -1 : 1);
		});
	},

	// The accounts an instance can use, in the Providers tab's order: the
	// ones in use first.
	creatableAccounts: function () {
		return this.accountRanked(this.accountOrder().filter(L.bind(function (id) {
			return this.accountUsable(id);
		}, this)));
	},

	// The text of one option of an account choice. It says the account's
	// state, so with many added the one that is ready reads as such before
	// it is picked ("Work (Proton VPN), not signed in").
	accountOptionText: function (aid) {
		var s = this.accountStatus(aid);
		return _('%s, %s').format(this.accountTitle(aid), s.brief || s.short);
	},

	// Whether the account's provider limits its devices (capabilities
	// device_limit).
	accountLimited: function (aid) {
		var lim = this.caps(this.accountProvider(aid)).device_limit;
		return typeof lim === 'number' && lim > 0;
	},

	// The account's devices as the provider counts them now, asked fresh:
	// { used, max }, or null when it cannot say (signed out, offline) or
	// limits nothing. As the core reads them (burrow.account devices_now): a
	// maximum of 0 is none of the provider's own (max null, nothing shown),
	// one not given, or not a positive whole number, is the declared limit.
	askDevices: function (aid) {
		if (!aid || !this.accountLimited(aid))
			return Promise.resolve(null);
		var limit = this.caps(this.accountProvider(aid)).device_limit;
		return Promise.resolve(callAccount(aid)).then(function (res) {
			var a = (res && typeof res === 'object' && res.ok && res.account) || null;
			if (!a || typeof a.devices_used !== 'number' || a.devices_used % 1 !== 0 || a.devices_used < 0)
				return null;
			var max = a.devices_max;
			return { used: a.devices_used, max: (max === 0) ? null
				: ((typeof max === 'number' && max % 1 === 0 && max > 0) ? max : limit) };
		}).catch(function () { return null; });
	},

	devicesText: function (d) {
		return (d && d.max != null) ? _('%d of %d devices in use').format(d.used, d.max) : '';
	},

	// The way to free a device: the account's row on the Providers tab,
	// where its devices are listed.
	devicesLead: function (aid) {
		return E('button', { type: 'button', class: 'cbi-button', 'data-bw-focus': 'devices-lead',
			click: L.bind(function (ev) {
				if (ev && ev.preventDefault)
					ev.preventDefault();
				ui.hideModal();
				return this.openAccount(aid);
			}, this) }, nodes(_('Devices of %s').format(this.accountTitle(aid))));
	},

	// The account choice. `keep`: an account to show even though it cannot
	// be picked (the one an instance has, while it is unavailable).
	accountSelect: function (selected, attrs, keep) {
		var sel = E('select', Object.assign({ class: 'cbi-input-select' }, attrs || {}));
		this.fillAccountSelect(sel, selected, keep);
		return sel;
	},

	// (Re)fill an account choice, keeping its value. Without arguments: the
	// form's, after the accounts changed.
	fillAccountSelect: function (sel, selected, keep) {
		if (!sel) {
			sel = this.accountSel;
			if (!sel)
				return;
			selected = sel.value;
			keep = this.boundAccount();
		}
		var ids = this.creatableAccounts();
		var bound = (keep && this.acct(keep)) ? keep : '';
		var extra = (bound && ids.indexOf(bound) < 0) ? bound : '';
		// An instance bound to an account always shows that account; only a
		// choice not made yet starts from "Choose an account".
		var want = [];
		if (!bound && ids.length !== 1)
			want.push([ '', _('Choose an account') ]);
		(extra ? [ extra ] : []).concat(ids).forEach(L.bind(function (id) {
			want.push([ id, this.accountOptionText(id) ]);
		}, this));
		var all = (extra ? [ extra ] : []).concat(ids);
		var value = (all.indexOf(selected) >= 0) ? selected : (bound || (ids.length === 1 ? ids[0] : ''));
		// The poll refills the choice; options that say the same are left
		// alone, so an open list is not closed under the user's pointer.
		var sig = JSON.stringify(want);
		if (sel._bwOptions === sig && sel.value === value)
			return;
		sel._bwOptions = sig;
		dom.content(sel, nodes(want.map(function (o) {
			return E('option', { value: o[0] }, nodes(o[1]));
		})));
		sel.value = value;
	},

	// The line that stands for an account choice when there is none to make:
	// no account has been added, with the way to add one.
	noAccountNote: function () {
		var none = !this.creatableProviders().length;
		return E('div', { class: 'cbi-value-description bw-no-account' }, nodes([
			E('span', {}, nodes(none
				? _('No provider package is installed. Install one (burrow-<provider>) to connect to a VPN service.')
				: _('Add a provider account first.'))),
			none ? '' : ' ',
			none ? '' : E('button', { type: 'button', class: 'cbi-button cbi-button-add', 'data-bw-focus': 'no-account-add',
				click: L.bind(function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					ui.hideModal();
					this.showTab('providers', true);
					return this.showAddAccountModal();
				}, this) }, nodes(_('Add account')))
		]));
	},

	showAddInstanceModal: function () {
		var input = E('input', { type: 'text', class: 'cbi-input-text', id: 'bw-add-inst-name',
			placeholder: _('e.g. media') });
		var none = !this.creatableAccounts().length;
		var account = none ? null : this.accountSelect(this.accountUsable(this.accountId()) ? this.accountId() : '',
			{ id: 'bw-add-inst-account', 'data-bw-focus': 'add-account' });
		var err = E('div', { class: 'cbi-value-description bw-err' });
		// How many of the chosen account's devices are in use, asked of the
		// provider each time an account is picked; an answer for an account
		// no longer chosen is dropped.
		var devs = E('div', { class: 'cbi-value-description bw-add-devices' });
		var showDevices = L.bind(function () {
			var aid = account ? account.value : '';
			dom.content(devs, nodes(''));
			return this.askDevices(aid).then(L.bind(function (d) {
				if (account && account.value === aid)
					dom.content(devs, nodes(this.devicesText(d)));
			}, this));
		}, this);
		if (account)
			account.addEventListener('change', showDevices);
		this._addDevices = showDevices();
		ui.showModal(_('Add VPN instance'), [
			E('p', {}, nodes(_('A new instance runs its own tunnel, with its own locations and schedule. Instances of one account share its sign-in.'))),
			E('div', { class: 'bw-field' }, nodes([ E('label', { for: 'bw-add-inst-name' }, nodes(_('Name'))), input ])),
			E('div', { class: 'bw-field' }, nodes([ E('label', account ? { for: 'bw-add-inst-account' } : {}, nodes(_('Account'))),
				account || this.noAccountNote() ])),
			devs,
			err,
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				E('button', { class: 'cbi-button cbi-button-action', disabled: none || null,
					click: L.bind(this.addInstance, this, input, err, account) }, nodes(_('Add')))
			]))
		]);
	},

	addInstance: function (input, err, accountSel) {
		var name = (input.value || '').trim();
		var aid = accountSel ? (accountSel.value || '') : '';
		// The backend prefixes the interface with 'pv_', which netifd caps.
		if (!/^[A-Za-z0-9_]{1,12}$/.test(name)) {
			dom.content(err, nodes(_('Use 1 to 12 letters, digits or underscores.')));
			return;
		}
		if (!aid) {
			dom.content(err, nodes(_('Choose the account this instance uses.')));
			return;
		}
		return callCreateInstance(name, aid).then(L.bind(function (res) {
			if (typeof res === 'number' || !res || typeof res !== 'object') {
				dom.content(err, nodes(typeof res === 'number'
					? _('the router refused the call (status %d)').format(res) : _('no response')));
				return;
			}
			if (res.error) {
				// A full account: the numbers, and the way to its devices.
				dom.content(err, nodes(res.code === 'device_limit'
					? [ String(res.error), ' ', this.devicesLead(aid) ] : res.error));
				return;
			}
			ui.hideModal();
			uci.unload('burrow');
			return uci.load('burrow').then(L.bind(function () {
				return this.refreshStatus();
			}, this)).then(L.bind(function () {
				return this.selectInstance(name);
			}, this)).then(L.bind(function () {
				// An account that needs the user before the instance can
				// connect: what its row offers is offered right here.
				if (this.accountStatus(aid).attention)
					return this.offerSignIn(name, aid);
				this.notice(_('Instance "%s" created. Pick its locations, then save.')
					.format(name), 'info', 6000);
			}, this));
		}, this)).catch(L.bind(function (e) {
			dom.content(err, nodes('' + e));
		}, this));
	},

	// After an instance was added on an account that needs the user: the
	// first action of the account's row, exactly as the row offers it. A
	// pending second factor resumes at the code; a session the provider
	// keeps gets the plugin's own action for it; a plain sign-out, Sign in.
	offerSignIn: function (name, aid) {
		var s = this.accountStatus(aid);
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
				.format(this.accountLabel(aid), s.short))),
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
		var extra = this.dialogExtra('delete', name);
		// A plugin that says what happens at its provider replaces the
		// clause about the key registration; every other provider keeps it.
		var lines = [ E('p', {}, nodes((extra && extra.atProvider)
			? _('The tunnel is taken down, and its interface, firewall objects and settings are removed. Networks routed through it fall back to your other routes.') + ' ' + extra.atProvider
			: _('The tunnel is taken down, its key registration is removed at the provider, and its interface, firewall objects and settings are removed. Networks routed through it fall back to your other routes.'))) ];
		// What stops right now, when the tunnel is up: said by name.
		var st = this.statusOf(name) || {};
		var nets = this.instanceNetworks(name);
		if (st.enabled !== false && this.dispState(st) !== 'disabled' && nets)
			lines.push(E('p', {}, nodes(this.instanceNetworkCount(name) > 1
				? _('%s go back to your internet connection without the VPN.').format(nets)
				: _('%s goes back to your internet connection without the VPN.').format(nets))));
		if (extra)
			lines = lines.concat(extra.nodes);
		var go = E('button', { class: 'cbi-button cbi-button-negative',
			click: L.bind(this.deleteInstance, this, name, extra) },
			nodes(_('Delete')));
		if (extra)
			extra.confirms(go, _('Delete'));
		ui.showModal(_('Delete instance "%s"?').format(name), lines.concat([
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				go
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
		var aid = this.accountId();
		this.formHead = E('h3', { class: 'bw-form-head', tabindex: '-1', 'data-bw-focus': 'form-head' }, nodes(this.acct(aid)
			? _('Settings of %s (%s)').format(this.instance, this.accountTitle(aid))
			: _('Settings of %s').format(this.instance)));
		return this.formHead;
	},

	// Focus the heading, once the form shown is the one for `name`.
	focusFormHeading: function (name) {
		if (this.instance !== name || !this.formHead || !this.formHead.focus)
			return;
		try { this.formHead.focus(); } catch (e) {}
	},

	// `extra`: what the question's plugin line asked for (dialogExtra), run
	// once the core has deleted the instance.
	deleteInstance: function (name, extra) {
		ui.hideModal();
		// The form the user is on when the delete starts. A delete takes a
		// while (the tunnel goes down, the registration is removed), and the
		// user may select another instance or edit meanwhile: then the answer
		// updates the instance list and the status, and leaves that form alone.
		var still = this.formTicket();
		// The rows as they are now: the selection moves to the row that takes
		// the deleted one's place, or to the one before it when it was the
		// last.
		var before = (this.instances || []).map(function (x) { return x.instance; });
		var at = before.indexOf(name);
		// Its account loses the instance's device: asked again once it is gone.
		var aid = uci.get('burrow', name, 'account') || '';
		var deleted = false;
		var confirmed = false;
		var n = this.notice(_('Deleting instance "%s"…').format(name), 'info');
		return callDeleteInstance(name).then(L.bind(function (res) {
			this.dismiss(n);
			// rpc.declare() answers a refused ubus call with its status
			// number: that is a failure, never a delete.
			if (typeof res === 'number') {
				this.notice(_('Delete failed: %s').format(_('the router refused the call (status %d)').format(res)), 'error');
				return;
			}
			if (res && res.error) {
				this.notice(_('Delete failed: %s').format(res.error), 'error');
				return;
			}
			deleted = true;
			// What a plugin asked to do after the delete runs only on the
			// core's own word that it was done.
			confirmed = !!res && res.ok === true;
			this.notice(_('Instance "%s" deleted.').format(name), 'info', 6000);
			uci.unload('burrow');
			return uci.load('burrow').then(L.bind(function () {
				// The user moved on meanwhile: the list and the status follow,
				// the form they are on is left alone.
				if (!still())
					return this.refreshStatus();
				// The form is rebuilt when its instance went away, and
				// otherwise only when it holds no edits: the steered-network
				// locks it shows may have changed, but an unrelated delete must
				// not throw away unsaved changes.
				var gone = (this.instance === name) || uci.get('burrow', this.instance, '.type') !== 'instance';
				if (!gone && this._dirty)
					return this.refreshStatus();
				// Settled here, before the status poll's account sync runs: on
				// a form whose section is gone it would rebuild that form.
				if (gone) {
					var left = before.filter(function (x) {
						return x !== name && uci.get('burrow', x, '.type') === 'instance';
					});
					var i = Math.min(Math.max(at, 0), left.length - 1);
					this.instance = (i >= 0) ? left[i] : null;
				}
				this._dirty = false;
				if (this.saveBtn) this.saveBtn.disabled = true;
				if (this.discardBtn) this.discardBtn.disabled = true;
				this.formAccount = this.defaultFormAccount();
				this.status = this.statusOf(this.instance) || {};
				this.forgetExternalIp();
				this.updateInstancesTable();
				this.updateStatusBand();
				still = this.formTicket();
				// The form on screen is the deleted instance's, or one about to
				// be rebuilt: it goes now, before anything is awaited, and a
				// Save is refused until the new one is built (saveProblem). An
				// edit to the old widgets would otherwise be saved into the
				// instance now selected.
				if (this.instance) {
					this.showFormLoading();
				} else {
					this._formLoading = false;
					dom.content(this.formNode, nodes(this.buildFormSections()));
				}
				return this.refreshStatus().catch(function () { return null; }).then(L.bind(function () {
					return (still() && this.instance) ? this.ensureLocations() : false;
				}, this)).then(L.bind(function (current) {
					if (!current || !still())
						return;
					// The form of the instance now selected is rebuilt.
					dom.content(this.formNode, nodes(this.buildFormSections()));
				}, this));
			}, this));
		}, this)).then(L.bind(function () {
			if (deleted)
				return this.registrationChanged([ aid ]).then(function () {
					return (confirmed && extra && typeof extra.after === 'function') ? extra.after() : null;
				});
		}, this)).catch(L.bind(function (e) {
			this.dismiss(n);
			this.notice(_('Delete failed: %s').format(e), 'error');
		}, this));
	},

	// What the plugin of the account an instance leaves (deleted, or moved
	// to another account) adds to the question: a line, a box the user may
	// tick, and what to do once the core's change went through. Read when the
	// question is drawn, before anything is asked: the account and the
	// registration are the ones on this page then, and the work is bound to
	// that account whatever the instance's section says afterwards. Null for
	// a plugin without the hook, which sees the question as it always was.
	dialogExtra: function (kind, inst) {
		var out = null, aid = '', api = null, info = null;
		try {
			aid = uci.get('burrow', inst, 'account') || '';
			var pl = this.accountUsable(aid) ? this.accountPlugin(aid) : null;
			if (!pl || typeof pl.instanceDialog !== 'function')
				return null;
			var reg = (this.statusOf(inst) || {}).registration;
			info = { instance: inst,
				registration: (reg && typeof reg === 'object') ? JSON.parse(JSON.stringify(reg)) : null };
			api = this.accountApi(aid);
			out = pl.instanceDialog(kind, api, info);
		} catch (e) {
			out = null;
		}
		if (!out || typeof out !== 'object')
			return null;
		var parts = [];
		if (typeof out.text === 'string' && out.text)
			parts.push(E('p', { class: 'bw-dialog-note' }, nodes(out.text)));
		var box = null, note = null, confirm = null;
		var said = function (v) { return (typeof v === 'string' && v) ? v : null; };
		// The line under the box and the confirm button's label follow it:
		// `on` / `off` say what happens with it ticked or not, `confirm` names
		// the button while it is ticked.
		var paint = function () {
			if (!box)
				return;
			if (note)
				dom.content(note, nodes(said(box.checked ? out.box.on : out.box.off) || ''));
			if (confirm)
				dom.content(confirm.btn, nodes((box.checked && said(out.box.confirm)) || confirm.label));
		};
		if (out.box && typeof out.box.label === 'string' && out.box.label) {
			box = E('input', { type: 'checkbox', id: 'bw-dialog-extra-box', 'data-bw-focus': 'dialog-extra' });
			box.checked = out.box.checked === true;
			box.addEventListener('change', paint);
			parts.push(E('p', { class: 'bw-dialog-extra' }, nodes([
				box, ' ', E('label', { for: 'bw-dialog-extra-box' }, nodes(out.box.label)) ])));
			if (said(out.box.on) || said(out.box.off)) {
				note = E('p', { class: 'bw-dialog-extra-note' });
				parts.push(note);
			}
			paint();
		}
		var ran = false;
		return {
			nodes: parts,
			// What replaces the core's words about the provider, or null.
			atProvider: said(out.atProvider),
			// The question's confirm button, named after the box.
			confirms: function (btn, label) {
				confirm = { btn: btn, label: label };
				paint();
			},
			// Once: a question answered twice runs its work once.
			after: function () {
				if (ran || typeof out.done !== 'function')
					return Promise.resolve();
				ran = true;
				return Promise.resolve().then(function () {
					return out.done(box ? box.checked === true : false);
				}).catch(function () {});
			}
		};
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
	v6FilterOn: function (s) {
		return !!(s || this)._poolV6Only && this.perServerV6() && this.modeIpv6();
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
		this.updateTransport();
		// The exit's settings carry over: a one-hop mode's server becomes the
		// exit of a multi-hop one and back. A location the new mode does not
		// offer stays in the set, marked (pkRebuildRows), and a pinned server
		// it does not carry shows as missing and stops a save while its mode
		// is on (saveProblem); neither is dropped behind the user's back.
		this.rebuildPoolWidget();
		this.refreshServerList();
		this.updateGroups();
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

	// The locations of country row `c` of filteredCountries() for a pooled
	// provider: its cities in the hop mode, or its servers when the tree
	// carries no cities for it (each of them is a location).
	poolCities: function (c) {
		return (c.cities && c.cities.length) ? c.cities.length : (c.gateway_count || 0);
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
	fetchServerPages: function (aid, codes, hop, stale) {
		return callServers(aid, codes, hop).then(L.bind(function (res) {
			if (stale())
				return null;
			if (res && typeof res === 'object' && res.paged && res.error)
				return this.walkServerPages(aid, codes, hop, stale);
			return this.serverList(res);
		}, this));
	},

	// Follow `next` from offset 0 to the last page. A page from another cache
	// (its `generation` differs: a refresh was published mid-walk) restarts
	// the walk rather than splicing two lists. Anything that leaves the list
	// unproven complete rejects: a partial list must never be mistaken for
	// the whole one, because the pin check would then drop a valid pin.
	walkServerPages: function (aid, codes, hop, stale) {
		var self = this;
		var relays = [], generation = null, restarts = 0, pages = 0;
		var step = function (offset) {
			return callServers(aid, codes, hop, offset).then(function (res) {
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
	skRefresh: function (v) {
		if (!v.srvTrigger)
			return;
		var exit = (v === this);
		// Every server that carries the mode, wherever it is: a specific
		// server is chosen from the whole catalogue, not from the locations
		// of the other mode.
		var codes = this.filteredCountries().map(function (c) { return c.code; });
		var req = ++v._serversReq;
		var hop = this.hopMode();
		var aid = this.accountId();
		var query = JSON.stringify([ aid, codes, hop ]);
		var previous = v._serverData;
		v._serverData = null;
		v._serverError = null;
		v.srvTrigger.disabled = !codes.length;
		if (!codes.length) {
			this.skRenderTrigger(v);
			// Nothing to pin any more, so the rotation rows this gates are
			// re-evaluated here too.
			if (exit) {
				var was = this._building;
				this._building = true;
				this.updateRotationAvailability();
				this._building = was;
			}
			return;
		}
		var stale = L.bind(function () { return req !== v._serversReq; }, this);
		var repaint = L.bind(function () {
			this.skRenderTrigger(v);
			if (v._srvOpen) {
				// A list that arrives with the chooser already open shows the
				// saved choice, as opening with it would have, unless the user
				// has searched or chosen another meanwhile.
				var reveal = !v._srvTouched && !(v._srvFilter || '').trim() &&
					v._srvDraft === v._srvOpenDraft;
				if (reveal)
					this.skRevealChosen(v);
				this.skRenderPanel(v);
				if (reveal)
					this.skScrollToChosen(v);
			}
			if (!exit)
				return;
			var was = this._building;
			this._building = true;
			this.updateRotationAvailability();
			this._building = was;
		}, this);
		return this.fetchServerPages(aid, codes, hop, stale).then(L.bind(function (relays) {
			if (stale())
				return;
			v._serverData = { relays: relays, query: query };
			// A pin is kept whatever the list says: unused while its mode is
			// inactive, and shown missing and refused on Save while it is
			// active (saveProblem). A choice not saved yet survives a list
			// that arrives.
			repaint();
		}, this)).catch(L.bind(function (e) {
			if (stale())
				return;
			v._serverData = (previous && previous.query === query) ? previous : null;
			v._serverError = (e && e.message) ? e.message : String(e);
			repaint();
		}, this));
	},

	refreshServerList: function () {
		return this.skRefresh(this);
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
	//   { wait: true }               nothing changed: the step goes on as
	//                                it is drawn (a code still waiting to
	//                                be confirmed elsewhere)
	//   { error, local?, retry_after? }  refused; `local` when nothing left
	//                                the browser (an empty field)
	//
	// A step that runs by itself (a code confirmed in another browser, asked
	// about on a timer) stops when its dialog is closed: api.open() says
	// whether it is still on screen, and api.close() closes it. Both, and
	// api.submit(), belong to the dialog the api was made for: once that one
	// is closed they do nothing, even after the same account's dialog is
	// opened again (that is another dialog, with its own api).
	// api.abandon() drops the attempt this dialog started that is still on
	// the wire (a sign-in the provider has just been told to cancel): its
	// answer, when it comes, changes nothing, whichever dialog is shown by
	// then. Only closing keeps such an answer: it is drawn into the dialog
	// opened again, as before. api.hold(promise) keeps this dialog's
	// button out of reach until the promise settles, for a call the plugin
	// makes outside the attempts (cancelling the sign-in): nothing can be
	// started under it, and an answer to a question asked before does not
	// give the button back meanwhile. A dialog opened since is not held. A
	// plugin may
	// name the dialog's two buttons for each step: loginLabels(api) answers
	// { submit?, close? }, Continue and Cancel otherwise.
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
	loginRec: function (aid) {
		this._logins = this._logins || {};
		if (!this._logins[aid])
			this._logins[aid] = { attempt: 0, inFlight: 0, cooldownUntil: 0,
				step: '', data: null, scratch: {} };
		return this._logins[aid];
	},

	// What the plugin gets to draw and drive one step with.
	loginApi: function (aid) {
		var self = this;
		var lg = this.loginRec(aid);
		var a = this.acct(aid) || {};
		// Each dialog shown is a new run; an api answers for its own only.
		var run = this.loginRun;
		var shown = function () { return self.loginShown === aid && self.loginRun === run; };
		return {
			provider: a.provider || '',
			account: { id: aid, label: this.accountLabel(aid) },
			step: lg.step,
			data: lg.data,
			state: lg.scratch,
			nodes: nodes,
			submit: function () { return shown() ? self.submitLogin() : Promise.resolve(); },
			// Whether the dialog this api was made for is the one on screen.
			open: shown,
			// Close it, as its Cancel button does; one closed already, or any
			// dialog shown since (this account's again, or another's), is
			// left alone.
			close: function () {
				if (shown())
					self.cancelLogin();
			},
			abandon: function () {
				var rec = self.loginRec(aid);
				if (!rec.inFlight || rec.inFlightRun !== run)
					return;
				rec.inFlight = 0;
				// The account's dialog on screen, this one or one opened
				// since, no longer waits for it.
				if (self.loginShown === aid && self.loginAid === aid)
					self.resumeLoginState();
			},
			hold: function (p) {
				var rec = self.loginRec(aid);
				var mine = { run: run };
				rec.hold = mine;
				if (shown()) {
					self.loginBusy = true;
					if (self.loginBtn)
						self.loginBtn.disabled = true;
				}
				var release = function () {
					if (rec.hold !== mine)
						return;
					rec.hold = null;
					if (shown())
						self.resumeLoginState();
				};
				return Promise.resolve(p).then(function (v) {
					release();
					return v;
				}, function (e) {
					release();
					throw e;
				});
			},
			login: function (payload) {
				return callLogin(aid, payload).then(function (res) {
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
	showLoginModal: function (aid, step) {
		var lg = this.loginRec(aid);
		lg.step = step || '';
		if (!lg.step)
			lg.data = null;
		this.loginAid = aid;
		this.loginShown = aid;
		this.loginRun = (this.loginRun || 0) + 1;
		this.loginErr = E('div', { class: 'bw-err' });
		// Everything the dialog is made of lives on the view and nothing here
		// is captured in a closure: a step still pending when the user closes
		// and reopens has to render into whatever dialog is on screen when it
		// resolves, not into the one that started it.
		this.loginBody = E('div', {});
		this.loginBtn = E('button', { class: 'cbi-button cbi-button-apply bw-login-go',
			click: L.bind(this.submitLogin, this) }, nodes(_('Continue')));
		this.loginCancelBtn = E('button', { class: 'cbi-button bw-login-cancel',
			click: L.bind(this.cancelLogin, this) }, nodes(_('Cancel')));
		this.resumeLoginState();
		this.renderLoginBody();

		ui.showModal(_('Sign in to %s').format(this.accountTitle(aid)), [
			this.loginBody,
			E('div', { class: 'right' }, nodes([
				this.loginCancelBtn,
				' ',
				this.loginBtn
			]))
		]);
	},

	// Draw the current step into the current dialog body.
	renderLoginBody: function () {
		var aid = this.loginAid;
		var pl = this.accountPlugin(aid);
		var form;
		if (pl && typeof pl.renderLogin === 'function')
			form = pl.renderLogin(this.loginApi(aid));
		else
			form = E('p', {}, nodes(_('This provider has no sign-in form in this web interface.')));
		dom.content(this.loginBody, nodes([ this.loginErr, form ]));
		if (this.loginCancelBtn)
			dom.content(this.loginCancelBtn, nodes(this.loginLabel('close') || _('Cancel')));
		if (this.loginState === 'ready')
			this.setLoginState('ready');
	},

	// The plugin's name for one of the dialog's two buttons ('submit',
	// 'close') as the sign-in stands now, or null. Asked again each time the
	// button is drawn, so a step the plugin has ended by itself (a code that
	// expired) can say what pressing it does next.
	loginLabel: function (k) {
		var pl = this.accountPlugin(this.loginAid);
		if (!pl || typeof pl.loginLabels !== 'function')
			return null;
		try {
			var lb = pl.loginLabels(this.loginApi(this.loginAid));
			return (lb && typeof lb[k] === 'string' && lb[k]) ? lb[k] : null;
		} catch (e) {
			return null;
		}
	},

	submitLogin: function (ev) {
		var self = this;
		if (ev && ev.preventDefault)
			ev.preventDefault();
		if (this.loginBusy)
			return Promise.resolve();
		var aid = this.loginAid;
		var lg = this.loginRec(aid);
		var pl = this.accountPlugin(aid);
		// Every callback this attempt hands out is stamped with its number,
		// so a resolution that arrives after the page has moved on cannot
		// speak for a newer attempt.
		var attempt = lg.inFlight = ++lg.attempt;
		lg.inFlightRun = this.loginRun;
		this.setLoginState('busy');
		dom.content(this.loginErr, []);
		var failFor = function (msg, local, retryAfter) {
			return self.failLogin(aid, attempt, msg, local, retryAfter);
		};
		return this.runLoginAttempt(aid, attempt, failFor, function () {
			if (!pl || typeof pl.submitLogin !== 'function')
				throw new Error(_('This provider has no sign-in form in this web interface.'));
			return Promise.resolve(pl.submitLogin(self.loginApi(aid))).then(function (out) {
				return self.loginOutcome(aid, attempt, out, failFor);
			});
		});
	},

	// Act on what the plugin's step answered.
	loginOutcome: function (aid, attempt, out, failFor) {
		var lg = this.loginRec(aid);
		if (!out || typeof out !== 'object')
			return;   // the safety net in runLoginAttempt settles it
		if (out.error != null)
			return failFor(out.error, !!out.local, out.retry_after);
		if (out.wait === true) {
			this.settleLogin(aid, attempt);
			return;
		}
		if (out.next && out.next.step) {
			if (!this.settleLogin(aid, attempt))
				return;
			lg.step = String(out.next.step);
			lg.data = out.next.data || null;
			if (this.loginAid === aid)
				this.renderLoginBody();
			return;
		}
		if (out.ok === true) {
			if (!this.settleLogin(aid, attempt))
				return;
			lg.step = '';
			lg.data = null;
			lg.scratch = {};
			if (this.loginAid === aid)
				ui.hideModal();
			if (this.loginShown === aid)
				this.loginShown = null;
			this.notice(_('Signed in to %s.').format(this.accountTitle(aid)), 'info', 4000);
			return this.afterLoginReported(aid);
		}
	},

	// Closing the dialog is not abandoning the sign-in. The request is still
	// on the wire and the pause is still owed, so only the visible countdown
	// stops; the deadline lives on the sign-in and is picked up on reopen.
	cancelLogin: function () {
		clearTimeout(this.loginCooldownTimer);
		this.loginShown = null;
		ui.hideModal();
	},

	// What the button shows when a dialog opens. Closing and reopening must
	// not hand the user a second real attempt for the price of one Cancel.
	resumeLoginState: function () {
		clearTimeout(this.loginCooldownTimer);
		var lg = this.loginRec(this.loginAid);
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
	runLoginAttempt: function (aid, attempt, failFor, step) {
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
			if (self.loginRec(aid).inFlight === attempt)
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
	failLogin: function (aid, attempt, msg, local, retryAfter) {
		var lg = this.loginRec(aid);
		if (attempt !== lg.inFlight)
			return;
		lg.inFlight = 0;
		var here = (this.loginAid === aid);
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
	settleLogin: function (aid, attempt) {
		var lg = this.loginRec(aid);
		if (attempt !== lg.inFlight)
			return false;
		lg.inFlight = 0;
		if (this.loginAid === aid)
			this.setLoginState('ready');
		return true;
	},

	// Continue has three states: 'ready', 'busy' (a sign-in is in flight:
	// disabled, with a spinner) and 'cooldown' (disabled, counting the pause
	// down in its label). Anything but 'ready' also stops submitLogin().
	setLoginState: function (state, label) {
		this.loginState = state;
		// A call the plugin holds the dialog for (loginApi hold) keeps the
		// button out of reach whatever else settles meanwhile.
		var hold = this.loginAid ? this.loginRec(this.loginAid).hold : null;
		var held = !!hold && hold.run === this.loginRun;
		this.loginBusy = (state !== 'ready') || held;
		var btn = this.loginBtn;
		if (!btn)
			return;
		btn.disabled = this.loginBusy;
		btn.classList.toggle('bw-busy', state !== 'ready');
		if (state === 'busy')
			dom.content(btn, nodes([ E('span', { class: 'spinning' }), ' ', _('Signing in…') ]));
		else if (state === 'cooldown')
			dom.content(btn, nodes(label || _('Please wait…')));
		else
			dom.content(btn, nodes(this.loginLabel('submit') || _('Continue')));
	},

	// Count the pause down in the button's label, so the wait is something
	// the user can watch rather than presses that silently do nothing.
	tickLoginCooldown: function () {
		var self = this;
		var lg = this.loginRec(this.loginAid);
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
	afterLoginReported: function (aid) {
		var self = this;
		return this.afterLogin(aid).catch(function (e) {
			self.notice(_('Signed in, but loading the server list failed: %s')
				.format((e && e.message) || e), 'warning');
		});
	},

	// After a sign-in the server list is often missing, so it is pulled
	// once; everything else depends on it.
	afterLogin: function (aid) {
		var self = this;
		return callSessionState(aid).then(function (st) {
			self.setSession(aid, st);
			// Limits become knowable again; a failure here must not derail it.
			return self.loadAccount(aid);
		}).then(function () {
			self.renderBand();
			if (aid !== self.accountId())
				return;
			var ticket = self.locRequest(aid);
			return callLocations(aid).then(function (loc) {
				// A later answer, or a form on another provider, wins.
				if (!self.locAccept(ticket, loc))
					return;
				if (!loc || !loc.available)
					return self.handleRefreshLocations(aid);
				self.rebuildPoolWidget();
				self.refreshServerList();
				self.updateGroups();
			});
		});
	},

	// An account's session, as session_state answered it. An answer for an
	// account no longer listed is dropped.
	setSession: function (aid, st) {
		var a = this.acct(aid);
		if (a)
			a.session = (st && typeof st === 'object' && !st.error) ? st : null;
	},

	// Signing out takes down every tunnel of the account, so it is asked
	// first, with those tunnels named.
	confirmLogout: function (aid) {
		var label = this.accountTitle(aid);
		var users = this.accountInstances(aid);
		var stop = (this.instances || []).filter(L.bind(function (st) {
			return users.indexOf(st.instance) >= 0 && st.enabled !== false && this.dispState(st) !== 'disabled';
		}, this)).map(function (st) { return st.instance; });
		// The backend disables each of them (it does not merely stop the
		// tunnel), so signing in again does not bring them back by itself.
		var lines = [ E('p', {}, nodes(stop.length
			? (stop.length === 1
				? _('%s is disabled, and its networks go back to your internet connection without the VPN. It stays disabled after you sign in again, until you select it and press Enable.').format(stop[0])
				: _('%s are disabled, and their networks go back to your internet connection without the VPN. They stay disabled after you sign in again, until you select each one and press Enable.')
					.format(_('%s and %s').format(stop.slice(0, -1).join(', '), stop[stop.length - 1])))
			: _('No running instance uses this account.'))) ];
		if (this.signOutNote(aid))
			lines.push(E('p', {}, nodes(this.signOutNote(aid))));
		ui.showModal(_('Sign out of %s?').format(label), lines.concat([
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				E('button', { class: 'cbi-button cbi-button-negative', 'data-bw-focus': 'sign-out-confirm',
					click: L.bind(function () {
						ui.hideModal();
						return this.handleLogout(aid);
					}, this) }, nodes(_('Sign out')))
			]))
		]));
	},

	handleLogout: function (aid) {
		var self = this;
		var n = this.notice(_('Signing out…'), 'info');
		return callLogout(aid).then(function (res) {
			self.dismiss(n);
			if (res && res.error)
				self.notice(_('Sign-out failed: %s').format(res.error), 'error');
			else
				// The backend disables this account's instances before it drops
				// the session: a consequence worth spelling out, including that
				// a new sign-in leaves them off. The account itself stays.
				self.notice(_('Signed out of %s. Its instances were disabled and their networks are back on normal routing. After you sign in again, select each one and press Enable.')
					.format(self.accountTitle(aid)) + (self.signOutNote(aid) ? ' ' + self.signOutNote(aid) : ''),
					'info', 8000);
			// Without a session the plan and the quota are no longer knowable.
			if (self._acctInfo)
				self._acctInfo[aid] = null;
			self.forgetExternalIp();
			return callSessionState(aid);
		}).then(function (st) {
			self.setSession(aid, st);
			self.renderBand();
			return self.refreshStatus();
		}).catch(function (e) {
			self.dismiss(n);
			self.notice(_('Sign-out failed: %s').format(e), 'error');
		});
	},

	// Start a refresh of an account's server list (its provider's list,
	// fetched with the best plan signed in, or the account's own) and follow
	// it until the worker reports back. The fetch status is read before the
	// start, so a "done" left by an earlier run is not taken for this one.
	// One list downloads at a time on the router: a refresh queued behind
	// another says so.
	handleRefreshLocations: function (aid) {
		var self = this;
		aid = aid || this.accountId();
		var before = null;
		return callRefreshStatus(aid).catch(function () { return null; }).then(function (st) {
			before = (st && st.updated_at) || null;
			return callRefreshLocations(aid);
		}).then(function (r) {
			// rpc.declare() answers a refused call with its ubus status
			// number: no download was started, so nothing is waited for.
			if (typeof r === 'number') {
				self.notice(_('The server list could not be updated: %s')
					.format(_('the router refused the call (status %d)').format(r)), 'warning');
				return;
			}
			if (!r || r.error) {
				self.notice((r && r.error) || _('no response'), 'warning');
				return;
			}
			var title = self.accountTitle(aid);
			var n = self.notice(_('Downloading the server list of %s…').format(title), 'info');
			var queued = false;
			var tries = 0;
			var wait = function () {
				return new Promise(function (r2) { setTimeout(r2, REFRESH_POLL_MS); }).then(poll_);
			};
			var poll_ = function () {
				return callRefreshStatus(aid).catch(function () { return null; }).then(function (st) {
					if (!self.acct(aid)) {
						self.dismiss(n);
						return;
					}
					var fresh = st && st.updated_at && st.updated_at !== before;
					if (st && st.state === 'queued' && !queued) {
						queued = true;
						self.dismiss(n);
						n = self.notice(_('Waiting for another list: the server list of %s downloads after it.').format(title), 'info');
					} else if (st && st.state === 'running' && queued) {
						queued = false;
						self.dismiss(n);
						n = self.notice(_('Downloading the server list of %s…').format(title), 'info');
					}
					if (fresh && st.state === 'error') {
						self.dismiss(n);
						self.notice(_('The server list could not be updated: %s').format(st.error || '?'), 'warning');
						return;
					}
					if (fresh && st.state === 'done') {
						// A provider's list serves all its accounts: the form's
						// tree is read again when its account shares it.
						var mine = self.accountId();
						var shared = mine === aid || (self.accountProvider(mine) === self.accountProvider(aid) &&
							(self.acct(aid) || {}).servers_scope !== 'account');
						var ticket = self.locRequest(shared ? mine : aid);
						return callLocations(shared ? mine : aid).then(function (res) {
							self.dismiss(n);
							if (shared && self.locAccept(ticket, res)) {
								self.rebuildPoolWidget();
								self.refreshServerList();
								self.updateGroups();
								if (self.cacheRow)
									dom.content(self.cacheRow, nodes(self.cacheSummary()));
							}
							self.notice(self.listUpdatedText(aid, res), 'info', 4000);
						});
					}
					// A wait in the queue is not the download's own time.
					if (++tries > (queued ? REFRESH_TRIES * 3 : REFRESH_TRIES)) {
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

	// A location picker's state, `s`: the exit's is the view itself (its
	// pool* and _pool* fields), the entry's its own object with the same
	// fields (buildEntryRow). Every pk* method works on the one it is given,
	// so the two never share a pick, an open panel or a filter. Focus keys
	// carry the picker's prefix (pkPrefix), so the two panels' rows are told
	// apart wherever focus is restored by key.
	pkKey: function (s, key) {
		return (s.pkPrefix || '') + key;
	},

	// A server control's state, `v`, the same way: the exit's Server row is
	// the view itself (srv* and _srv*/_server* fields), the entry server
	// row its own object (buildEntryServerRow). Keys carry its prefix.
	skKey: function (v, key) {
		return (v.skPrefix || '') + key;
	},

	pkCitiesOf: function (s, cc) {
		return (((s._ccData || {})[cc]) || {}).cities || [];
	},

	poolCitiesOf: function (cc) {
		return this.pkCitiesOf(this, cc);
	},


	// The state of a country in the set: whole, or a map of picked cities.
	pkCountryHas: function (s, cc) {
		var whole = false, cities = {};
		(s.poolEntries || []).forEach(function (e) {
			if (e.code === cc) whole = true;
			else if (e.kind === 'city' && e.code.indexOf(cc + '-') === 0) cities[e.code] = true;
		});
		return { whole: whole, cities: cities, has: whole || Object.keys(cities).length > 0 };
	},

	poolCountryHas: function (cc) {
		return this.pkCountryHas(this, cc);
	},


	pkStripCountry: function (s, cc) {
		s.poolEntries = (s.poolEntries || []).filter(function (e) {
			return !(e.code === cc || (e.kind === 'city' && e.code.indexOf(cc + '-') === 0));
		});
	},

	poolStripCountry: function (cc) {
		return this.pkStripCountry(this, cc);
	},


	pkCommit: function (s) {
		this.markDirty();
		this.pkRebuild(s);
	},

	_poolCommit: function () {
		return this.pkCommit(this);
	},


	// Whole country in the set (stored as the bare country code).
	pkSetWhole: function (s, cc) {
		this.pkStripCountry(s, cc);
		var e = this.poolResolve(cc);
		if (e)
			s.poolEntries.push(e);
		this.pkCommit(s);
	},

	poolSetWhole: function (cc) {
		return this.pkSetWhole(this, cc);
	},


	pkRemoveCountry: function (s, cc) {
		this.pkStripCountry(s, cc);
		this.pkCommit(s);
	},

	poolRemoveCountry: function (cc) {
		return this.pkRemoveCountry(this, cc);
	},


	// Narrow a country to specific cities. All cities collapses back to the
	// whole country; none removes it.
	pkSetCities: function (s, cc, codes) {
		var all = this.pkCitiesOf(s, cc).map(function (c) { return c.code; });
		if (!codes.length)
			return this.pkRemoveCountry(s, cc);
		if (all.length && codes.length >= all.length)
			return this.pkSetWhole(s, cc);
		this.pkStripCountry(s, cc);
		codes.forEach(L.bind(function (code) {
			var e = this.poolResolve(code);
			if (e)
				s.poolEntries.push(e);
		}, this));
		this.pkCommit(s);
	},

	poolSetCities: function (cc, codes) {
		return this.pkSetCities(this, cc, codes);
	},


	// Toggle one city. From a whole country, the first uncheck expands to
	// "every city except this one".
	pkToggleCity: function (s, cc, code) {
		var st = this.pkCountryHas(s, cc);
		var all = this.pkCitiesOf(s, cc).map(function (c) { return c.code; });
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
		this.pkSetCities(s, cc, sel);
	},

	poolToggleCity: function (cc, code) {
		return this.pkToggleCity(this, cc, code);
	},


	// The whole-country toggle.
	pkToggleWhole: function (s, cc) {
		if (this.pkCountryHas(s, cc).whole)
			this.pkRemoveCountry(s, cc);
		else
			this.pkSetWhole(s, cc);
	},

	poolToggleWhole: function (cc) {
		return this.pkToggleWhole(this, cc);
	},


	// Repaint the picker, the selected list and the counter. Re-resolves the
	// entries, so it is also the hop-mode and locations change hook.
	pkRebuild: function (s) {
		if (!s.poolChips)
			return;
		s.poolEntries = (s.poolEntries || []).map(L.bind(function (e) {
			return this.poolResolve(e.code);
		}, this)).filter(function (e) { return e != null; });

		s._ccData = {};
		this.filteredCountries().forEach(L.bind(function (c) {
			s._ccData[c.code] = c;
		}, this));
		// Keep an open panel in sync with the set and with the hop mode.
		// poolRenderPanel() carries focus and the filter text across.
		if (s._poolOpen)
			this.pkRenderPanel(s);

		// The row a user just removed cannot be restored by key, so focus
		// lands on the control that adds a new one rather than on <body>.
		this.repaintKeepingFocus(s.poolChips, L.bind(function () {
			this.pkRebuildRows(s);
		}, this), s.poolTrigger);

		// A pooled provider's rotation turns on how many locations the set
		// comes to. A change of the set marks the form itself; a list that
		// arrived does not.
		if (s === this && this.rotEnable && this.pooled()) {
			var was = this._building;
			this._building = true;
			this.updateRotationAvailability();
			this._building = was;
		}
	},

	rebuildPoolWidget: function () {
		this.pkRebuild(this);
		if (this.entryPool)
			this.pkRebuild(this.entryPool);
	},


	pkRebuildRows: function (s) {
		dom.content(s.poolChips, nodes(''));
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
		s.poolEntries.forEach(L.bind(function (e) {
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
		// A pooled provider's unit is the city, a location of its own.
		var pool = this.pooled(), cities = 0;
		var cityCount = L.bind(function (g) {
			if (!g.whole)
				return g.cities.length;
			var c = (s._ccData || {})[g.cc];
			return c ? this.poolCities(c) : 0;
		}, this);
		groups.forEach(L.bind(function (g) {
			var cname = this.countryLabel(g.cc);
			var name, detail;
			if (pool) {
				var nc = cityCount(g);
				cities += nc;
				name = g.whole ? cname : cname + ': ' +
					g.cities.map(function (e) { return e.name || e.code; }).join(', ');
				// Chosen cities are named already; a count would repeat them.
				detail = g.whole ? N_(nc, '%d city', '%d cities').format(nc) : '';
			} else if (g.whole) {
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
			list.appendChild(this.pkSelRow(s, g.cc, name, detail, false));
		}, this));
		unknown.forEach(L.bind(function (d) {
			list.appendChild(this.pkSelRow(s, d.cc, d.codes.join(', '),
				_('not in the server list'), true));
		}, this));
		if (list)
			s.poolChips.appendChild(list);

		// One location shows its count on its own row already; two or more
		// are summed up.
		var summary = '';
		if (groups.length > 1 && pool)
			summary = [ N_(groups.length, '%d country', '%d countries').format(groups.length),
				N_(cities, '%d city', '%d cities').format(cities) ].join(', ');
		else if (groups.length > 1)
			summary = total ? _('%d locations, about %d servers').format(groups.length, total)
				: _('%d locations').format(groups.length);
		s.poolChips.appendChild(s.poolCount);
		dom.content(s.poolCount, nodes(summary));

		var note = '';
		if (!(this.locations || {}).available && (this._listLoading || {})[this.accountId()])
			note = _('Loading the server list of %s…').format(this.accountTitle(this.accountId()));
		else if (!(this.locations || {}).available)
			note = _('The server list is not loaded yet. Use "Update server list" under Advanced settings if it does not appear.');
		else if (!groups.length)
			note = _('Add at least one country or city.');
		dom.content(s.poolNote, nodes(note));
		s.poolNote.classList.toggle('hidden', !note);
		if (s.poolTrigger)
			s.poolTrigger.disabled = !(this.locations || {}).available;
	},

	rebuildPoolRows: function () {
		return this.pkRebuildRows(this);
	},


	// One row of the picked-location list: flag, name, detail, remove. The
	// row keeps its own click so the mouse gets the whole row as a hit
	// target, while the name is the button a keyboard reaches; both handlers
	// stop propagation so a click on the name cannot also fire the row.
	pkSelRow: function (s, cc, name, detail, dead) {
		return E('div', {
			class: 'bw-selrow' + (dead ? ' bw-sel-stale' : ''),
			title: _('Edit or remove'),
			click: L.bind(function (ev) { ev.stopPropagation(); this.pkOpenCountry(s, cc, true); }, this) },
			nodes([
				this.flagNode(cc),
				E('button', { type: 'button', class: 'bw-rowbtn bw-selname',
					title: name, 'data-bw-focus': this.pkKey(s, 'sel:' + cc),
					click: L.bind(function (ev) {
						ev.stopPropagation();
						if (ev.preventDefault)
							ev.preventDefault();
						this.pkOpenCountry(s, cc, true);
					}, this) }, nodes(name)),
				E('span', { class: 'bw-seldetail' }, nodes(detail)),
				E('button', { class: 'bw-selx', type: 'button',
					title: _('Remove'), 'data-bw-focus': this.pkKey(s, 'selx:' + cc),
					'aria-label': _('Remove %s').format(name),
					click: L.bind(function (ev) {
						ev.stopPropagation();
						if (ev.preventDefault)
							ev.preventDefault();
						this.pkRemoveCountry(s, cc);
					}, this) }, nodes('\u00D7'))
			]));
	},

	selRow: function (cc, name, detail, dead) {
		return this.pkSelRow(this, cc, name, detail, dead);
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
			if (typeof closer === 'function')
				closer();
			else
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
			var ep = this.entryPool;
			if (ep && ep._poolOpen && !inside(ep.poolPanel) && !inside(ep.poolTrigger))
				this.pkClosePanel(ep);
			if (this._srvOpen && !inside(this.srvPanel) && !inside(this.srvTrigger))
				this.srvClosePanel();
			var es = this.entrySrv;
			if (es && es._srvOpen && !inside(es.srvPanel) && !inside(es.srvTrigger))
				this.skClosePanel(es);
		}, this), true);
	},

	// Opens the panel. Not a toggle: the trigger hides while the panel is
	// open, so its own click can never arrive to close it again. Dismissal
	// is Escape, Close and a click outside.
	pkOpenPanel: function (s) {
		if (s._poolOpen)
			return;
		s._poolEdit = false;
		s._poolCountry = null;
		s._poolExpanded = {};
		s._poolFilter = '';
		// A view filter, not a setting: it defaults from the requirement and
		// can be turned right back off; nothing of it reaches uci.
		s._poolV6Only = this.requireV6Active();
		s._poolOpen = true;
		this.bindPanelEscape(s.poolPanel, L.bind(function () { this.pkClosePanel(s); }, this));
		if (s.poolTrigger) s.poolTrigger.classList.add('hidden');
		s.poolPanel.classList.remove('hidden');
		this.pkRenderPanel(s);
	},

	poolOpenPanel: function () {
		return this.pkOpenPanel(this);
	},


	pkClosePanel: function (s) {
		// Decided before the panel is hidden: once it is, the element that
		// held focus is no longer rendered and the answer is lost.
		var handBack = this.focusInside(s.poolPanel);
		s._poolOpen = false;
		if (s.poolPanel) s.poolPanel.classList.add('hidden');
		if (s.poolTrigger) s.poolTrigger.classList.remove('hidden');
		if (handBack && s.poolTrigger && s.poolTrigger.focus)
			s.poolTrigger.focus();
	},

	poolClosePanel: function () {
		return this.pkClosePanel(this);
	},


	// Open the picker from a selected row: the same accordion, with that
	// country expanded and a "remove this country" row at the end. A country
	// not yet in the set is added whole.
	pkOpenCountry: function (s, cc, edit) {
		if (!this.pkCountryHas(s, cc).has)
			this.pkSetWhole(s, cc);
		s._poolEdit = !!edit;
		s._poolCountry = cc;
		s._poolExpanded = {};
		s._poolExpanded[cc] = true;
		s._poolFilter = '';
		s._poolV6Only = this.requireV6Active();
		s._poolOpen = true;
		this.bindPanelEscape(s.poolPanel, L.bind(function () { this.pkClosePanel(s); }, this));
		if (s.poolTrigger) s.poolTrigger.classList.add('hidden');
		s.poolPanel.classList.remove('hidden');
		this.pkRenderPanel(s);
	},

	poolOpenCountry: function (cc, edit) {
		return this.pkOpenCountry(this, cc, edit);
	},


	// Expand or collapse one country's cities in place. Presentation only.
	pkToggleExpand: function (s, cc) {
		s._poolExpanded = s._poolExpanded || {};
		if (s._poolExpanded[cc])
			delete s._poolExpanded[cc];
		else
			s._poolExpanded[cc] = true;
		this.pkRenderCountryList(s);
	},

	poolToggleExpand: function (cc) {
		return this.pkToggleExpand(this, cc);
	},


	// The panel: a head with Close, a filter, then the accordion. Two events
	// reach this: a genuine open, where focus belongs in the filter box, and
	// a repaint under the user's hands, where focus stays where it is.
	pkRenderPanel: function (s) {
		var panel = s.poolPanel;
		if (!panel)
			return;
		var hadFocus = this.focusInside(panel);
		var filt = null;
		this.repaintKeepingFocus(panel, L.bind(function () {
			filt = this.pkRenderPanelBody(s, panel);
		}, this));
		if (!hadFocus && filt)
			setTimeout(function () { try { filt.focus(); } catch (e) {} }, 0);
	},

	poolRenderPanel: function () {
		return this.pkRenderPanel(this);
	},


	pkRenderPanelBody: function (s, panel) {
		dom.content(panel, nodes([]));

		var title;
		if (s._poolEdit && s._poolCountry) {
			var cflag = this.countryFlag(s._poolCountry);
			title = (cflag ? cflag + ' ' : '') + this.countryLabel(s._poolCountry);
		} else {
			title = _('Add a location');
		}
		panel.appendChild(E('div', { class: 'bw-pool-head' }, nodes([
			E('span', {}, nodes(title)),
			E('button', { type: 'button', class: 'bw-pool-x', title: _('Close'),
				'data-bw-focus': this.pkKey(s, 'panel-close'), 'aria-label': _('Close'),
				click: L.bind(function (ev) { ev.stopPropagation(); this.pkClosePanel(s); }, this) },
				nodes('\u2715'))
		])));
		var filt = E('input', { type: 'text', class: 'cbi-input-text bw-pool-filter',
			'data-bw-focus': this.pkKey(s, 'panel-filter'), 'aria-label': _('Filter'),
			placeholder: _('Filter'), value: s._poolFilter });
		filt.addEventListener('input', L.bind(function () {
			s._poolFilter = filt.value;
			this.pkRenderCountryList(s);
		}, this));
		filt.addEventListener('click', function (ev) { ev.stopPropagation(); });
		var row = [ filt ];
		// "IPv6 only", where the question is decided per server. Disabled with
		// the reason in a mode without IPv6 rather than hidden: there it could
		// only empty the list, and a control that vanishes teaches nothing.
		// The box keeps its state while disabled, so a mode round trip
		// restores it.
		if (s.pkV6 !== false && this.perServerV6()) {
			var v6box = E('input', { type: 'checkbox', 'data-bw-focus': this.pkKey(s, 'panel-v6only'),
				change: L.bind(function () {
					s._poolV6Only = v6box.checked;
					this.pkRenderCountryList(s);
				}, this) });
			v6box.checked = this.v6FilterOn(s);
			var v6title = _('Show only locations whose servers forward IPv6');
			if (!this.modeIpv6()) {
				v6box.disabled = true;
				v6box.checked = !!s._poolV6Only;
				v6title = _('No %s server forwards IPv6, so this would empty the list.')
					.format(this.hopLabel(this.hopMode()));
			}
			row.push(E('label', { class: 'bw-check bw-pool-v6only', title: v6title }, nodes([
				v6box, _('IPv6 only') ])));
		}
		panel.appendChild(E('div', { class: 'bw-pool-filterrow' }, nodes(row)));
		panel.appendChild(E('div', { class: 'bw-pool-legend' },
			nodes(this.pooled() ? (this.poolHasLoad() ? _('Average load, and the number of cities in brackets.')
				: _('The number of cities in brackets.'))
				: _('Average server load, and the number of servers in brackets.'))));
		s._poolListEl = E('div', {});
		panel.appendChild(s._poolListEl);
		this.pkRenderCountryList(s);
		return filt;
	},

	poolRenderPanelBody: function (panel) {
		return this.pkRenderPanelBody(this, panel);
	},


	// The metadata half of an accordion row: the average-load dot and
	// figure (only when the tree carries them), then the server count and
	// the IPv6 count label.
	// Whether any country or city of the current hop mode carries a load:
	// a pooled provider's legend promises one only then.
	poolHasLoad: function () {
		var hop = this.hopMode();
		return this.filteredCountries().some(L.bind(function (c) {
			return this.loadOf(c, hop) != null || (c.cities || []).some(L.bind(function (city) {
				return this.loadOf(city, hop) != null;
			}, this));
		}, this));
	},

	pkMetaKids: function (s, count, avg, v6row) {
		var kids = [];
		if (typeof avg === 'number') {
			kids.push(E('span', { class: 'bw-dot ' + this.srvLoadClass(avg),
				title: _('Average load of these servers') }));
			kids.push(E('span', { title: _('Average load of these servers') }, nodes('%d%%'.format(avg))));
		}
		var v6 = s.pkV6 === false ? '' : this.v6CountLabel(v6row);
		// A pooled provider's city is one location and has no count; its
		// country counts cities.
		if (count === null) {
			// Alone, the mark has nothing to follow: no comma before it.
			if (v6)
				kids.push(E('span', {}, nodes(v6.replace(/^, /, ''))));
			return kids;
		}
		kids.push(E('span', { title: this.pooled() ? _('Number of cities') : _('Number of servers') },
			nodes('(%d)'.format(count) + v6)));
		return kids;
	},

	poolMetaKids: function (count, avg, v6row) {
		return this.pkMetaKids(this, count, avg, v6row);
	},


	pkRenderCountryList: function (s) {
		var el = s._poolListEl;
		if (!el)
			return;
		// Activating a row re-renders the whole list under the finger that
		// pressed it; focus is carried across by key.
		this.repaintKeepingFocus(el, L.bind(function () {
			this.pkRenderCountryRows(s, el);
		}, this));
	},

	poolRenderCountryList: function () {
		return this.pkRenderCountryList(this);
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

	pkRenderCountryRows: function (s, el) {
		dom.content(el, nodes([]));
		var f = (s._poolFilter || '').toLowerCase();
		var any = false;
		var hop = this.hopMode();
		var pool = this.pooled();
		var v6only = s.pkV6 !== false && this.v6FilterOn(s);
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
			var st = this.pkCountryHas(s, cc);
			var open = !!(s._poolExpanded || {})[cc];
			// Whole: a ticked box; some cities: a small square; none: blank.
			// The square (U+25AA) is in the theme font, unlike the half circle
			// that came out as tofu on the router.
			el.appendChild(E('div', { class: 'bw-pool-row bw-acc-row' +
				(st.has ? ' is-in' : '') + (open ? ' bw-acc-open' : '') }, nodes([
				this.accHit(this.pkKey(s, 'cc:' + cc), st.whole ? 'true' : (st.has ? 'mixed' : 'false'),
					st.whole ? '\u2611' : (st.has ? '\u25AA' : ''),
					L.bind(function () { this.pkToggleWhole(s, cc); }, this), [
						E('span', { class: 'grow' }, nodes([ this.flagNode(cc), ' ' + c.name ])),
						E('span', { class: 'bw-acc-meta' },
							nodes(this.pkMetaKids(s, pool ? this.poolCities(c) : (c.gateway_count || 0),
								this.loadOf(c, hop), c)))
					]),
				c.cities && c.cities.length
					? E('button', { type: 'button', class: 'bw-rowbtn bw-acc-exp',
						'data-bw-focus': this.pkKey(s, 'exp:' + cc),
						'aria-expanded': open ? 'true' : 'false',
						'aria-label': (open ? _('Hide the cities of %s') : _('Show the cities of %s')).format(c.name),
						title: open ? _('Hide cities') : _('Show cities'),
						click: L.bind(function (ev) { ev.stopPropagation(); this.pkToggleExpand(s, cc); }, this) },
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
					this.accHit(this.pkKey(s, 'city:' + city.code), on ? 'true' : 'false', on ? '\u2611' : '\u2610',
						L.bind(function () { this.pkToggleCity(s, cc, city.code); }, this), [
							E('span', { class: 'grow' }, nodes(city.name)),
							E('span', { class: 'bw-acc-meta' },
								nodes(this.pkMetaKids(s, pool ? null : this.countOf(city, hop), this.loadOf(city, hop), city)))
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
		if (s._poolEdit) {
			var rmcc = s._poolCountry;
			el.appendChild(E('div', { class: 'bw-pool-sep' }));
			el.appendChild(E('div', { class: 'bw-pool-row bw-acc-row bw-pool-remove' }, nodes([
				E('button', { type: 'button', class: 'bw-rowbtn bw-acc-hit',
					'data-bw-focus': this.pkKey(s, 'rm:' + rmcc),
					click: L.bind(function (ev) {
						ev.stopPropagation();
						this.pkRemoveCountry(s, rmcc);
						this.pkClosePanel(s);
					}, this) }, nodes([
						E('span', { class: 'box', 'aria-hidden': 'true' }, nodes('\uD83D\uDDD1')),
						E('span', { class: 'grow' }, nodes(_('Remove this country')))
					])),
				E('span', { class: 'bw-acc-exp' })
			])));
		}
	},

	poolRenderCountryRows: function (el) {
		return this.pkRenderCountryRows(this, el);
	},


	srvLoadClass: function (load) {
		if (typeof load !== 'number')
			return '';
		return load < 50 ? 'bw-dot-lo' : (load < 80 ? 'bw-dot-mid' : 'bw-dot-hi');
	},

	// The server the tunnel is on right now (live status): the exit, or for
	// the entry's control the entry.
	// The status keeps a peer's servers while the interface is down: they
	// are the tunnel's now only while it is up, as the groups' "Connected
	// now" lines read it (tunnelUp).
	skCurrentGateway: function (v) {
		if (!this.tunnelUp())
			return '';
		return (this.status && (v === this ? this.status.gateway : this.status.entry)) || '';
	},

	// Whether the tunnel runs: connected, or up with a stale handshake (a
	// process tunnel: a stale check through it).
	tunnelUp: function () {
		var st = (this.status || {}).state;
		return st === 'connected' || st === 'degraded';
	},

	// "Connected via <place>." for a pooled provider's gateway `id`, or
	// "Connected." when its place cannot be told: never its opaque id.
	connectedText: function (id) {
		var place = this.poolPlace(id);
		return place ? _('Connected via %s.').format(place) : _('Connected.');
	},

	// Where gateway `id` of a pooled provider is, as the user reads it
	// ("Germany, Frankfurt"): from the server list, or from the status of
	// this form's instance when it runs there; null when neither says.
	// A pooled provider's id is its own opaque name for a location, so
	// the page shows the place instead. Not asked for other providers,
	// whose ids are the names their users know.
	poolPlace: function (id) {
		if (!id)
			return null;
		var r = this.srvRelayByHost(id);
		if (r)
			return this.skPlace(r);
		var st = this.status || {};
		var loc = st.location || {};
		if (st.gateway === id && loc.country)
			return this.locationNames(loc.country, loc.city).filter(Boolean).join(', ');
		return null;
	},

	srvCurrentGateway: function () {
		return this.skCurrentGateway(this);
	},


	// Whether server `r` is what `id` names: its id, or one of the aliases
	// the backend also accepts for a pin.
	relayMatches: function (r, id) {
		if (!r || !id)
			return false;
		return r.id === id || (Array.isArray(r.aliases) && r.aliases.indexOf(id) >= 0);
	},

	skRelayByHost: function (v, id) {
		var found = null;
		((v._serverData && v._serverData.relays) || []).forEach(L.bind(function (r) {
			if (!found && this.relayMatches(r, id))
				found = r;
		}, this));
		return found;
	},

	srvRelayByHost: function (id) {
		return this.skRelayByHost(this, id);
	},


	// Whether a server is on offer in the chooser: the IPv6 requirement
	// (which the backend enforces) and the feature view filters.
	skOffered: function (v, r) {
		if (v === this && this.requireV6Active() && !this.relayHasV6(r))
			return false;
		var want = this.featureFilters();
		var feats = Array.isArray(r.features) ? r.features : [];
		var declared = this.declaredFeatures();
		for (var i = 0; i < declared.length; i++)
			if (want[declared[i]] && feats.indexOf(declared[i]) < 0)
				return false;
		return true;
	},

	srvOffered: function (r) {
		return this.skOffered(this, r);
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

	// What a server control chooses: the 'entry', the 'exit', or the one
	// 'server' of a mode whose entry is not selected.
	skRole: function (v) {
		if (v !== this)
			return 'entry';
		var info = this.hopInfo(this.hopMode());
		return (info && info.entry === 'select') ? 'exit' : 'server';
	},

	// "Country, City" of a server, as the chooser and its closed control
	// show it.
	skPlace: function (r) {
		var c = this.countryLabel(r.country);
		return r.city ? c + ', ' + r.city : c;
	},

	// The closed control shows the chosen server: its flag, "Country, City"
	// and its full id on a line of its own, wrapping, never cut off.
	skRenderTrigger: function (v) {
		if (v.srvTrigger)
			this.skRenderTriggerBody(v, v.srvTrigger);
	},

	srvRenderTrigger: function () {
		return this.skRenderTrigger(this);
	},


	skRenderTriggerBody: function (v, t) {
		var id = v._serverChosen;
		if (!id) {
			var role = this.skRole(v);
			dom.content(t, nodes(E('span', { class: 'bw-srv-place' }, nodes(role === 'entry'
				? _('Choose an entry server') : (role === 'exit' ? _('Choose an exit server') : _('Choose a server'))))));
			return;
		}
		var r = this.skRelayByHost(v, id);
		var kids;
		if (r) {
			kids = [
				this.flagNode(r.country),
				E('span', { class: 'bw-srv-text' }, nodes(this.pooled() ? [
					E('span', { class: 'bw-srv-place', title: r.id }, nodes(this.skPlace(r)))
				] : [
					E('span', { class: 'bw-srv-place' }, nodes(this.skPlace(r))),
					E('span', { class: 'bw-sid' }, nodes(r.id))
				]))
			];
		} else if (v._serverError) {
			// Not found in a list that failed to load says nothing about the set.
			kids = [ E('span', { class: 'bw-srv-text' }, nodes(E('span', { class: 'bw-sid' }, nodes(id)))) ];
		} else {
			kids = [ E('span', { class: 'bw-srv-text' }, nodes(E('span', { class: 'bw-sid' },
				nodes(_('%s (not in the set)').format(id))))) ];
		}
		dom.content(t, nodes(kids));
	},

	srvRenderTriggerBody: function (t) {
		return this.skRenderTriggerBody(this, t);
	},


	// Opens the chooser with the chosen server as its selection, the path
	// to it expanded. Nothing changes until "Use server"; Close, Escape and a
	// click outside are Cancel. Not a toggle: see pkOpenPanel().
	skOpenPanel: function (v) {
		if (v._srvOpen)
			return;
		v._srvFilter = '';
		v._srvDraft = v._serverChosen || '';
		v._srvExp = {};
		// Set by any search or pick until the chooser is closed: a search
		// typed and cleared again still counts.
		v._srvTouched = false;
		this.skRevealChosen(v);
		v._srvOpen = true;
		this.bindPanelEscape(v.srvPanel, L.bind(function () { this.skClosePanel(v); }, this));
		if (v.srvTrigger) v.srvTrigger.classList.add('hidden');
		v.srvPanel.classList.remove('hidden');
		this.skRenderPanel(v);
		this.skScrollToChosen(v);
	},

	// The saved choice as the chooser's selection, the path to it expanded:
	// on opening, and again for a list that arrives while it is open. What
	// the selection is then is what "untouched" is measured against.
	skRevealChosen: function (v) {
		var r = v._serverChosen ? this.skRelayByHost(v, v._serverChosen) : null;
		if (r) {
			v._srvDraft = r.id;
			v._srvExp = v._srvExp || {};
			v._srvExp[r.country] = true;
			v._srvExp[this.skCityKey(r)] = true;
		}
		v._srvOpenDraft = v._srvDraft;
	},

	// Whether the page is used by touch: no keyboard to type into a search
	// that is focused by itself, and a phone's on-screen one would cover the
	// list.
	coarsePointer: function () {
		try {
			return !!(window.matchMedia && window.matchMedia('(pointer: coarse)').matches);
		} catch (e) {
			return false;
		}
	},

	// The chosen server's row in the middle of the list's own viewport: the
	// list scrolls, never the page, and focus stays where it is (the search).
	skScrollToChosen: function (v) {
		var list = v._srvListEl, row = v._srvChosenRow;
		if (!list || !row || typeof list.getBoundingClientRect !== 'function' ||
			typeof row.getBoundingClientRect !== 'function')
			return;
		var lr = list.getBoundingClientRect(), rr = row.getBoundingClientRect();
		list.scrollTop += (rr.top - lr.top) - (list.clientHeight - rr.height) / 2;
	},

	srvOpenPanel: function () {
		return this.skOpenPanel(this);
	},


	skClosePanel: function (v) {
		var handBack = this.focusInside(v.srvPanel);
		v._srvOpen = false;
		v._srvDraft = '';
		if (v.srvPanel) v.srvPanel.classList.add('hidden');
		if (v.srvTrigger) v.srvTrigger.classList.remove('hidden');
		if (handBack && v.srvTrigger && v.srvTrigger.focus)
			v.srvTrigger.focus();
	},

	srvClosePanel: function () {
		return this.skClosePanel(this);
	},


	skSetChosen: function (v, id) {
		v._serverChosen = id || '';
		this.markDirty();
		// A pinned exit turns rotation off; a pinned entry does not, and the
		// rotation rows read the exit's mode only.
		this.updateRotationAvailability();
		this.skRenderTrigger(v);
		this.skClosePanel(v);
		this.updateHelp();
	},

	srvSetChosen: function (id) {
		return this.skSetChosen(this, id);
	},


	skRenderPanel: function (v) {
		var panel = v.srvPanel;
		if (!panel)
			return;
		var hadFocus = this.focusInside(panel);
		var filt = null;
		this.repaintKeepingFocus(panel, L.bind(function () {
			filt = this.skRenderPanelBody(v, panel);
		}, this));
		if (hadFocus || !filt)
			return;
		// With a keyboard, straight to the search. By touch, no keyboard
		// comes up by itself: the checked server, or else the dialog, gets
		// the focus, without moving the page; tapping Search brings the
		// keyboard up.
		var target = filt;
		if (this.coarsePointer()) {
			var kids = (v._srvChosenRow && v._srvChosenRow.children) || [];
			target = panel;
			for (var i = 0; i < kids.length; i++)
				if (kids[i] && (kids[i].tagName == 'INPUT' || kids[i].tag == 'input')) {
					target = kids[i];
					break;
				}
		}
		setTimeout(function () {
			try {
				target.focus({ preventScroll: true });
			} catch (e) {}
		}, 0);
	},

	srvRenderPanel: function () {
		return this.skRenderPanel(this);
	},


	// The chooser: its title names the role; the search covers the whole
	// catalogue; the list scrolls between the tools and the footer, which
	// says what is selected and holds Cancel and "Use server".
	skRenderPanelBody: function (v, panel) {
		var role = this.skRole(v);
		var title = role === 'entry' ? _('Choose entry server')
			: (role === 'exit' ? _('Choose exit server') : _('Choose server'));
		dom.content(panel, nodes(''));
		panel.setAttribute('role', 'dialog');
		panel.setAttribute('aria-label', title);
		// Focusable by script only: where focus goes on a touch screen.
		panel.setAttribute('tabindex', '-1');
		panel.appendChild(E('div', { class: 'bw-pool-head' }, nodes([
			E('span', {}, nodes(title)),
			E('button', { type: 'button', class: 'bw-pool-x', title: _('Close'),
				'data-bw-focus': this.skKey(v, 'srv-panel-close'), 'aria-label': _('Close'),
				click: L.bind(function (ev) { ev.stopPropagation(); this.skClosePanel(v); }, this) },
				nodes('✕'))
		])));
		var filt = E('input', { type: 'text', class: 'cbi-input-text bw-pool-filter',
			'data-bw-focus': this.skKey(v, 'srv-panel-filter'), 'aria-label': _('Search country, city or server'),
			placeholder: _('Search country, city or server'), value: v._srvFilter });
		filt.addEventListener('input', L.bind(function () {
			v._srvTouched = true;
			v._srvFilter = filt.value;
			this.skRenderList(v);
		}, this));
		filt.addEventListener('click', function (ev) { ev.stopPropagation(); });
		// The provider's declared features, as view filters. Undeclared tags
		// get none: nothing says what they mean.
		var filters = this.featureFilters();
		var row = [];
		this.declaredFeatures().forEach(L.bind(function (id) {
			var box = E('input', { type: 'checkbox', 'data-bw-focus': this.skKey(v, 'srv-feat:' + id),
				change: L.bind(function () {
					filters[id] = box.checked;
					this.skRenderList(v);
				}, this) });
			box.checked = !!filters[id];
			row.push(E('label', { class: 'bw-check bw-feat',
				title: _('Show only servers with this feature') },
				nodes([ box, _('%s only').format(this.featureInfo(id).label) ])));
		}, this));
		var tools = [ E('div', { class: 'bw-pool-filterrow' }, nodes([ filt ])) ];
		if (row.length)
			tools.push(E('div', { class: 'bw-feat-row' }, nodes(row)));
		panel.appendChild(E('div', { class: 'bw-srv-tools' }, nodes(tools)));
		v._srvListEl = E('div', { class: 'bw-srv-list', role: 'radiogroup', 'aria-label': title });
		panel.appendChild(v._srvListEl);
		v._srvSelEl = E('span', { class: 'bw-srv-sel' });
		v._srvUse = E('button', { type: 'button', class: 'cbi-button cbi-button-action important bw-srv-use',
			'data-bw-focus': this.skKey(v, 'srv-use'),
			click: L.bind(function (ev) {
				ev.stopPropagation();
				if (v._srvDraft)
					this.skSetChosen(v, v._srvDraft);
			}, this) }, nodes(_('Use server')));
		panel.appendChild(E('div', { class: 'bw-srv-foot' }, nodes([
			v._srvSelEl,
			E('button', { type: 'button', class: 'cbi-button bw-srv-cancel',
				'data-bw-focus': this.skKey(v, 'srv-cancel'),
				click: L.bind(function (ev) { ev.stopPropagation(); this.skClosePanel(v); }, this) },
				nodes(_('Cancel'))),
			v._srvUse
		])));
		this.skRenderList(v);
		this.skRenderFoot(v);
		return filt;
	},

	srvRenderPanelBody: function (panel) {
		return this.skRenderPanelBody(this, panel);
	},


	// The footer: what "Use server" would pin.
	skRenderFoot: function (v) {
		if (!v._srvSelEl)
			return;
		// A pooled provider's id is no name its users know: its place, with
		// the id as the tooltip, as on the trigger.
		var r = (v._srvDraft && this.pooled()) ? this.skRelayByHost(v, v._srvDraft) : null;
		dom.content(v._srvSelEl, nodes(v._srvDraft
			? [ _('Selected:') + ' ', r ? E('span', { class: 'bw-srv-place', title: r.id }, nodes(this.skPlace(r)))
				: E('span', { class: 'bw-sid' }, nodes(v._srvDraft)) ]
			: _('Nothing selected yet')));
		if (v._srvUse)
			v._srvUse.disabled = !v._srvDraft;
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

	// The key of a server's city in the tree.
	skCityKey: function (r) {
		return r.country + '/' + (r.city_code || r.city || '');
	},

	// The catalogue as a tree: countries by name, their cities by name,
	// their servers by id (numeric-aware, so NL#27 comes after NL#5), with
	// only the servers on offer. Built once per list and set of filters,
	// not on every keystroke: Proton lists some 18,000 servers.
	skTree: function (v) {
		var data = v._serverData;
		if (!data)
			return [];
		var sig = JSON.stringify([ this.featureFilters(), v === this && this.requireV6Active() ]);
		if (data.tree && data.treeSig === sig)
			return data.tree;
		var byCc = {}, out = [];
		(data.relays || []).forEach(L.bind(function (r) {
			if (!this.skOffered(v, r))
				return;
			var c = byCc[r.country];
			if (!c) {
				c = byCc[r.country] = { cc: r.country, name: this.countryLabel(r.country), cities: [], byKey: {}, n: 0 };
				out.push(c);
			}
			var key = this.skCityKey(r);
			var ci = c.byKey[key];
			if (!ci) {
				ci = c.byKey[key] = { key: key, name: r.city || '', rows: [] };
				c.cities.push(ci);
			}
			ci.rows.push(r);
			c.n++;
		}, this));
		var byName = function (a, b) { return a.name.localeCompare(b.name); };
		var byId = function (a, b) {
			return (a.name || a.id || '').localeCompare(b.name || b.id || '', undefined, { numeric: true });
		};
		out.sort(byName);
		out.forEach(function (c) {
			c.cities.sort(byName);
			c.cities.forEach(function (ci) { ci.rows.sort(byId); });
		});
		data.tree = out;
		data.treeSig = sig;
		return out;
	},

	// The servers a search finds, over the whole catalogue: every word of it
	// in the country, the city or the server's names; an exact id first.
	skSearch: function (v, query) {
		var words = query.toLowerCase().split(/\s+/).filter(function (w) { return w !== ''; });
		var exact = query.trim().toLowerCase();
		var hits = [];
		this.skTree(v).forEach(function (c) {
			var cname = c.name.toLowerCase();
			c.cities.forEach(function (ci) {
				var place = cname + ' ' + ci.name.toLowerCase();
				ci.rows.forEach(function (r) {
					var hay = place + ' ' + String(r.id).toLowerCase() + ' ' + String(r.name || '').toLowerCase() +
						' ' + (Array.isArray(r.aliases) ? r.aliases.join(' ').toLowerCase() : '');
					for (var i = 0; i < words.length; i++)
						if (hay.indexOf(words[i]) < 0)
							return;
					hits.push(r);
				});
			});
		});
		hits.sort(function (a, b) {
			return (String(b.id).toLowerCase() === exact) - (String(a.id).toLowerCase() === exact);
		});
		return hits;
	},

	// How many rows a search shows at most.
	SK_SEARCH_CAP: 50,

	// The rows of the chooser. Without a search, a tree: countries and
	// cities only expand (they are not choices), a country with one city
	// skips the city level, and only expanded branches are built. With a
	// search, the servers found, flat, each with "Country, City" under it,
	// at most SK_SEARCH_CAP of them.
	skRenderList: function (v) {
		var el = v._srvListEl;
		if (!el)
			return;
		v._srvChosenRow = null;
		dom.content(el, nodes(''));
		// A list that could not be loaded completely says so above whatever it
		// still shows (the last complete one), with the way out next to it.
		if (v._serverError)
			el.appendChild(E('div', { class: 'bw-pool-row is-in bw-srv-error', role: 'alert' }, nodes([
				E('span', { class: 'grow' }, nodes(
					_('The server list could not be loaded: %s').format(v._serverError))),
				E('button', { type: 'button', class: 'cbi-button bw-srv-retry',
					'data-bw-focus': this.skKey(v, 'srv-retry'),
					click: L.bind(function (ev) {
						ev.stopPropagation();
						if (v === this)
							this.refreshServerList();
						else
							this.skRefresh(v);
					}, this) },
					nodes(_('Try again')))
			])));
		var query = (v._srvFilter || '').trim();
		var onlyV6 = v === this && this.requireV6Active();
		var tree = this.skTree(v);
		if (query) {
			var hits = this.skSearch(v, query);
			if (!hits.length) {
				el.appendChild(E('div', { class: 'bw-pool-row is-in' }, nodes(
					_('No servers match "%s".').format(query))));
				return;
			}
			el.appendChild(E('div', { class: 'bw-srv-count' }, nodes(hits.length > this.SK_SEARCH_CAP
				? _('Showing %d of %d').format(this.SK_SEARCH_CAP, hits.length)
				: N_(hits.length, '%d server', '%d servers').format(hits.length))));
			hits.slice(0, this.SK_SEARCH_CAP).forEach(L.bind(function (r) {
				el.appendChild(this.skServerRow(v, r, true));
			}, this));
			return;
		}
		if (!tree.length) {
			// Say which emptiness this is: "No servers" under an active
			// requirement would send the user to widen a filter that is not
			// the problem.
			el.appendChild(E('div', { class: 'bw-pool-row is-in' }, nodes(onlyV6
				? _('No server in this mode forwards IPv6.') : _('No servers.'))));
			return;
		}
		var exp = v._srvExp || (v._srvExp = {});
		tree.forEach(L.bind(function (c) {
			var open = !!exp[c.cc];
			el.appendChild(this.skBranch(v, c.cc, [ this.flagNode(c.cc), ' ', c.name ], c.n, open, false));
			if (!open)
				return;
			var one = c.cities.length === 1;
			c.cities.forEach(L.bind(function (ci) {
				var copen = one || !!exp[ci.key];
				if (!one)
					el.appendChild(this.skBranch(v, ci.key, [ ci.name || '?' ], ci.rows.length, copen, true));
				if (copen)
					ci.rows.forEach(L.bind(function (r) {
						el.appendChild(this.skServerRow(v, r, false, one));
					}, this));
			}, this));
		}, this));
	},

	srvRenderList: function () {
		return this.skRenderList(this);
	},


	// A country or city row: a button that expands it, with its count.
	skBranch: function (v, key, label, count, open, city) {
		return E('div', { class: 'bw-tree-row' + (city ? ' bw-tree-city' : '') }, nodes([
			E('button', { type: 'button', class: 'bw-tree-exp', 'aria-expanded': open ? 'true' : 'false',
				'data-bw-focus': this.skKey(v, 'srv-exp:' + key),
				click: L.bind(function (ev) {
					ev.stopPropagation();
					if (ev.preventDefault)
						ev.preventDefault();
					v._srvExp[key] = !v._srvExp[key];
					// The branch keeps the keyboard, so the next Tab enters what
					// it opened (a rebuild would otherwise drop focus to <body>).
					this.repaintKeepingFocus(v._srvListEl, L.bind(function () { this.skRenderList(v); }, this));
				}, this) }, nodes([
					E('span', { class: 'bw-tree-arw', 'aria-hidden': 'true' }, nodes(open ? '▾' : '▸')),
					E('span', { class: 'bw-tree-name' }, nodes(label))
				])),
			E('span', { class: 'bw-tree-n' }, nodes(String(count)))
		]));
	},

	// A server: a radio with its id ("Country, City" under it in a search),
	// its tags, "Connected now" for this role's live server, and its load
	// where the provider gives one. Picking it only selects it.
	skServerRow: function (v, r, flat, oneCity) {
		var current = this.skCurrentGateway(v);
		var feats = this.declaredFeatures();
		var showV6 = v === this && this.perServerV6() && (this.v6Sel ? this.v6Sel.value
			: (uci.get('burrow', this.instance, 'ipv6_mode') || 'block')) === 'auto';
		var radio = E('input', { type: 'radio', name: 'bw-srv-' + this.skRole(v), value: r.id,
			'data-bw-focus': this.skKey(v, 'srv:' + r.id),
			change: L.bind(function () {
				v._srvTouched = true;
				v._srvDraft = r.id;
				this.skRenderFoot(v);
			}, this),
			click: function (ev) { ev.stopPropagation(); } });
		radio.checked = v._srvDraft === r.id;
		var tags = [];
		var desc = this.describeServer(r);
		if (desc.length)
			tags.push(E('span', { class: 'bw-tagline' }, nodes(desc)));
		(Array.isArray(r.features) ? r.features : []).forEach(L.bind(function (x) {
			if (feats.indexOf(x) >= 0)
				tags.push(E('span', { class: 'bw-tag bw-feat-badge' }, nodes(this.featureInfo(x).badge)));
		}, this));
		if (showV6 && this.relayHasV6(r))
			tags.push(E('span', { class: 'bw-srv-v6',
				title: _('This server forwards IPv6 through the tunnel') }, nodes(_('IPv6'))));
		if (current && this.relayMatches(r, current))
			tags.push(E('span', { class: 'bw-srv-cur' }, nodes('● ' + _('Connected now'))));
		var pool = this.pooled();
		var name = pool ? [ E('span', { class: 'bw-srv-place', title: r.id }, nodes(r.city || this.skPlace(r))) ]
			: [ E('span', { class: 'bw-sid' }, nodes(r.id)) ];
		if (flat)
			name.push(E('span', { class: 'bw-srv-sub' }, nodes([ this.flagNode(r.country), ' ', this.skPlace(r) ])));
		var row = E('label', { class: 'bw-tree-row bw-tree-srv' + (flat ? ' bw-tree-flat' : (oneCity ? ' bw-tree-one' : '')),
			click: function (ev) { ev.stopPropagation(); } }, nodes([
				radio,
				E('span', { class: 'bw-srv-main' }, nodes([
					E('span', { class: 'bw-srv-name' }, nodes(name)),
					tags.length ? E('span', { class: 'bw-srv-meta' }, nodes(tags)) : ''
				])),
				r.load != null ? E('span', { class: 'bw-srv-load', title: _('Server load') }, nodes([
					E('span', { class: 'bw-dot ' + this.srvLoadClass(r.load) }), ' ', _('%d%% load').format(r.load) ])) : ''
			]));
		if (radio.checked)
			v._srvChosenRow = row;
		return row;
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
		// A text field's caret and selection go with it: typing on after
		// the repaint must edit where the user left off.
		var sel = null;
		if (key != null && typeof active.selectionStart == 'number')
			sel = [ active.selectionStart, active.selectionEnd, active.selectionDirection ];
		build();
		if (key == null)
			return;
		var back = container.querySelector &&
			container.querySelector('[data-bw-focus="' + key + '"]');
		if (!back && fallback && fallback.focus)
			back = fallback;
		if (back && back.focus)
			back.focus();
		if (sel && back && back.setSelectionRange) {
			try {
				back.setSelectionRange(sel[0], sel[1], sel[2] || 'none');
			} catch (e) {}
		}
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

	// Why the entry is where it is, when that is worth a sentence: it shares
	// the exit's country, or it could not be chosen near this router. The
	// reason is the one recorded when the entry was picked (the zone it was
	// picked by), not today's settings. Null otherwise.
	entryNote: function (ed) {
		if (ed.same_country) {
			var cname = this.countryLabel(ed.country);
			return (ed.basis === 'chosen')
				? _('The entry and the exit are both in %s: the chosen entry locations leave no other country.').format(cname)
				: _('The entry and the exit are both in %s: no other country has a server for this mode.').format(cname);
		}
		if (ed.basis === 'anywhere')
			return ed.zone
				? _('The entry was picked anywhere outside the exit\'s country: the server list gives no positions to find a near one by.')
				: _('The entry was picked anywhere outside the exit\'s country: this router\'s time zone did not say where it is. Set a time zone named after a place under System to enter near it.');
		return null;
	},

	// A labelled fact. Label and value are separate elements, so the value
	// can ellipsise on its own.
	// Which way each protected network's DNS goes (status dns): [ net,
	// line ] for every entry the page knows how to say.
	dnsPathFacts: function (list) {
		var out = [];
		(Array.isArray(list) ? list : []).forEach(function (d) {
			if (!d || typeof d !== 'object' || typeof d.net !== 'string')
				return;
			var line = null;
			if (d.path === 'provider')
				line = _('the provider\'s resolver %s, through the tunnel; names only the router knows do not resolve')
					.format(String(d.resolver || ''));
			else if (d.path === 'refused')
				line = _('refused until the provider\'s resolver is known');
			else if (d.path === 'off')
				line = _('not touched (VPN DNS off): lookups go wherever the network\'s own settings send them, not necessarily through the tunnel');
			else if (d.path === 'unguarded')
				line = _('not guarded by burrow right now: lookups go wherever the network\'s own settings send them, not necessarily through the tunnel');
			else if (d.path === 'unknown')
				line = _('cannot be told: the firewall\'s rules could not be read');
			else if (d.path === 'redirect') {
				var to = d.target ? String(d.target) : _('the router');
				// Two rules that take it all between them (one for each
				// protocol, as fw4 writes them): both named, one redirect.
				var rules = (Array.isArray(d.rules) ? d.rules : []).filter(function (r) { return typeof r === 'string'; });
				if (rules.length === 2)
					line = (d.target_local === false)
						? _('your firewall rules "%s" and "%s" send it to %s, through the tunnel').format(rules[0], rules[1], to)
						: _('your firewall rules "%s" and "%s" send it to %s; names it does not know itself go wherever it forwards them, not necessarily through the tunnel')
							.format(rules[0], rules[1], to);
				else
					line = (d.target_local === false)
						? _('your firewall rule "%s" sends it to %s, through the tunnel').format(String(d.rule || ''), to)
						: _('your firewall rule "%s" sends it to %s; names it does not know itself go wherever it forwards them, not necessarily through the tunnel')
							.format(String(d.rule || ''), to);
				// A rule that takes the DNS of one protocol only, or of some of
				// the network's hosts only.
				if (d.scope === 'some' && Array.isArray(d.protocols) && d.protocols.length === 1 &&
				    (d.protocols[0] === 'tcp' || d.protocols[0] === 'udp'))
					line = _('over %s only: %s').format(d.protocols[0].toUpperCase(), line);
				else if (d.scope === 'some')
					line = _('for some of its hosts: %s').format(line);
			}
			if (line)
				out.push([ d.net, line ]);
		});
		return out;
	},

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

	// ── the Providers tab: the accounts the user added ───────────────────

	// A list of names in a sentence: "a", "a and b", "a, b and c".
	nameList: function (list) {
		if (list.length < 2)
			return list.join('');
		return _('%s and %s').format(list.slice(0, -1).join(', '), list[list.length - 1]);
	},

	// The order of the Providers tab and of the account choice: accounts
	// that instances use, then the ones ready to use (signed in, or without
	// a sign-in), then the rest, by label within each group. Nothing here
	// knows any provider: the order follows from state alone, however many
	// accounts there are and whichever services they belong to.
	accountRanked: function (ids) {
		var self = this;
		var rank = function (aid) {
			if (self.accountInstances(aid).length)
				return 0;
			var a = self.acct(aid) || {};
			if (self.accountUsable(aid) && ((a.session || {}).logged_in === true || self.caps(a.provider).login === 'none'))
				return 1;
			return 2;
		};
		return (ids || this.accountOrder()).map(function (aid) {
			return { aid: aid, rank: rank(aid), name: String(self.accountLabel(aid)) };
		}).sort(function (a, b) {
			if (a.rank !== b.rank)
				return a.rank - b.rank;
			var c = a.name.localeCompare(b.name);
			return c || (a.aid < b.aid ? -1 : (a.aid > b.aid ? 1 : 0));
		}).map(function (e) { return e.aid; });
	},

	// What the Providers tab says about one account, as data: the light, one
	// short line, the explanation shown in its detail, the actions of its
	// row, and whether it needs the user. A session expiry is not an outage:
	// the tunnels and rotation keep working from the cache, so it stays calm.
	// `removeOnRow`: Remove is the row's own action (an account that cannot
	// be used otherwise), so the detail does not offer it a second time.
	accountStatus: function (aid) {
		var a = this.acct(aid) || {};
		var pid = a.provider || '';
		var p = this.prov(pid) || {};
		var title = this.accountTitle(aid);
		var st = a.session || {};
		var out = { led: 'bw-led-ok', short: '', explain: null, actions: [], attention: false,
			manage: true, removeOnRow: false };
		var signIn = function (lbl, step) {
			return { key: 'login', label: lbl, cls: 'cbi-button cbi-button-apply',
				fn: [ 'showLoginModal', aid, step ] };
		};
		var signOut = { key: 'sign-out', label: _('Sign out'), cls: 'cbi-button cbi-button-remove',
			fn: [ 'confirmLogout', aid ] };
		var remove = { key: 'remove', label: _('Remove'), cls: 'cbi-button cbi-button-remove',
			fn: [ 'confirmRemoveAccount', aid ] };

		// A removal that stopped part of the way: nothing else is possible
		// for this account until it is finished.
		if (a.held) {
			out.led = 'bw-led-bad';
			out.short = _('removal did not finish');
			out.explain = _('This account was being removed when something stopped it. It cannot be used any more; Retry removal finishes the removal.');
			out.actions.push({ key: 'retry-remove', label: _('Retry removal'), cls: 'cbi-button cbi-button-remove',
				fn: [ 'handleRemoveAccount', aid ] });
			out.attention = true;
			out.manage = false;
			return out;
		}
		if (a.available === false || p.unavailable || !p.caps) {
			out.led = 'bw-led-bad';
			out.short = _('provider not installed');
			out.missingProvider = true;
			out.explain = _('The provider package of this account (%s) is not installed or cannot be loaded: %s. Reinstall it to use the account again, or remove the account.')
				.format(pid || '?', a.reason || (p.problems || []).join('; ') || '?');
			out.actions.push(remove);
			out.removeOnRow = true;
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
			var said = this.pluginSummary(aid);
			out.short = said || _('no sign-in needed');
			var act = this.pluginRowAction(aid);
			if (act)
				out.actions.push({ key: 'row-action', label: act.label, cls: 'cbi-button cbi-button-action',
					handler: act.handler });
			return out;
		}
		if (st.logged_in === true) {
			// A session about to end is said ahead of time, with the way to
			// renew it, whatever the provider: past its end the server list
			// cannot be updated nor this router registered again.
			var ending = st.expires_at && (st.expires_at * 1000 - Date.now()) <= this.SESSION_WARN_MS;
			out.short = st.expires_at ? _('signed in, session until %s').format(fmtDay(st.expires_at))
				: _('signed in');
			// The choice of an account names it already: its state there
			// leaves out who is signed in.
			out.brief = out.short;
			if (st.account)
				out.short = st.account + ', ' + out.short;
			// What signing out does not do at the provider (Nord: the token
			// stays valid there), said next to the Sign out button. Said
			// beside other sentences, each stands on a line of its own, so
			// the one about Sign out reads as about Sign out.
			var lines = [];
			var note = this.signOutNote(aid);
			if (ending) {
				out.led = 'bw-led-warn';
				var end = fmtStamp(st.expires_at) || fmtDay(st.expires_at);
				lines.push((st.expires_at * 1000 > Date.now())
					? _('The session ends on %s. Sign in again before then: signing in again keeps the tunnels running. Once it has ended, the tunnels keep running until their keys or credentials expire, since renewing those needs a session. The server list cannot be updated then, and this router cannot register with the provider again.').format(end)
					: _('The session ended on %s. Sign in again: the tunnels keep running until their keys or credentials expire, since renewing those needs a session. The server list cannot be updated, and this router cannot register with the provider again.').format(end));
				out.actions.push(signIn(_('Sign in again'), ''));
			}
			// A sign-in still in progress beside the session (a new code
			// waiting to be confirmed elsewhere): the plugin's action for it
			// and its Cancel come first.
			var also = st.pending_action ? this.statusAction(aid, st.pending_action) : null;
			if (also) {
				out.short += ' · ' + (also.alongside || also.detail || also.label);
				if (also.explain)
					lines.unshift(also.explain);
				out.actions = this.statusActionButtons(also).concat(out.actions);
			}
			out.explain = lines.length ? lines.concat(note ? [ note ] : []).map(function (t) { return E('div', {}, nodes(t)); }) : note;
			out.actions.push({ key: 'update-list', label: _('Update server list'), cls: 'cbi-button',
				fn: [ 'handleRefreshLocations', aid ] });
			out.actions.push(signOut);
			return out;
		}
		out.attention = true;
		// What the provider says the account needs: its action, or, with no
		// session to act on, a sign-in still under way (pending_action:
		// a code waiting to be confirmed elsewhere).
		var pending = (st.action && st.action !== 'login') ? st.action : st.pending_action;
		if (st.action === 'second_factor') {
			out.led = 'bw-led-warn';
			out.short = _('second factor required');
			out.explain = _('The password was accepted. Enter the code from your authenticator to finish signing in.');
			out.actions.push(signIn(_('Enter code'), 'second_factor'));
		} else if (pending && this.statusAction(aid, pending)) {
			var sa = this.statusAction(aid, pending);
			out.led = 'bw-led-warn';
			out.short = sa.detail || sa.label;
			out.explain = sa.explain || null;
			out.actions = out.actions.concat(this.statusActionButtons(sa));
		} else if (st.expires_at && st.expires_at * 1000 <= Date.now()) {
			out.led = 'bw-led-warn';
			out.short = _('session expired');
			out.explain = _('The tunnels keep running, but the server list cannot be updated and this router cannot register with the provider again. Sign in again to restore that.');
			out.actions.push(signIn(_('Sign in again'), ''));
		} else {
			out.led = 'bw-led-bad';
			out.short = _('not signed in');
			out.explain = p.caps.servers_need_login
				? _('%s needs you to sign in to fetch the server list and register this router.').format(title)
				: _('%s needs you to sign in to register this router.').format(title);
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

	// The plugin object of one account: the provider's plugin, once per
	// account, so what a plugin keeps on `this` (its api, its elements, a
	// save in progress) belongs to that account's row alone.
	accountPlugin: function (aid) {
		if (!this.acct(aid))
			return null;
		this._plugins = this._plugins || {};
		if (this._plugins[aid])
			return this._plugins[aid];
		var mod = this.plugin(this.accountProvider(aid));
		if (!mod)
			return null;
		this._plugins[aid] = Object.create(mod);
		return this._plugins[aid];
	},

	// The plugin's short line for an account without a sign-in (WireGuard:
	// how many files are imported), or null.
	pluginSummary: function (aid) {
		var pl = this.accountPlugin(aid);
		if (!pl || typeof pl.summary !== 'function')
			return null;
		try {
			var s = pl.summary(this.accountApi(aid));
			return (typeof s === 'string' && s) ? s : null;
		} catch (e) {
			return null;
		}
	},

	// The plugin's own action for the row of an account without a sign-in
	// (WireGuard: Import), or null: { label, handler }.
	pluginRowAction: function (aid) {
		var pl = this.accountPlugin(aid);
		if (!pl || typeof pl.rowAction !== 'function')
			return null;
		try {
			var a = pl.rowAction(this.accountApi(aid));
			return (a && a.label && typeof a.handler === 'function') ? a : null;
		} catch (e) {
			return null;
		}
	},

	// The Providers tab and, on the Instances tab, the lines about accounts
	// that need the user. Called on every status poll: each row is built
	// once and repaints itself keeping focus, and a plugin's settings block
	// is put into its row once, so a poll never throws away a fetched list
	// or an unsaved choice.
	renderBand: function () {
		this.renderAttention();
		if (!this.provListEl)
			return;
		this._provRows = this._provRows || {};
		var ids = this.accountRanked();
		var rows = ids.map(L.bind(function (aid) {
			var r = this.accountRow(aid);
			this.paintAccountRow(aid, r);
			return r.wrap;
		}, this));
		if (!ids.length) {
			this._provNone = this._provNone || E('p', { class: 'bw-prov-none' });
			dom.content(this._provNone, nodes(this.creatableProviders().length ? _('Nothing added yet.')
				: _('Nothing added yet, and no provider package is installed. Install one (burrow-<provider>) and reload this page.')));
			rows = [ this._provNone ];
		}
		// Rows are kept and only moved when the order changes (an account
		// signed in, or got its first instance). Moving a row takes it out of
		// the page for a moment, which blurs whatever is focused in it; that
		// element is still the same one, so it gets the focus back.
		// The form's account choice says the same states as these rows.
		this.syncFormAccounts();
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

	// One account's row, built once: the head that is repainted, and the
	// detail with its lines, Rename and Remove, and the plugin's settings
	// block.
	accountRow: function (aid) {
		var r = this._provRows[aid];
		if (r)
			return r;
		var pid = this.accountProvider(aid);
		r = { head: E('div', { class: 'bw-prov-row' }),
			lines: E('div', { class: 'bw-prov-lines' }),
			manage: E('div', { class: 'bw-prov-manage' }) };
		var kids = [ r.lines, r.manage ];
		var block = this.accountUsable(aid) ? this.accountSettings(aid) : null;
		if (block && block.node) {
			r.settingsEl = E('div', { class: 'bw-prov-settings' }, nodes([ block.node ]));
			kids.push(r.settingsEl);
			// The settings' own Save and Discard: they write this account's
			// options only, and are there only while something is edited.
			r.saveErr = E('div', { class: 'bw-err hidden', role: 'alert' });
			r.saveBtn = E('button', { class: 'cbi-button cbi-button-save', 'data-bw-focus': 'prov-save',
				click: L.bind(function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					return this.saveProviderSettings(aid);
				}, this) });
			var discard = E('button', { class: 'cbi-button', 'data-bw-focus': 'prov-discard',
				click: L.bind(function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					this.discardProviderSettings(aid);
				}, this) }, nodes(_('Discard')));
			r.saveBtns = [ r.saveBtn, discard ];
			r.saveEl = E('div', { class: 'bw-prov-save hidden' }, nodes([ r.saveErr, r.saveBtn, ' ', discard ]));
			kids.push(r.saveEl);
		}
		r.detail = E('div', { class: 'bw-prov-detail hidden', id: 'bw-prov-detail-' + aid, role: 'region' },
			nodes(kids));
		r.wrap = E('div', { class: 'bw-prov', 'data-account': aid, 'data-provider': pid }, nodes([ r.head, r.detail ]));
		this._provRows[aid] = r;
		return r;
	},

	paintAccountRow: function (aid, r) {
		var s = this.accountStatus(aid);
		var open = !!(this._provOpen || {})[aid];
		var users = this.accountInstances(aid);
		var label = this.accountLabel(aid);
		var pname = this.providerLabel(this.accountProvider(aid));
		var title = this.accountTitle(aid);
		var acts = r.acts = s.actions.map(L.bind(function (a) {
			return E('button', { class: a.cls, 'data-bw-focus': a.key,
				click: a.handler ? L.bind(a.handler, this)
					: ui.createHandlerFn.apply(ui, [ this ].concat(a.fn)) }, nodes(a.label));
		}, this));
		var head = [
			E('button', { type: 'button', class: 'bw-rowbtn bw-prov-exp', 'data-bw-focus': 'exp',
				'aria-expanded': open ? 'true' : 'false', 'aria-controls': 'bw-prov-detail-' + aid,
				click: L.bind(function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					this.setAccountOpen(aid, !(this._provOpen || {})[aid]);
				}, this) }, nodes([
				E('span', { class: 'bw-prov-chev', 'aria-hidden': 'true' }, nodes(open ? '▾' : '▸')),
				E('span', { class: 'bw-led ' + s.led }),
				E('span', { class: 'bw-prov-name' }, nodes(label)),
				// The service, when the label does not name it already: two
				// accounts of one service read as such.
				(pname && String(pname) !== String(label))
					? E('span', { class: 'bw-prov-svc' }, nodes(pname)) : ''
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
		// An account being removed, or whose provider went, has nothing to
		// set: its block and its Save go until it can be used again.
		if (r.settingsEl)
			r.settingsEl.classList.toggle('hidden', !this.accountUsable(aid));
		this.paintProviderSave(aid);
		r.detail.setAttribute('aria-label', _('%s details').format(title));
		if (r.saveBtn)
			dom.content(r.saveBtn, nodes(_('Save settings of %s').format(label)));
		this.repaintKeepingFocus(r.head, function () {
			dom.content(r.head, nodes(head));
		});
		// The detail: what the row's short line cannot say. The account line
		// is the plugin's (plan, paid time), the same as the status card's.
		var lines = [];
		if (s.explain)
			lines.push(E('div', { class: 'bw-prov-line' }, nodes(s.explain)));
		var acct = this.accountFact(aid);
		if (acct)
			lines.push(E('div', { class: 'bw-facts' }, nodes([ this.fact(_('Plan'), acct) ])));
		if (users.length)
			lines.push(E('div', { class: 'bw-facts' }, nodes([ this.fact(_('Instances'), this.nameList(users)) ])));
		this.repaintKeepingFocus(r.lines, function () {
			dom.content(r.lines, nodes(lines));
		});
		// Rename and Remove: what is done to the account itself, kept apart
		// from what the account does.
		var manage = [];
		if (s.manage) {
			manage.push(E('button', { class: 'cbi-button', 'data-bw-focus': 'rename',
				click: ui.createHandlerFn(this, 'showRenameAccountModal', aid) }, nodes(_('Rename'))));
			if (!s.removeOnRow)
				manage.push(E('button', { class: 'cbi-button cbi-button-remove', 'data-bw-focus': 'remove',
					click: ui.createHandlerFn(this, 'confirmRemoveAccount', aid) }, nodes(_('Remove'))));
		}
		r.manage.classList.toggle('hidden', !manage.length);
		this.repaintKeepingFocus(r.manage, function () {
			dom.content(r.manage, nodes(manage));
		});
	},

	// Open or close an account's detail.
	setAccountOpen: function (aid, open) {
		this._provOpen = this._provOpen || {};
		if (open)
			this._provOpen[aid] = true;
		else
			delete this._provOpen[aid];
		var r = (this._provRows || {})[aid];
		if (r)
			this.paintAccountRow(aid, r);
	},

	// From a line on the Instances tab (or a new account) to the account's
	// row: the tab opens, the row's detail opens, and the keyboard lands on
	// the row's first action (Sign in, Enter code, Import, …) or on the row
	// itself.
	openAccount: function (aid) {
		this.showTab('providers', true);
		this.renderBand();
		this.setAccountOpen(aid, true);
		var r = (this._provRows || {})[aid];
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

	// The Instances tab's lines about accounts that need the user before an
	// instance of theirs can work: one per account, with the way there. An
	// account nothing uses is left to the Providers tab.
	renderAttention: function () {
		if (!this.attnEl)
			return;
		var lines = [];
		var addBtn = L.bind(function () {
			return E('button', { class: 'cbi-button cbi-button-add', 'data-bw-focus': 'attn-add',
				click: L.bind(function (ev) {
					if (ev && ev.preventDefault)
						ev.preventDefault();
					this.showTab('providers', true);
					return this.showAddAccountModal();
				}, this) }, nodes(_('Add account')));
		}, this);
		if (!this.providerOrder().length)
			lines.push(E('div', { class: 'alert-message warning bw-attn' }, nodes([
				E('span', { class: 'bw-attn-text' }, nodes(
					_('No provider package is installed. Install one (burrow-<provider>) to connect to a VPN service.')))
			])));
		else if (!this.accountOrder().length)
			lines.push(E('div', { class: 'alert-message warning bw-attn' }, nodes([
				E('span', { class: 'bw-attn-text' }, nodes(
					_('No provider account has been added yet. An instance connects once it has one.'))),
				addBtn()
			])));
		this.accountRanked().forEach(L.bind(function (aid) {
			var users = this.accountInstances(aid);
			if (!users.length)
				return;
			var s = this.accountStatus(aid);
			if (!s.attention)
				return;
			// A process instance whose provider package is gone can neither
			// connect nor be changed: the line says what brings it back.
			var gonePid = s.missingProvider ? this.accountProvider(aid) : null;
			var said = (gonePid && users.some(L.bind(function (n) { return this.instanceProcess(n); }, this)))
				? _('%s: its provider package (burrow-%s) is not installed or cannot be loaded. Install it again, then reload this page; until then %s cannot connect nor be changed.')
					.format(this.accountLabel(aid), gonePid, this.nameList(users))
				: _('%s: %s. Used by %s.').format(this.accountLabel(aid), s.short, this.nameList(users));
			lines.push(E('div', { class: 'alert-message warning bw-attn', 'data-account': aid }, nodes([
				E('span', { class: 'bw-attn-text' }, nodes(said)),
				E('button', { class: 'cbi-button', 'data-bw-focus': 'attn:' + aid,
					click: L.bind(function (ev) {
						if (ev && ev.preventDefault)
							ev.preventDefault();
						this.openAccount(aid);
					}, this) }, nodes(_('Open in Providers')))
			])));
		}, this));
		this.repaintKeepingFocus(this.attnEl, L.bind(function () {
			dom.content(this.attnEl, nodes(lines));
		}, this));
	},

	// The plugin's sentence about what signing out leaves in place at the
	// provider, or null.
	signOutNote: function (aid) {
		var pl = this.accountPlugin(aid);
		return (pl && typeof pl.signOutNote === 'string' && pl.signOutNote) ? pl.signOutNote : null;
	},

	// How far ahead of its end a session is warned of: less than any
	// provider's own renewal ahead of the end (Proton renews five days
	// before), so a session its provider renews by itself is never warned of.
	SESSION_WARN_MS: 3 * 86400 * 1000,

	// The row's buttons for what a plugin's statusAction() answered: its
	// action, then the one that ends what is in progress (`cancel`), each
	// with a handler run on the page.
	statusActionButtons: function (sa) {
		var out = [];
		if (typeof sa.handler === 'function')
			out.push({ key: 'login', label: sa.label, cls: 'cbi-button cbi-button-apply', handler: sa.handler });
		var c = sa.cancel;
		if (c && typeof c === 'object' && c.label && typeof c.handler === 'function')
			out.push({ key: 'status-cancel', label: c.label, cls: 'cbi-button', handler: c.handler });
		return out;
	},

	// A session action the core does not know, as the plugin renders it.
	statusAction: function (aid, action) {
		var pl = this.accountPlugin(aid);
		if (!pl || typeof pl.statusAction !== 'function')
			return null;
		try {
			return pl.statusAction(action, this.accountApi(aid)) || null;
		} catch (e) {
			return null;
		}
	},

	// ── adding, renaming and removing an account ─────────────────────────

	// A label for a new account of `pid` that no account has yet: the
	// service's name, then "<name> 2", "<name> 3", …
	suggestLabel: function (pid) {
		var taken = {};
		this.accountOrder().forEach(L.bind(function (aid) { taken[String(this.accountLabel(aid))] = true; }, this));
		var name = String(this.providerLabel(pid) || pid || '');
		if (!name)
			return '';
		if (!taken[name])
			return name;
		for (var n = 2; n < 100; n++)
			if (!taken[_('%s %d').format(name, n)])
				return _('%s %d').format(name, n);
		return '';
	},

	// The label rules the core applies (burrow.account validate_label), so a
	// mistake costs no round trip: 1 to 32 characters as a person counts
	// them, on one line, and no other account with exactly that label.
	labelProblem: function (label, except) {
		var l = String(label || '').trim();
		var chars = Array.from ? Array.from(l).length : l.length;
		if (!l || chars > 32 || /[\u0000-\u001f\u007f]/.test(l))
			return _('A name is 1 to 32 characters on one line.');
		var clash = this.accountOrder().some(L.bind(function (aid) {
			return aid !== except && String(this.accountLabel(aid)).trim() === l;
		}, this));
		return clash ? _('Another account already has exactly this name.') : null;
	},

	// "Add account": the provider, then the label, then (for a provider with
	// a sign-in) its sign-in at once; for one without (WireGuard), its row
	// opens on the import.
	showAddAccountModal: function () {
		var ids = this.creatableProviders();
		var err = E('div', { class: 'bw-err', role: 'alert' });
		if (!ids.length) {
			ui.showModal(_('Add account'), [
				E('p', {}, nodes(_('No provider package is installed. Install one (burrow-<provider>) and reload this page.'))),
				E('div', { class: 'right' }, nodes([
					E('button', { class: 'cbi-button', click: ui.hideModal }, nodes(_('Close')))
				]))
			]);
			return;
		}
		var sel = E('select', { class: 'cbi-input-select', id: 'bw-add-acct-provider', 'data-bw-focus': 'add-acct-provider' }, nodes(
			(ids.length === 1 ? [] : [ E('option', { value: '' }, nodes(_('Choose a provider'))) ]).concat(
				ids.map(L.bind(function (pid) {
					return E('option', { value: pid }, nodes(this.providerLabel(pid)));
				}, this)))));
		sel.value = (ids.length === 1) ? ids[0] : '';
		var input = E('input', { type: 'text', class: 'cbi-input-text', maxlength: 64, id: 'bw-add-acct-label',
			'aria-describedby': 'bw-add-acct-hint', 'data-bw-focus': 'add-acct-label' });
		// The suggestion follows the provider until the user types a label.
		var typed = false;
		input.value = sel.value ? this.suggestLabel(sel.value) : '';
		input.addEventListener('input', function () { typed = true; });
		sel.addEventListener('change', L.bind(function () {
			if (!typed)
				input.value = sel.value ? this.suggestLabel(sel.value) : '';
		}, this));
		var go = E('button', { class: 'cbi-button cbi-button-add', 'data-bw-focus': 'add-acct-go',
			click: L.bind(function (ev) {
				if (ev && ev.preventDefault)
					ev.preventDefault();
				return this.addAccount(sel, input, err, go);
			}, this) }, nodes(_('Add')));
		ui.showModal(_('Add account'), [
			E('p', {}, nodes(_('An account of a VPN service on this router. Its instances use it to sign in and to fetch servers; you can add several accounts of one service.'))),
			E('div', { class: 'bw-field' }, nodes([ E('label', { for: 'bw-add-acct-provider' }, nodes(_('Provider'))), sel ])),
			E('div', { class: 'bw-field' }, nodes([ E('label', { for: 'bw-add-acct-label' }, nodes(_('Name'))), input,
				E('div', { class: 'cbi-value-description', id: 'bw-add-acct-hint' },
					nodes(_('How this account is shown here, for example Work or Family.'))) ])),
			err,
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				go
			]))
		]);
	},

	addAccount: function (sel, input, err, btn) {
		var pid = sel.value || '';
		var label = String(input.value || '').trim();
		if (!pid) {
			dom.content(err, nodes(_('Choose the provider of this account.')));
			return Promise.resolve();
		}
		var problem = this.labelProblem(label);
		if (problem) {
			dom.content(err, nodes(problem));
			return Promise.resolve();
		}
		if (btn)
			btn.disabled = true;
		var self = this;
		return Promise.resolve(callCreateAccount(pid, label)).then(function (res) {
			self.accountsChanging();
			if (!res || typeof res !== 'object' || res.ok !== true || !res.account || !ACCOUNT_RE.test(res.account.id || ''))
				throw new Error((typeof res === 'number') ? _('the router refused the call (status %d)').format(res)
					: (res && res.error) ? String(res.error) : _('no response'));
			var aid = res.account.id;
			ui.hideModal();
			return self.reloadAccounts().then(function () {
				self.notice(_('Account %s added.').format(self.accountTitle(aid)), 'info', 4000);
				self.openAccount(aid);
				if (self.accountUsable(aid) && self.caps(pid).login !== 'none')
					self.showLoginModal(aid, '');
			});
		}).catch(function (e) {
			// A failed call may still have added it on the router.
			self.accountsChanging();
			dom.content(err, nodes(_('The account was not added: %s').format((e && e.message) || e)));
		}).then(function () {
			if (btn)
				btn.disabled = false;
		});
	},

	showRenameAccountModal: function (aid) {
		if (!this.acct(aid))
			return;
		var err = E('div', { class: 'bw-err', role: 'alert' });
		var input = E('input', { type: 'text', class: 'cbi-input-text', maxlength: 64, id: 'bw-rename-label',
			'data-bw-focus': 'rename-label', value: this.accountLabel(aid) });
		var go = E('button', { class: 'cbi-button cbi-button-save', 'data-bw-focus': 'rename-go',
			click: L.bind(function (ev) {
				if (ev && ev.preventDefault)
					ev.preventDefault();
				return this.renameAccount(aid, input, err, go);
			}, this) }, nodes(_('Rename')));
		ui.showModal(_('Rename %s').format(this.accountTitle(aid)), [
			E('div', { class: 'bw-field' }, nodes([ E('label', { for: 'bw-rename-label' }, nodes(_('Name'))), input ])),
			err,
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				go
			]))
		]);
	},

	renameAccount: function (aid, input, err, btn) {
		var label = String(input.value || '').trim();
		if (label === String(this.accountLabel(aid))) {
			ui.hideModal();
			return Promise.resolve();
		}
		var problem = this.labelProblem(label, aid);
		if (problem) {
			dom.content(err, nodes(problem));
			return Promise.resolve();
		}
		if (btn)
			btn.disabled = true;
		var self = this;
		return Promise.resolve(callRenameAccount(aid, label)).then(function (res) {
			self.accountsChanging();
			if (!res || typeof res !== 'object' || res.ok !== true)
				throw new Error((typeof res === 'number') ? _('the router refused the call (status %d)').format(res)
					: (res && res.error) ? String(res.error) : _('no response'));
			ui.hideModal();
			var a = self.acct(aid);
			if (a)
				a.label = (res.account && typeof res.account.label === 'string') ? res.account.label : label;
			return self.reloadAccounts().then(function () {
				if (self.formHead && self.accountId() === aid)
					dom.content(self.formHead, nodes(_('Settings of %s (%s)').format(self.instance, self.accountTitle(aid))));
			});
		}).catch(function (e) {
			self.accountsChanging();
			dom.content(err, nodes(_('The account was not renamed: %s').format((e && e.message) || e)));
		}).then(function () {
			if (btn)
				btn.disabled = false;
		});
	},

	// The instances that keep an account from being removed, each a way to
	// its form: there it gets another account, or is deleted.
	showAccountInUse: function (aid, names) {
		var title = this.accountTitle(aid);
		ui.showModal(_('%s is in use').format(title), [
			E('p', {}, nodes(_('%s uses this account. Give it another account in its settings, or delete it; then remove the account.')
				.format(this.nameList(names)))),
			E('ul', { class: 'bw-inuse' }, nodes(names.map(L.bind(function (name) {
				return E('li', {}, nodes(E('button', { type: 'button', class: 'cbi-button', 'data-bw-focus': 'inuse:' + name,
					click: L.bind(function (ev) {
						if (ev && ev.preventDefault)
							ev.preventDefault();
						ui.hideModal();
						this.showTab('instances', true);
						return Promise.resolve(this.selectInstance(name))
							.then(L.bind(this.focusFormHeading, this, name));
					}, this) }, nodes(_('Open %s').format(name)))));
			}, this)))),
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', click: ui.hideModal }, nodes(_('Close')))
			]))
		]);
	},

	// Remove asks first. An account instances still use is not removed: the
	// dialog names them instead, each with the way to its form.
	confirmRemoveAccount: function (aid) {
		if (!this.acct(aid))
			return;
		var users = this.accountInstances(aid);
		if (users.length)
			return this.showAccountInUse(aid, users);
		var a = this.acct(aid);
		var title = this.accountTitle(aid);
		var lines = [ E('p', {}, nodes(this.caps(a.provider).login === 'none' || a.available === false
			? _('Everything burrow keeps for %s on this router goes: its settings and what was imported into it. This cannot be undone.').format(title)
			: _('burrow signs out of %s and deletes everything it keeps for it on this router: its settings and its session. This cannot be undone.').format(title))) ];
		ui.showModal(_('Remove %s?').format(title), lines.concat([
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				E('button', { class: 'cbi-button cbi-button-negative', 'data-bw-focus': 'remove-confirm',
					click: L.bind(function () {
						ui.hideModal();
						return this.handleRemoveAccount(aid);
					}, this) }, nodes(_('Remove')))
			]))
		]));
	},

	// The removal itself, and its retry: the core continues a removal that
	// stopped where it stopped. A stop leaves the account held, and its row
	// says so.
	handleRemoveAccount: function (aid) {
		var self = this;
		var title = this.accountTitle(aid);
		var n = this.notice(_('Removing %s…').format(title), 'info');
		return Promise.resolve(callDeleteAccount(aid)).then(function (res) {
			self.accountsChanging();
			self.dismiss(n);
			if (res && typeof res === 'object' && res.code === 'in_use' && Array.isArray(res.instances)) {
				self.showAccountInUse(aid, res.instances.map(String));
			} else if (!res || typeof res !== 'object' || res.ok !== true) {
				self.notice(_('The removal of %s did not finish: %s').format(title,
					(typeof res === 'number') ? _('the router refused the call (status %d)').format(res)
						: (res && res.error) ? String(res.error) : _('no response')), 'error');
			} else {
				self.notice(_('%s is removed.').format(title), 'info', 4000);
				// What the removal could not do away from the router (the
				// session not ended at the service, say), in the core's words.
				var said = Array.isArray(res.notes) ? res.notes.filter(function (t) {
					return typeof t === 'string' && t; }) : [];
				if (said.length)
					self.notice(_('%s is removed, but: %s.').format(title, said.join('; ')), 'warning');
			}
			return self.reloadAccounts();
		}).catch(function (e) {
			self.accountsChanging();
			self.dismiss(n);
			self.notice(_('The removal of %s did not finish: %s').format(title, (e && e.message) || e), 'error');
			return self.reloadAccounts().catch(function () {});
		});
	},

	// ── an account's provider settings ───────────────────────────────────

	// The section that holds the shared options (the cache directory): the
	// backend reads them from `globals` and nowhere else.
	globalsSection: function () {
		return 'globals';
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

	// What a plugin's account block (renderSettings) gets: the account's
	// options (scope 'account'), saved with the Save of its row on the
	// Providers tab. An instance option is not reached from here (get
	// answers nothing, set refuses): it belongs to the instance form,
	// through renderInstanceSettings and instanceApi().
	accountApi: function (aid) {
		var self = this;
		var pid = this.accountProvider(aid);
		return this.pluginApi(aid, function (name) {
			var d = self.optionDecl(pid, name);
			return (d && d.scope === 'account') ? aid : null;
		}, function (name) { self.markProviderDirty(aid, name); }, {
			// set() fills the draft the row's Save sends, by option name.
			set: function (name, v) {
				var d = self._provDraft && self._provDraft[aid];
				if (d)
					d[name] = (v == null) ? '' : String(v);
			},
			// get() reads what is saved: what this page saved since it
			// loaded, which uci in this page does not know, else uci.
			get: function (name) {
				var saved = (self._provSaved || {})[aid] || {};
				return Object.prototype.hasOwnProperty.call(saved, name) ? saved[name] : undefined;
			}
		});
	},

	// The same for the provider's options of the selected instance
	// (renderInstanceSettings): only scope 'instance' ones, only while that
	// instance uses this account, and an edit marks the instance form. The
	// block sits in that form, so it builds its fields with the form's own
	// rows (row()) and lines up with the rest of it.
	instanceApi: function (aid) {
		var self = this;
		var pid = this.accountProvider(aid);
		var api = this.pluginApi(aid, function (name) {
			var d = self.optionDecl(pid, name);
			return (d && d.scope === 'instance' && self.accountId() === aid) ? self.instance : null;
		}, function () { self.markDirty(); });
		api.row = function (labelText, fieldNodes, descText, forId) {
			return self.row(labelText, fieldNodes, descText, forId);
		};
		// The instance's registration as its status says (the core's record:
		// what is connected, not what the form or uci chose), or null.
		api.registration = function () {
			var reg = (self.statusOf(self.instance) || {}).registration;
			return (reg && typeof reg === 'object') ? JSON.parse(JSON.stringify(reg)) : null;
		};
		// Save these options of the instance and register it again with them
		// (reregisterInstance).
		api.reregister = function (values) {
			return self.reregisterInstance(aid, values);
		};
		return api;
	},

	// `section(name)`: where option `name` is read and written, or null when
	// it is out of this hook's reach. `dirty(name)`: what an edit marks.
	// `own`: { set(name, value), get(name) } where set() puts a value and
	// what get() answers first (undefined: ask uci); uci alone when absent.
	pluginApi: function (aid, section, dirty, own) {
		var self = this;
		var pid = this.accountProvider(aid);
		return {
			provider: pid,
			// The account this api is bound to: its calls go to it, and a
			// plugin tells its records apart from another account's by it.
			account: { id: aid, label: this.accountLabel(aid) },
			devices: function () { return callDevices(aid); },
			removeDevice: function (id) {
				return callRemoveDevice(aid, id).then(function (res) {
					return self.registrationChanged([ aid ]).then(function () { return res; });
				});
			},
			refreshSession: function () { return callRefreshSession(aid); },
			// A sign-in step relayed to the provider outside the dialog (a
			// statusAction's cancel), answered as loginApi's login().
			login: function (payload) { return self.loginApi(aid).login(payload); },
			// Drop the sign-in step the page still awaits for this account,
			// whichever dialog asked it: its answer, when it comes, changes
			// nothing (a sign-in cancelled from outside the dialog).
			abandon: function () {
				var rec = self.loginRec(aid);
				if (!rec.inFlight)
					return;
				rec.inFlight = 0;
				if (self.loginShown === aid && self.loginAid === aid)
					self.resumeLoginState();
			},
			// The account's session asked again, and the page redrawn on it.
			reloadSession: function () {
				return callSessionState(aid).catch(function () { return null; }).then(function (st) {
					self.setSession(aid, st);
					self.renderBand();
					self.updateStatusBand();
				});
			},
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
			// True when the value was taken. An option this hook does not own
			// (another scope, or none declared) is refused loudly: false, and
			// a line in the console, never a value that silently goes nowhere.
			set: function (name, v) {
				var sec = section(name);
				if (!sec) {
					if (typeof console !== 'undefined' && console.error)
						console.error('burrow: %s option "%s" is not this settings block\'s to write'.format(pid, name));
					return false;
				}
				if (own)
					own.set(name, v);
				else if (v == null || v === '')
					uci.unset('burrow', sec, pid + '_' + name);
				else
					uci.set('burrow', sec, pid + '_' + name, String(v));
				return true;
			},
			valid: function (name, v) { return self.optionValid(pid, name, v); },
			declaration: function (name) { return self.optionDecl(pid, name); },
			rpc: function (method, args) {
				return callProviderRpc(aid, method, args || {});
			},
			rpcWrite: function (method, args) {
				return callProviderRpcWrite(aid, method, args || {});
			},
			// `name`: the option whose control was edited.
			markDirty: function (name) { if (!self._building) dirty(name); },
			notice: function (t, k, ms) { return self.notice(t, k, ms); },
			repaintKeepingFocus: function (c, b, f) { return self.repaintKeepingFocus(c, b, f); },
			// The account's row on the Providers tab: open its detail (where
			// the settings block is), and redraw it after something its
			// summary() reads has changed.
			openDetails: function () { self.setAccountOpen(aid, true); },
			repaintRow: function () { self.renderBand(); },
			// Whether `node` is on the tab shown, in a window the user can see:
			// what a plugin's own timer asks before it asks the router again.
			onScreen: function (node) {
				var panel = self.tabPanels ? self.tabPanels[self.tab] : null;
				if (!node || !panel || typeof panel.contains !== 'function' || !panel.contains(node))
					return false;
				try {
					if (document.visibilityState === 'hidden')
						return false;
				} catch (e) {}
				return true;
			}
		};
	},

	// The plugin's settings block for one account, built once and kept:
	// cards are repainted on every status poll, and rebuilding the block
	// there would throw away a fetched list and an unsaved choice on a timer.
	accountSettings: function (aid) {
		this._settings = this._settings || {};
		if (Object.prototype.hasOwnProperty.call(this._settings, aid))
			return this._settings[aid];
		var pl = this.accountPlugin(aid);
		var block = null;
		if (pl && typeof pl.renderSettings === 'function') {
			try {
				block = pl.renderSettings(this.accountApi(aid)) || null;
			} catch (e) {
				block = null;
			}
		}
		this._settings[aid] = block;
		return block;
	},

	// ── an account's settings: Save and Discard in its row ───────────────

	// An edit in an account's settings block. It concerns that account
	// only: the instance form is not marked, and the row offers a Save and a
	// Discard of its own. Each edit takes a revision, per option, so a save
	// can tell the edits it sent from the ones made while it ran.
	markProviderDirty: function (aid, name) {
		this._provDirty = this._provDirty || {};
		this._provRev = this._provRev || {};
		this._provEdits = this._provEdits || {};
		var rev = this._provRev[aid] = (this._provRev[aid] || 0) + 1;
		var edits = this._provEdits[aid] = this._provEdits[aid] || {};
		edits[(typeof name === 'string' && name) ? name : '*'] = rev;
		this._provDirty[aid] = true;
		this.paintProviderSave(aid);
	},

	// The account's options edited after revision `since`; an edit the
	// plugin did not name counts for all of them.
	providerEditsSince: function (aid, since) {
		var edits = (this._provEdits || {})[aid] || {};
		var all = (this.caps(this.accountProvider(aid)).options || []).filter(function (o) {
			return o && o.name && o.scope === 'account';
		}).map(function (o) { return o.name; });
		if ((edits['*'] || 0) > since)
			return all;
		return all.filter(function (name) { return (edits[name] || 0) > since; });
	},

	// The row's Save and Discard, shown while its settings have unsaved
	// edits, with the reason a save was refused; both are out of reach while
	// a save runs.
	paintProviderSave: function (aid, problem) {
		var r = (this._provRows || {})[aid];
		if (!r || !r.saveEl)
			return;
		var dirty = !!(this._provDirty || {})[aid];
		var busy = !!(this._provSaving || {})[aid];
		r.saveEl.classList.toggle('hidden', (!dirty && !busy) || !this.accountUsable(aid));
		(r.saveBtns || []).forEach(function (b) { b.disabled = busy; });
		if (problem !== undefined) {
			dom.content(r.saveErr, nodes(problem || ''));
			r.saveErr.classList.toggle('hidden', !problem);
		}
	},

	// Writes this account's settings, and only them: no instance is
	// validated, collected or reconnected. The block's collect() fills a
	// draft of the row's own, which burrow's set_provider_options checks
	// against the provider's declarations and commits on the account's
	// section by itself. Nothing is staged in this browser's uci session, so
	// no other save can carry the draft and a refused one leaves nothing to
	// take back. Its options take effect when the backend next reads them
	// (Proton's client version: the next request).
	saveProviderSettings: function (aid) {
		var block = (this._settings || {})[aid];
		this._provSaving = this._provSaving || {};
		if (!block || this._provSaving[aid] || !this.accountUsable(aid))
			return Promise.resolve();
		var problem = (typeof block.validate === 'function') ? (block.validate() || null) : null;
		if (problem) {
			this.paintProviderSave(aid, problem);
			return Promise.resolve();
		}
		// The edits up to here are what this save sends.
		var rev = (this._provRev || {})[aid] || 0;
		this._provDraft = this._provDraft || {};
		this._provDraft[aid] = {};
		var draft = this._provDraft[aid];
		try {
			if (typeof block.collect === 'function')
				block.collect();
		} finally {
			delete this._provDraft[aid];
		}
		var title = this.accountTitle(aid);
		var self = this;
		this._provSaving[aid] = true;
		this.paintProviderSave(aid, null);
		var sent = Object.keys(draft).length
			? Promise.resolve(callSetProviderOptions(aid, draft))
			: Promise.resolve({ ok: true, options: {} });
		return sent.then(function (res) {
			// A refusal by rpcd itself (no permission, no such method) comes
			// back as a bare status number, not as an answer.
			if (!res || typeof res !== 'object' || res.ok !== true) {
				var why = (typeof res === 'number') ? _('the router refused the call (status %d)').format(res)
					: (res && res.error) ? String(res.error) : _('no response');
				throw new Error(why);
			}
			// An answer for an account removed meanwhile lands nowhere.
			if (!self.acct(aid))
				return;
			// What is saved now, as burrow wrote it: the block's new baseline.
			self._provSaved = self._provSaved || {};
			var saved = self._provSaved[aid] = self._provSaved[aid] || {};
			var written = (res.options && typeof res.options === 'object') ? res.options : draft;
			Object.keys(written).forEach(function (name) {
				saved[name] = (written[name] == null) ? '' : String(written[name]);
			});
			delete self._provSaving[aid];
			// An edit made while this save ran is newer than what was sent:
			// it stays on its control, and the row stays unsaved.
			var newer = self.providerEditsSince(aid, rev);
			self.resetProviderBlock(aid, newer);
			if (!newer.length)
				delete (self._provDirty || {})[aid];
			self.paintProviderSave(aid, null);
			self.notice(_('The settings of %s are saved.').format(title), 'info', 4000);
		}).catch(function (e) {
			delete self._provSaving[aid];
			self.paintProviderSave(aid, _('Save failed: %s').format((e && e.message) ? e.message : e));
		});
	},

	// The block back on what is saved, except the options in `keep`.
	resetProviderBlock: function (aid, keep) {
		var block = (this._settings || {})[aid];
		this._building = true;
		try {
			if (block && typeof block.reset === 'function')
				block.reset(keep || []);
		} finally {
			this._building = false;
		}
	},

	// Puts the account's settings back on what is saved. The draft lived in
	// the row alone, so there is nothing else to take back.
	discardProviderSettings: function (aid) {
		if ((this._provSaving || {})[aid])
			return;
		this.resetProviderBlock(aid, []);
		delete (this._provDirty || {})[aid];
		this.paintProviderSave(aid, null);
	},

	// ── connection status ────────────────────────────────────────────────

	// The action row, gated by state so it never offers something the
	// backend would refuse: nothing but Refresh without a key; only Enable
	// for an instance that is switched off; otherwise Reconnect, Rotate and
	// Disable. "Disable", because the button turns the instance off and the
	// daemon will not bring it back.
	actionButtons: function (st, disp, proc, lacks, gone) {
		var refresh = E('button', { class: 'cbi-button', 'data-bw-focus': 'refresh',
			click: ui.createHandlerFn(this, 'refreshStatus') }, nodes(_('Refresh status')));

		// Reversible, so not drawn like Delete or Sign out.
		var disable = L.bind(function () {
			return E('button', { class: 'cbi-button',
				'data-bw-focus': 'disable',
				title: _('Takes the tunnel down and returns its networks to normal routing; the settings stay, and Enable brings it back'),
				click: ui.createHandlerFn(this, 'handleDisconnect') }, nodes(_('Disable')));
		}, this);

		// A process instance whose provider is not loaded cannot connect,
		// rotate nor be set up: nothing is offered that would only fail.
		// Disable needs no provider (the core stops the engine and gives
		// the networks back), so an enabled one keeps it.
		if (gone)
			return { primary: [ refresh ], secondary: (st.enabled === true) ? [ disable() ] : [] };

		// An expired key registration stops the tunnel until it is renewed,
		// so renewing it is the action, whatever else the state offers. A
		// process tunnel's registration is its credentials.
		if (st.action_required === 'renew_key')
			return {
				primary: [ E('button', { class: 'cbi-button cbi-button-apply',
					'data-bw-focus': 'renew',
					click: ui.createHandlerFn(this, 'handleRenewKey') }, nodes(proc ? _('Refresh credentials') : _('Renew key'))) ],
				secondary: [ refresh ]
			};

		// A process instance starts as a disabled draft with nothing set up:
		// Connect admits its networks, publishes their guards and connects.
		// A first Connect that stopped after its guards leaves it enabled
		// and still not set up, its networks blocked: Connect again. What
		// it still lacks is said instead, while it lacks anything.
		if (!st.configured && proc && !(lacks || []).length)
			return {
				primary: [ E('button', { class: 'cbi-button cbi-button-apply',
					'data-bw-focus': 'connect',
					click: ui.createHandlerFn(this, 'handleConnect') }, nodes(_('Connect'))) ],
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
		// A pooled provider's saved set of one location leaves nothing to
		// rotate to: greyed, saying why, rather than failing when pressed.
		if (!st.fixed) {
			var live = (disp === 'connected' || disp === 'degraded');
			var one = this.savedPoolSingle();
			var rattrs = { class: 'cbi-button', disabled: (!live || one) || null,
				'data-bw-focus': 'rotate',
				click: ui.createHandlerFn(this, 'handleRotateNow') };
			if (one)
				rattrs.title = _('There is one location to use: choose more locations to rotate between them.');
			secondary.push(E('button', rattrs, nodes(_('Rotate now'))));
		}
		secondary.push(disable());

		return {
			primary: [ E('button', { class: 'cbi-button cbi-button-apply',
				'data-bw-focus': 'connect',
				click: ui.createHandlerFn(this, 'handleConnect') }, nodes(_('Reconnect'))) ],
			secondary: secondary
		};
	},

	// The plan line of an account (on its row and on the state card): the
	// plugin's wording when it has one, the plan otherwise.
	accountFact: function (aid) {
		var info = (this._acctInfo || {})[aid];
		if (!info || !this.acct(aid))
			return null;
		var pl = this.accountPlugin(aid);
		if (pl && typeof pl.renderAccount === 'function') {
			try {
				var v = pl.renderAccount(info, this.accountApi(aid));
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

	relayMissingLine: function () {
		return _('The package burrow-relay, which this transport needs, is not installed. Install it (the burrow installation instructions say how), and burrow starts it by itself.');
	},

	// What keeps the relay of an instance from running (status.relay), as
	// the notes of the card: none when it runs without a complaint, or the
	// instance is switched off and nothing is wrong. What the core keeps the
	// tunnel down for now (uplink_wait) comes before the relay's own error,
	// which may be its last failure and long past. A missing package is not
	// past: it is said beside any wait. So is a stop that is not finished,
	// after it: the relay may still run, and nothing here says that it does not.
	relayNotes: function (st) {
		var relay = st.relay || {};
		var running = relay.running === true;
		var error = relay.error ? String(relay.error) : '';
		var held = st.enabled === false ? '' : String((st.uplink_wait || {}).reason || '');
		var stopping = [];
		if (error.indexOf(RELAY_STOPPING) === 0) {
			stopping.push(_('Stopping the relay is not finished: %s. burrow goes on trying.')
				.format(error.slice(RELAY_STOPPING.length)));
			error = '';
		}
		if (held && held.indexOf('transport: ') !== 0)
			return [ _('The tunnel is kept down: %s').format(held) ]
				.concat(error.indexOf(RELAY_MISSING) >= 0 ? [ this.relayMissingLine() ] : [], stopping);
		var why = held ? held.slice('transport: '.length) : error;
		if (why.indexOf(RELAY_MISSING) >= 0)
			return [ this.relayMissingLine() ].concat(stopping);
		if (stopping.length)
			return (why ? [ _('The tunnel is kept down: %s').format(why) ] : []).concat(stopping);
		if (why)
			return [ (running ? _('The relay reports: %s') : _('The relay is not running: %s')).format(why) ];
		return (running || st.enabled === false) ? [] : [ _('The relay is not running.') ];
	},

	updateStatusBand: function () {
		// The form's "Connected now" lines and the entry's help (its time
		// zone) read the same status.
		this.updateLiveLines();
		this.updateHelp();
		if (!this.stateEl)
			return;
		// No instance, no state to show: the instances list says what to do.
		if (!this.instance) {
			this.stateEl.className = 'bw-state';
			dom.content(this.stateEl, nodes([]));
			return;
		}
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
		var aid = st.account || this.accountId();
		var pid = this.accountProvider(aid) || st.provider || '';
		var proc = this.processTunnel(pid);
		// A process instance not set up yet is no fault: it is named as in
		// the instances list, and lit as one switched off.
		if (proc && disp === 'not_configured') {
			title = this.stateInfo(disp).label;
			led = 'bw-led-warn';
		}

		// The header's flexing column: where the tunnel is, in one line,
		// ordered by what identifies it, because at 320px only its beginning
		// is read. With several tunnels it also says which one.
		var head = [];
		if ((this.instances || []).length > 1)
			head.push(this.instance);
		// A pooled provider's place follows; its id says nothing more.
		if (st.gateway && !(this.pooled(pid) && st.location && st.location.country))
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
		if (this.acct(aid) && this.accountOrder().length > 1)
			facts.push(this.fact(_('Account'), this.accountTitle(aid)));
		// Whose traffic this is: a connected tunnel says nothing about a
		// client until it is known which networks go through it.
		if (st.configured !== false && this.instance)
			facts.push(this.fact(_('Networks'), this.instanceNetworks(this.instance) || _('none yet')));
		// The entry of a multi-hop tunnel: where it is, and its server.
		var ed = st.entry ? (st.entry_detail || {}) : null;
		if (ed) {
			var ewhere = this.locationNames(ed.country || '', ed.city || null).filter(Boolean).join(' / ');
			var eflag = ed.country ? this.countryFlag(ed.country) : '';
			var eserver = ewhere ? (eflag ? eflag + ' ' : '') + ewhere + ' (' + st.entry + ')' : st.entry;
			facts.push(this.fact(_('Entry'), ed.basis === 'pinned' ? _('%s, pinned').format(eserver) : eserver));
		}
		// A process tunnel has no handshake: what it has is its last check
		// through the tunnel, its engine and the protection of its networks.
		// A draft has none of them yet. What stops it is said once, in the
		// note below, so the facts do not repeat the reason.
		var pnote = proc ? this.processNote(st) : null;
		if (proc && !(st.configured !== true && st.enabled === false)) {
			var checked = this.fmtChecked((st.liveness || {}).age_seconds);
			if (checked)
				facts.push(this.fact(_('Checked through the tunnel'), checked));
			if (st.engine && typeof st.engine === 'object')
				facts.push(this.fact(_('Engine'), this.engineFact(st.engine, !pnote, st.enabled === false)));
			if (st.protection && typeof st.protection === 'object')
				facts.push(this.fact(_('Protection'), this.protectionFact(st)));
			// A Connect that stopped at the protection, which the router
			// finishes by itself: said after a reload of the page as well.
			if (st.connect_owed === true && st.enabled !== false)
				facts.push(this.fact(_('Connect'), _('not finished yet: burrow finishes connecting by itself once its networks are protected')));
			var dnsLines = this.dnsPathFacts(st.dns);
			dnsLines.forEach(L.bind(function (d) {
				facts.push(this.fact(dnsLines.length > 1 ? _('DNS (%s)').format(d[0]) : _('DNS'), d[1]));
			}, this));
		} else if (!proc) {
			var hs = this.fmtHandshake(st.latest_handshake_seconds);
			if (hs)
				facts.push(this.fact(_('Handshake'), hs));
			if (st.transport && st.transport !== 'udp')
				facts.push(this.fact(_('Transport'), this.transportLabel(st.transport, pid)));
		}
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
		// A choice kept under a pin or a set of one location is not in force.
		if (this.rotationInForce(st))
			facts.push(this.fact(_('Rotation'), this.rotationFact()));
		var reg = st.registration || {};
		if (reg.present && reg.days_left != null)
			facts.push(proc ? this.fact(_('Credentials'), reg.expired ? _('expired')
				: _('expire in %d days').format(reg.days_left))
				: this.fact(_('Key'), reg.expired ? _('expired')
					: _('expires in %d days').format(reg.days_left)));
		if (disp === 'connected') {
			var ipKey = this.instance + '|' + (st.gateway || '');
			if (this.extIp && this.extIp.key === ipKey)
				facts.push(this.fact(_('External IP'), this.extIp.ip));
			else
				this.maybeFetchExternalIp(ipKey);
		}
		// The provider's API last answered only through a tunnel, the
		// uplink not reaching it: said in one line, as a sign-in or a
		// renewal then depends on that tunnel being up.
		var ap = st.api_path;
		if (ap && ap.path === 'tunnel' && ap.via)
			facts.push(this.fact(_('Provider API'), ap.via === (st.instance || this.instance)
				? _('through this tunnel; the uplink did not reach it')
				: _('through the tunnel of %s; the uplink did not reach it').format(ap.via)));
		var acct = aid ? this.accountFact(aid) : null;
		if (acct)
			facts.push(this.fact(_('Plan'), acct));

		// Sentences, not facts: what the card has to say in full because
		// acting on it depends on the wording.
		var notes = [];
		if (st.action_required === 'account_change' && st.account_pending) {
			// A change of account that stopped part of the way: the
			// instance runs nothing until it is finished, and its kill
			// switch, if it has one, keeps its networks offline meanwhile.
			var target = st.account_pending;
			notes.push([ _('The change to %s did not finish.').format(this.acct(target) ? this.accountTitle(target) : target),
				' ', E('button', { class: 'cbi-button cbi-button-apply', 'data-bw-focus': 'finish-change',
					click: L.bind(function (ev) {
						if (ev && ev.preventDefault)
							ev.preventDefault();
						return this.changeAccount(st.instance || this.instance, target);
					}, this) }, nodes(_('Finish'))) ]);
		} else if (st.action_required === 'account_unavailable') {
			notes.push(_('This instance\'s account cannot be used: %s.').format(
				String(((st.session || {}).error) || this.accountStatus(aid).short || '?').replace(/\.$/, '')));
		} else if (st.action_required === 'set_provider' || st.action_required === 'set_account') {
			notes.push(_('This instance has no account. Choose one below and save.'));
		} else if (st.action_required === 'renew_key')
			notes.push(proc ? _('The credentials of this instance have expired, so the tunnel cannot come up. Refresh credentials gets new ones from the provider.')
				: _('The key registration of this instance has expired, so the tunnel cannot come up. Renew key registers it again with the provider.'));
		// What stops a process instance, and what to do about it, with the
		// core's own words below in a quieter line.
		if (pnote)
			notes.push(pnote.detail ? [ pnote.line, E('span', { class: 'bw-srv-sub' }, nodes(pnote.detail)) ] : pnote.line);
		// Only an instance that has, or is set to have, a relay has one.
		if (!proc && st.relay)
			this.relayNotes(st).forEach(function (n) { notes.push(n); });
		// A stored profile the core refuses opens a clean form: saving it
		// again, in the one shape the page writes, is what settles it.
		if (proc && /^profile invalid: /.test(this.engineStop(st)) && this.saveBtn && st.instance === this.instance)
			this.saveBtn.disabled = false;
		// A hop mode with its own caveat says so (Proton: Tor).
		var hopNote = st.hop_mode && this.plugin(pid) && this.plugin(pid).hopModes &&
			this.plugin(pid).hopModes[st.hop_mode] && this.plugin(pid).hopModes[st.hop_mode].statusNote;
		if (hopNote)
			notes.push(hopNote);
		var enote = ed ? this.entryNote(ed) : null;
		if (enote)
			notes.push(enote);
		// The configured entry and the live peer. A previous connection is
		// called up only while the interface is; a rotation would apply the
		// entry too, but runs on its schedule, so Reconnect is what is offered.
		var up = [ 'connected', 'degraded', 'connecting' ].indexOf(st.state) >= 0;
		var pinUnmet = st.entry_pin ? st.entry_pin.unmet : null;
		if (pinUnmet === 'not_applied')
			notes.push(up ? _('The pinned entry is not in use yet; the previous connection is still up. Press Reconnect to apply it.')
				: _('The live configuration does not use the pinned entry. Press Reconnect to apply it.'));
		else if (pinUnmet === 'no_peer')
			notes.push(_('The pinned entry is not in use: nothing is set up to connect yet.'));
		else if (pinUnmet === 'unchecked')
			notes.push(_('Whether the pinned entry %s is in use cannot be checked until the server list can be read.')
				.format(st.entry_pin.server));
		else if (pinUnmet)
			// The last apply or rotation could not use it: nothing connects
			// until it can, or the entry server is Automatic.
			notes.push(_('The pinned entry server %s cannot be used: %s. Nothing connects until it can, or until the entry server is set to Automatic.')
				.format(st.entry_pin.server, pinUnmet));
		// Multihop configured, the live peer still one-hop.
		if (st.entry_missing)
			notes.push(up ? _('Multihop is not in use yet; the previous one-hop connection is still up. Press Reconnect to apply it.')
				: _('The live configuration is still one-hop. Press Reconnect to apply it.'));
		// An instance that routes nothing passes no traffic, connected or
		// not: said plainly, with the way to the controls that change it.
		var rmode = (st.routing || {}).mode;
		var lacks = (proc && st.configured !== true) ? this.draftLacks(this.instance) : [];
		if (lacks.length)
			notes.push([ _('It cannot connect yet: %s.').format(lacks.join('; ')) ].concat(this.instanceNetworks(this.instance) ? [] : [ ' ',
				E('button', { class: 'cbi-button bw-choose-routing', 'data-bw-focus': 'choose-routing',
					click: L.bind(function (ev) {
						if (ev && ev.preventDefault)
							ev.preventDefault();
						var first = this.steerBoxes[Object.keys(this.steerBoxes || {})[0]];
						if (first && first.focus)
							first.focus();
					}, this) }, nodes(_('Choose routing'))) ]));
		else if (this.instance && rmode !== 'manual' && !this.instanceNetworks(this.instance))
			notes.push([ this.noRouteText(((st.routing || {}).networks || []).length > 0, proc), ' ',
				E('button', { class: 'cbi-button bw-choose-routing', 'data-bw-focus': 'choose-routing',
					click: L.bind(function (ev) {
						if (ev && ev.preventDefault)
							ev.preventDefault();
						// A process instance's all-LAN box is disabled: its
						// first network to steer is the control.
						var first = proc ? this.steerBoxes[Object.keys(this.steerBoxes || {})[0]] : this.autoRouting;
						if (first && first.focus)
							first.focus();
					}, this) }, nodes(_('Choose routing'))) ]);
		if (v6note)
			notes.push(v6note);
		// Said only while it is true, and only while IPv6 really is on the
		// tunnel: clients still holding their old address is exactly what a
		// user cannot see from here.
		if (v6.active && v6.clients_settling)
			notes.push(_('Clients are moving to the tunnel address; one that was asleep may take a few minutes.'));
		// From the LAN a working kill switch looks exactly like a broken
		// connection, so it is named whenever it is the reason.
		// A process instance's kill switch is always on: it names the
		// networks it blocks, and only while the core holds them blocked.
		if (proc) {
			if (disp !== 'connected' && !(pnote && pnote.blocked) && this.processBlocked(st))
				notes.push(this.killSwitchLine(this.instance, st));
		} else if (disp !== 'connected' && st.routing && st.routing.killswitch)
			notes.push(_('The kill switch is blocking LAN traffic.'));

		var acts = this.actionButtons(st, disp, proc, lacks, proc && !this.providerLoaded(pid));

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
	loadAccount: function (aid) {
		var self = this;
		aid = aid || this.accountId();
		var a = this.acct(aid);
		if (!a || !a.session || a.session.logged_in !== true)
			return Promise.resolve();
		this._acctInfo = this._acctInfo || {};
		return callAccount(aid).then(function (res) {
			// An answer for an account no longer listed lands nowhere.
			if (!self.acct(aid))
				return;
			self._acctInfo[aid] = (res && res.ok && res.account) ? res.account : null;
			self.updateStatusBand();
			var r = (self._provRows || {})[aid];
			if (r)
				self.paintAccountRow(aid, r);
		}).catch(function () {});
	},

	// After a registration of these accounts came or went (a connect, a key
	// renewal, a move, a delete, a device removed): their plan and device
	// count are asked again, the way a sign-in does, for them alone.
	registrationChanged: function (aids) {
		var self = this, seen = {};
		return Promise.all((aids || []).filter(function (a) {
			if (!a || seen[a] || !self.acct(a))
				return false;
			seen[a] = true;
			return true;
		}).map(function (a) { return self.loadAccount(a); }));
	},

	refreshStatus: function () {
		var self = this;
		var ids = this.accountOrder();
		var inst = this.instance;
		var seq = this.accountsRequest();
		return Promise.all([
			inst ? callStatus(inst).catch(function () { return null; }) : null,
			callInstances().catch(function () { return null; }),
			callAccounts().catch(function () { return null; }),
			Promise.all(ids.map(function (id) {
				return self.accountUsable(id) ? callSessionState(id).catch(function () { return null; }) : null;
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
			// The accounts as they are now (one added or removed elsewhere),
			// unless a newer list or a change came first; a session answer
			// for an account that went meanwhile is dropped.
			self.acceptAccounts(seq, res[2]);
			ids.forEach(function (id, i) {
				if (res[3][i])
					self.setSession(id, res[3][i]);
			});
			self.updateInstancesTable();
			self.updateStatusBand();
			self.renderBand();
			// "Next rotation" is a countdown: recompute it on every tick.
			if (self.rotNextSpan)
				dom.content(self.rotNextSpan, nodes(self.nextRotationText()));
			// An account new to this page gets its session now, not a poll
			// later.
			return Promise.all(self.accountOrder().filter(function (id) {
				return ids.indexOf(id) < 0 && self.accountUsable(id) && !self.acct(id).session;
			}).map(function (id) {
				return callSessionState(id).catch(function () { return null; }).then(function (st) {
					self.setSession(id, st);
				});
			})).then(function (got) {
				if (got.length)
					self.renderBand();
			});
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
		var aid = uci.get('burrow', this.instance, 'account') || '';
		var proc = this.instanceProcess(this.instance);
		// The core connects a process instance on its saved settings: the
		// networks ticked in the form and not saved would not be the ones
		// admitted.
		if (proc && this._dirty) {
			this.notice(_('Save the changes first: Connect uses the saved settings. Save and reconnect saves them and connects.'), 'warning');
			return Promise.resolve();
		}
		var n = this.notice(proc ? _('Connecting. This checks that traffic passes through the tunnel and can take a few seconds.')
			: _('Connecting. This verifies a real WireGuard handshake and can take a few seconds.'), 'info');
		this.forgetExternalIp();
		var pool = this.pooled(), later = null;
		return this.applyAsync(this.instance).then(function (res) {
			self.dismiss(n);
			// An IPv6 refusal is an error, not a passing warning: the user asked
			// for something the servers could not give, and the tunnel is down
			// because of it.
			if (res && res.ipv6_required)
				self.notice(res.error || _('the IPv6 requirement could not be met'), 'error');
			else if (!res || res.error)
				self.notice(self.engineReasonText((res && res.error) || _('apply failed')), 'warning');
			else if (res.state === 'success' && pool)
				later = function () { self.notice(self.connectedText(res.gateway), 'info', 4000); };
			else if (res.state === 'success')
				self.notice(_('Connected via %s.').format(res.gateway || '?'), 'info', 4000);
			else if (res.state === 'partial_failure' && pool)
				later = function () {
					// A pooled gateway's id is no name its users know: with no
					// place for it, the sentence goes without one.
					var place = self.poolPlace(res.gateway);
					self.notice(place ? (proc ? _('The tunnel came up on %s, but no traffic passed through it. Try reconnecting or pick another location.')
						: _('The interface came up on %s, but the server never answered the handshake. Traffic may not pass. Try reconnecting or pick another location.')).format(place)
						: (proc ? _('The tunnel came up, but no traffic passed through it. Try reconnecting or pick another location.')
							: _('The interface came up, but the server never answered the handshake. Traffic may not pass. Try reconnecting or pick another location.')), 'warning');
				};
			else if (res.state === 'partial_failure')
				// The interface is up but no handshake came back (a process
				// tunnel: no traffic passed through it).
				self.notice((proc ? _('The tunnel came up on %s, but no traffic passed through it. Try reconnecting or pick another location.')
					: _('The interface came up on %s, but the server never answered the handshake. Traffic may not pass. Try reconnecting or pick another location.'))
					.format(res.gateway || '?'), 'warning');
			else
				self.notice(res.error || _('the tunnel did not come up'), 'warning');
			return self.refreshStatus().then(function () {
				// A pooled provider's place is read from the status it runs at.
				if (later)
					later();
				return self.registrationChanged([ aid ]);
			});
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

	// Renew the instance's key registration with its provider (a process
	// tunnel's credentials: refresh them), then show what the status says
	// about it now.
	handleRenewKey: function () {
		var self = this;
		var inst = this.instance;
		var aid = uci.get('burrow', inst, 'account') || '';
		// A process tunnel's registration is its credentials.
		var proc = this.instanceProcess(inst);
		var failed = function (why) {
			return (proc ? _('The credentials could not be refreshed: %s') : _('The key could not be renewed: %s')).format(why);
		};
		var n = this.notice(proc ? _('Refreshing the credentials…') : _('Renewing the key registration…'), 'info');
		return callKeyRenew(inst).then(function (res) {
			self.dismiss(n);
			var err = (!res || typeof res !== 'object') ? _('no response')
				: (res.ok === true ? null
					: ((res.error && typeof res.error === 'object') ? res.error.message : res.error) || _('the renewal failed'));
			if (err)
				self.notice(failed(err), 'error');
			else
				self.notice((proc ? _('The credentials of "%s" were refreshed.') : _('The key registration of "%s" was renewed.')).format(inst), 'info', 6000);
			return self.refreshStatus().then(function () { return self.registrationChanged([ aid ]); });
		}).catch(function (e) {
			self.dismiss(n);
			self.notice(failed(e), 'error');
		});
	},

	handleRotateNow: function () {
		var self = this;
		var n = this.notice(_('Rotating…'), 'info');
		var pool = this.pooled();
		return callRotateNow(this.instance).then(function (res) {
			self.dismiss(n);
			if (res && res.error)
				self.notice(self.engineReasonText(res.error), 'warning');
			else if (res && res.skipped)
				self.notice(res.reason || _('nothing to rotate to'), 'info', 4000);
			else if (res && res.server && !pool)
				self.notice(_('Rotated to %s.').format(res.server), 'info', 4000);
			self.forgetExternalIp();
			if (!(pool && res && res.server && !res.error && !res.skipped))
				return self.refreshStatus();
			// A pooled provider's place is read from the status it moved to.
			return self.refreshStatus().then(function () {
				var place = self.poolPlace(res.server);
				self.notice(place ? _('Rotated to %s.').format(place)
					: _('Rotated to another of the chosen locations.'), 'info', 4000);
			});
		}).catch(function (e) {
			self.dismiss(n);
			self.notice(_('Rotation failed: %s').format(e), 'error');
		});
	},

	// ── sections ─────────────────────────────────────────────────────────

	// LuCI's own two-column form markup, so the page lines up with every
	// other LuCI page.
	// `forId`: the control the title names, so a screen reader reads it as
	// the control's name.
	row: function (labelText, fieldNodes, descText, forId) {
		var field = E('div', { class: 'cbi-value-field' }, nodes(fieldNodes));
		if (descText)
			field.appendChild(E('div', { class: 'cbi-value-description' }, nodes(descText)));
		return E('div', { class: 'cbi-value' }, nodes([
			E('label', forId ? { class: 'cbi-value-title', for: forId } : { class: 'cbi-value-title' }, nodes(labelText)),
			field
		]));
	},

	// The account row: always a select. For an instance without an account
	// the choice is part of the form and saved
	// with it; for one that has an account, picking another moves it there
	// through set_instance_account, after a preview of what that changes.
	buildAccountRow: function () {
		var bound = this.boundAccount();
		this.accountSel = null;
		if (!bound && !this.creatableAccounts().length)
			return this.row(_('Account'), [ this.noAccountNote() ]);
		this.accountSel = this.accountSelect(bound || this.formAccount || '', {
			id: 'bw-form-account', 'data-bw-focus': 'form-account',
			change: L.bind(function () { return this.onAccountChoice(this.accountSel.value); }, this)
		}, bound);
		var desc = bound
			? (this.accountUsable(bound) ? _('The account this instance signs in and fetches its servers with. Choosing another shows what changes before anything does.')
				: _('This account cannot be used from this page: its row on the Providers tab says why. Choosing another moves the instance there.'))
			: _('The account this instance signs in and fetches its servers with.');
		return this.row(_('Account'), [ this.accountSel ], desc, 'bw-form-account');
	},

	onAccountChoice: function (aid) {
		var bound = this.boundAccount();
		if (!bound)
			return this.onAccountPick(aid);
		// The select keeps showing the account the instance has until a
		// change is confirmed and done.
		if (this.accountSel)
			this.accountSel.value = bound;
		if (!aid || aid === bound)
			return Promise.resolve();
		return this.changeAccount(this.instance, aid);
	},

	onAccountPick: function (aid) {
		this.formAccount = aid || '';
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

	// ── moving an instance to another account ────────────────────────────

	// Ask the core what the instance's settings become on account `aid`
	// (nothing changes yet), show that, and on "Change account" make the
	// change with the confirmations the plan asked for. Also what finishes
	// a change that stopped part of the way.
	changeAccount: function (inst, aid) {
		var self = this;
		if (this._changing)
			return Promise.resolve();
		this._changing = true;
		return Promise.resolve(callSetInstanceAccount(inst, aid, {}, true)).then(function (res) {
			if (res && typeof res === 'object' && res.ok === true && res.unchanged)
				return null;
			if (res && typeof res === 'object' && (res.ok === true || res.code === 'confirm') && res.plan)
				return self.showAccountChangeModal(inst, aid, res.plan, Array.isArray(res.needs) ? res.needs : []);
			if (self.profileRefusal(res))
				return self.showAccountRefusal(inst, aid, res.problems);
			if (res && typeof res === 'object' && res.code === 'device_limit') {
				self.notice([ _('The change of account was not started: %s').format(String(res.error)), ' ',
					self.devicesLead(aid) ], 'error');
				return null;
			}
			throw new Error((typeof res === 'number') ? _('the router refused the call (status %d)').format(res)
				: (res && res.error) ? String(res.error) : _('no response'));
		}).catch(function (e) {
			self.notice(_('The change of account was not started: %s').format((e && e.message) || e), 'error');
		}).then(function () {
			self._changing = false;
		});
	},

	// The plan in plain sentences: what is kept, dropped and changed, and
	// what needs the user's yes. `plan` is the core's { set, unset, needs }
	// (burrow.account switch_plan); the words are this page's, so they can
	// be translated, and they name the instance's own values.
	planSentences: function (inst, aid, plan, needs) {
		var out = { changes: [], confirms: [] };
		var set = (plan && typeof plan.set === 'object' && plan.set) || {};
		var unset = (plan && Array.isArray(plan.unset)) ? plan.unset : [];
		var title = this.accountTitle(aid);
		var pid = this.accountProvider(aid);
		var oldPid = this.accountProvider(uci.get('burrow', inst, 'account') || '') ||
			uci.get('burrow', inst, 'provider') || '';
		var list = function (v) { return Array.isArray(v) ? v : (v ? [ v ] : []); };
		// A connection type by its name with provider `p` (the target's by
		// default): the one the instance has now is the old provider's.
		var hopName = L.bind(function (id, p) {
			var pl = this.plugin(p || pid);
			return (pl && pl.hopModes && pl.hopModes[id] && pl.hopModes[id].label) || id;
		}, this);
		var names = L.bind(function (codes) {
			return this.nameList(codes.map(L.bind(function (c) {
				var n = this.locationNames(c.length === 2 ? c : c.split('-')[0], c.length === 2 ? null : c);
				return n.filter(Boolean).join(' / ') || c;
			}, this)));
		}, this);

		var pin = uci.get('burrow', inst, 'fixed_server');
		// Rotation stored on was kept, not run, while the server was pinned:
		// with the pin gone it runs again, on the schedule stored with it.
		if (unset.indexOf('fixed_server') >= 0)
			out.changes.push((uci.get('burrow', inst, 'rotation_enabled') === '1'
				? _('The pinned server %s is dropped: a server belongs to one account\'s list. Automatic rotation, kept while the server was pinned, runs again on its schedule.')
				: _('The pinned server %s is dropped: a server belongs to one account\'s list. Rotation can be switched on again afterwards.')).format(pin || ''));
		if (unset.indexOf('entry_fixed_server') >= 0)
			out.changes.push(_('The pinned entry server %s is dropped: a server belongs to one account\'s list.')
				.format(uci.get('burrow', inst, 'entry_fixed_server') || ''));
		if (set.exit_mode === 'locations')
			out.changes.push(_('The exit goes back to chosen locations.'));
		if (set.entry_mode === 'auto')
			out.changes.push(_('The entry goes back to Automatic.'));
		[ [ 'locations', _('locations'), _('Until you pick new ones, any of its servers may be used.') ],
			[ 'entry_locations', _('entry locations'), _('Until you pick new ones, the entry is chosen automatically, near this router.') ]
		].forEach(L.bind(function (w) {
			var had = list(uci.get('burrow', inst, w[0]));
			if (!had.length)
				return;
			var kept = Object.prototype.hasOwnProperty.call(set, w[0]) ? list(set[w[0]])
				: (unset.indexOf(w[0]) >= 0 ? [] : had);
			var dropped = had.filter(function (c) { return kept.indexOf(c) < 0; });
			if (!dropped.length)
				out.changes.push(_('The %s are kept: %s.').format(w[1], names(kept)));
			else if (kept.length)
				out.changes.push(_('The %s keep %s and drop %s, which %s does not offer.').format(w[1],
					names(kept), names(dropped), title));
			else
				out.changes.push(_('The %s (%s) are dropped: %s does not offer them, or has no server list yet.')
					.format(w[1], names(dropped), title) + ' ' + w[2]);
		}, this));
		if (unset.indexOf('country_code') >= 0 || unset.indexOf('city_code') >= 0)
			out.changes.push(_('The country and city chosen in an older version of the settings are cleared.'));
		if (set.hop_mode && !needs.some(function (n) { return n.what === 'hop_mode'; }))
			out.changes.push(_('The connection type becomes %s.').format(hopName(set.hop_mode)));
		if (unset.indexOf('transport') >= 0 && !needs.some(function (n) { return n.what === 'transport'; }))
			out.changes.push(_('The transport goes back to UDP.'));
		// A move to or from a process tunnel names the resolver the core
		// picked; off stays off, and a move to a process tunnel says so, as
		// one might expect it to resolve through its provider.
		var toProc = this.processTunnel(pid || '', null);
		var wasProc = this.processTunnel(oldPid, inst);
		if (set.vpn_dns && set.vpn_dns !== 'off' && (toProc || wasProc))
			out.changes.push(_('The VPN DNS becomes %s, a resolver %s offers.').format(this.dnsName(pid, set.vpn_dns), title));
		else if (set.vpn_dns && set.vpn_dns !== 'off')
			out.changes.push(_('The VPN DNS becomes the resolver %s offers.').format(title));
		else if (!set.vpn_dns && toProc && !wasProc && (uci.get('burrow', inst, 'vpn_dns') || 'off') === 'off')
			out.changes.push(_('The VPN DNS stays off: burrow does not touch the DNS of this instance\'s networks, as on WireGuard.'));
		// What a process tunnel runs with, stored by the change.
		if (set.killswitch === '1')
			out.changes.push(wasProc ? _('The kill switch stays on, as the tunnel ran with it.')
				: _('The kill switch is switched on: the tunnel of %s runs only with it.').format(title));
		if (set.ipv6_mode === 'block')
			out.changes.push(wasProc ? _('IPv6 stays blocked, as the tunnel ran with it.')
				: _('IPv6 is blocked: the tunnel of %s does not carry it.').format(title));
		if (set.routing_table)
			out.changes.push(_('Routing table %s, the interface\'s name, is used: the tunnel of %s needs a table of its own.')
				.format(set.routing_table, title));
		if (oldPid && oldPid !== pid && unset.some(function (o) { return o.indexOf(oldPid + '_') === 0; }))
			out.changes.push(_('This instance\'s own settings for %s are dropped.').format(this.providerLabel(oldPid)));

		needs.forEach(L.bind(function (n) {
			if (n.what === 'hop_mode')
				out.confirms.push(_('%s does not offer the connection type %s. It becomes %s.')
					.format(title, hopName(n.current, oldPid) || n.current, hopName(n.proposed)));
			else if (n.what === 'transport')
				out.confirms.push(_('%s cannot carry this instance over %s, so it goes back to UDP.')
					.format(title, this.transportLabel(n.current, oldPid)));
			else if (n.what === 'require_ipv6')
				out.confirms.push(_('%s cannot carry IPv6 in this connection type, so servers with IPv6 are no longer required.').format(title));
			else if (n.what === 'vpn_dns')
				out.confirms.push(_('%s offers no VPN DNS, so it is turned off: name lookups go to your usual resolver while the tunnel is up.').format(title));
			else
				out.confirms.push(_('%s changes to %s.').format(String(n.what), String(n.proposed)));
		}, this));
		return out;
	},

	// Resolver `id` of provider `pid` by its name, with its addresses when
	// the provider declares them.
	dnsName: function (pid, id) {
		var pl = this.plugin(pid);
		var label = (pl && pl.dns && pl.dns[id]) || id;
		var d = (this.caps(pid).dns || []).filter(function (x) { return x && x.id === id; })[0];
		var addrs = d ? (d.v4 || []).concat(d.v6 || []) : [];
		return addrs.length ? _('%s (%s)').format(label, addrs.join(', ')) : label;
	},

	// What settles problem `why` of a refused move (burrow.tunnel
	// validate_profile, one sentence each): the control that holds it and
	// where it is, or the core's sentence itself when it is none of these.
	// `inst`: the instance moved.
	refusalRemedy: function (inst, why) {
		var iface = uci.get('burrow', inst, 'interface') || ('pv_' + inst);
		var stored = uci.get('burrow', inst, 'routing_table') || '';
		var nets = ((this.statusOf(inst) || {}).routing || {}).networks;
		// Labels of burrow's own controls and LuCI's menus, each its own
		// msgid: a translation follows the label it names.
		var adv = _('Advanced settings'), routing = _('Traffic routing'), steered = _('Steered networks');
		var ifaces = _('Network') + ' → ' + _('Interfaces');
		// An empty field means the interface's name: worth saying only where
		// that name is neither the table refused nor one of the router's own.
		var clearable = function (t) {
			return iface !== t && [ 'main', 'local', 'default', 'unspec' ].indexOf(iface) < 0;
		};
		var table = [
			[ /^automatic routing\b/, function () {
				return _('Untick "%s" under %s: this tunnel carries only the networks ticked under %s.')
					.format(_('Route all LAN traffic through the VPN'), routing, steered); } ],
			[ /\bsource network\b/, function () {
				// No row to tick where the router has no network to steer.
				if (Array.isArray(nets) && !nets.length)
					return _('This router has no network to steer through it yet: add one under %s, then tick it under %s, in %s.')
						.format(ifaces, steered, routing);
				return _('Tick at least one network under %s, in %s.').format(steered, routing); } ],
			[ /^routing table (\S+) is one of the router's own tables/, function (m) {
				return (clearable(m[1])
					? _('Routing table %s is one of the router\'s own: enter a table of its own under %s, or leave the field empty to use the interface\'s name, %s.')
					: _('Routing table %s is one of the router\'s own: enter a table of its own under %s.')).format(m[1], adv, iface); } ],
			[ /^routing table (\S+) is also used by instance (\S+)/, function (m) {
				if (stored === '')
					return _('Routing table %s, the interface\'s name, is also used by instance %s: enter a table of its own under %s.')
						.format(m[1], m[2], adv);
				return (clearable(m[1])
					? _('Routing table %s is also used by instance %s: enter a table of its own under %s, or leave the field empty to use the interface\'s name, %s.')
					: _('Routing table %s is also used by instance %s: enter a table of its own under %s.')).format(m[1], m[2], adv, iface); } ],
			[ /^a routing table of its own is needed/, function () {
				return _('Enter a routing table of its own under %s.').format(adv); } ],
			[ /^nohostroute\b/, function () {
				return _('Its interface %s has "%s" set: clear it in that interface\'s settings under %s.')
					.format(iface, _('No Host Routes'), ifaces); } ],
			[ /^routes or rules of your own on interface (\S+)/, function (m) {
				return _('Interface %s has routes or rules of your own: remove them under %s.')
					.format(m[1], _('Network') + ' → ' + _('Routing')); } ]
		];
		for (var i = 0; i < table.length; i++) {
			var m = table[i][0].exec(why);
			if (m)
				return table[i][1](m);
		}
		return null;
	},

	// A move the core refused for the instance's profile: what to change,
	// and where, one item per problem it named, each with its own words
	// below. Nothing was changed, and nothing is offered but closing.
	showAccountRefusal: function (inst, aid, problems) {
		var title = this.accountTitle(aid);
		var items = problems.filter(function (p) { return typeof p === 'string' && p; }).map(L.bind(function (p) {
			var fix = this.refusalRemedy(inst, p);
			return E('li', {}, nodes(fix ? [ fix, E('div', { class: 'bw-srv-sub' }, nodes(p)) ] : p));
		}, this));
		ui.showModal(_('%s cannot move to %s yet').format(inst, title), [
			E('p', {}, nodes(_('The tunnel of %s runs only in one shape, and this instance is set up otherwise. Nothing was changed. Change these first, save, then choose the account again:').format(title))),
			E('ul', { class: 'bw-plan' }, nodes(items)),
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', 'data-bw-focus': 'change-cancel', click: ui.hideModal }, nodes(_('Close')))
			]))
		]);
	},

	// Whether instance `inst` is enabled as the router has it: the status
	// the page polls (the core's read of `enabled`, refreshed after every
	// Connect, Enable and Disable), else the page's copy of the
	// configuration, which only a reload brings up to date.
	storedOn: function (inst) {
		var st = this.statusOf(inst);
		if (st && typeof st.enabled === 'boolean')
			return st.enabled;
		return uci.get('burrow', inst, 'enabled') === '1';
	},

	// Whether answer `res` is a move refused for the instance's profile:
	// a refusal naming its problems (burrow.account set_instance_account
	// answers them only so, at stage 0, nothing changed).
	profileRefusal: function (res) {
		return !!(res && typeof res === 'object' && res.ok !== true && Array.isArray(res.problems) &&
			res.problems.some(function (p) { return typeof p === 'string' && p; }));
	},

	showAccountChangeModal: function (inst, aid, plan, needs) {
		var title = this.accountTitle(aid);
		var st = this.statusOf(inst) || {};
		var say = this.planSentences(inst, aid, plan, needs);
		var from = uci.get('burrow', inst, 'account') || '';
		var lines = [];
		lines.push(E('p', {}, nodes(this.acct(from)
			? _('%s moves from %s to %s.').format(inst, this.accountTitle(from), title)
			: _('%s moves to %s.').format(inst, title))));
		var reg = st.registration || {};
		// What it has now is the old provider's kind; what it gets, the new
		// one's.
		var wasProc = this.processTunnel(this.accountProvider(from) || '', inst);
		var toProc = this.processTunnel(this.accountProvider(aid) || '', null);
		if (reg.present)
			lines.push(E('p', {}, nodes((toProc
				? (wasProc ? _('Its credentials are taken off the old account, and %s gives it its own at the next connection.')
					: _('Its key is taken off the old account, and %s gives it credentials of its own at the next connection.'))
				: (wasProc ? _('Its credentials are taken off the old account, and its key is registered with %s at the next connection.')
					: _('Its key is taken off the old account and registered with %s at the next connection.'))).format(title))));
		// The target's devices as its provider counted them for this preview.
		var devs = plan && plan.devices;
		if (devs && devs.max != null)
			lines.push(E('p', { class: 'bw-move-devices' }, nodes(_('%s: %s.').format(title, this.devicesText(devs)))));
		if (say.changes.length)
			lines.push(E('ul', { class: 'bw-plan' }, nodes(say.changes.map(function (t) {
				return E('li', {}, nodes(t));
			}))));
		if (say.confirms.length)
			lines.push(E('div', { class: 'alert-message warning bw-plan-confirm' }, nodes([
				E('p', {}, nodes(_('Changing the account also means:'))),
				E('ul', { class: 'bw-plan' }, nodes(say.confirms.map(function (t) { return E('li', {}, nodes(t)); })))
			])));
		// What happens between the switch and the next connection. Enabled is
		// what the core reads: '1', and nothing else. Until the apply the page
		// starts after the change, the protection in force is the one before
		// it: a process tunnel's guards stay, a WireGuard instance has its
		// stored kill switch. The kill switch the change stores is in force
		// from that apply on.
		var storedKs = uci.get('burrow', inst, 'killswitch');
		var ks = (plan && plan.set && plan.set.killswitch) || storedKs;
		if (this.storedOn(inst))
			lines.push(E('p', {}, nodes((wasProc || storedKs === '1')
				? _('Until %s connects, the kill switch keeps this instance\'s networks offline.').format(title)
				: (ks === '1'
					? _('Until the change is applied, this instance\'s networks use your internet connection without the VPN; from then until %s connects, the kill switch keeps them offline.')
					: _('Until %s connects, this instance\'s networks use your internet connection without the VPN.')).format(title))));
		if (this.accountStatus(aid).attention)
			lines.push(E('p', {}, nodes(_('%s: %s. Settle that on the Providers tab, or the instance cannot connect.')
				.format(title, this.accountStatus(aid).short))));
		if (this._dirty && inst === this.instance)
			lines.push(E('p', {}, nodes(_('Your unsaved changes in this form are discarded.'))));
		var confirm = {};
		needs.forEach(function (n) { confirm[n.what] = n.proposed; });
		var extra = this.dialogExtra('move', inst);
		if (extra)
			lines = lines.concat(extra.nodes);
		var go = E('button', { class: 'cbi-button cbi-button-apply', 'data-bw-focus': 'change-go',
			click: L.bind(function () {
				ui.hideModal();
				return this.doAccountChange(inst, aid, confirm, (plan && plan.notes) || [], extra);
			}, this) }, nodes(_('Change account')));
		if (extra)
			extra.confirms(go, _('Change account'));
		ui.showModal(_('Move %s to %s?').format(inst, title), lines.concat([
			E('div', { class: 'right' }, nodes([
				E('button', { class: 'cbi-button', 'data-bw-focus': 'change-cancel', click: ui.hideModal }, nodes(_('Cancel'))),
				' ',
				go
			]))
		]));
	},

	// The change itself. On success the form is rebuilt from what the core
	// wrote and, for an enabled instance, an apply brings the tunnel up on
	// the new account. A change that stopped part of the way says where; the
	// state card then offers Finish.
	// `previewed`: the notes of the plan the dialog showed; what the change
	// answers beyond them (the old device left on the old account, say) is
	// said after it.
	// `extra`: what the question's plugin line asked for (dialogExtra), run
	// once the core has made the change.
	doAccountChange: function (inst, aid, confirm, previewed, extra) {
		var self = this;
		var moved = false;
		var title = this.accountTitle(aid);
		var from = uci.get('burrow', inst, 'account') || '';
		// The change never touches `enabled`. The page's copy of it is the
		// one it loaded, and Connect, Enable, Save and Disable change it on
		// the router only: it is read again once the reload below brings
		// the copy up to date, and until then taken from the status.
		var on = this.storedOn(inst);
		var asked = false;
		var n = this.notice(_('Moving %s to %s…').format(inst, title), 'info');
		this.pauseStatusPoll();
		return Promise.resolve(callSetInstanceAccount(inst, aid, confirm || {}, false)).then(function (res) {
			self.dismiss(n);
			asked = true;
			if (res && typeof res === 'object' && res.code === 'confirm' && res.plan) {
				asked = false;
				// The plan changed since the preview (a list arrived, say):
				// it is shown again rather than confirmed blindly.
				self.resumeStatusPoll();
				return self.showAccountChangeModal(inst, aid, res.plan, Array.isArray(res.needs) ? res.needs : []);
			}
			var ok = res && typeof res === 'object' && res.ok === true;
			moved = ok;
			var why = (typeof res === 'number') ? _('the router refused the call (status %d)').format(res)
				: (res && res.error) ? String(res.error) : _('no response');
			// A refusal at stage 0 (the target's device limit, a reload owed,
			// the target gone) changed nothing; a later stage left the change
			// part done, and the state card offers to finish it.
			if (self.profileRefusal(res))
				self.showAccountRefusal(inst, aid, res.problems);
			else if (!ok && res && typeof res === 'object' && res.stage === 0)
				self.notice(res.code === 'device_limit'
					? [ _('The account of %s was not changed: %s').format(inst, why), ' ', self.devicesLead(aid) ]
					: _('The account of %s was not changed: %s').format(inst, why), 'error');
			else if (!ok)
				self.notice(_('The change of account did not finish: %s').format(why), 'error');
			uci.unload('burrow');
			return uci.load('burrow').then(function () {
				on = uci.get('burrow', inst, 'enabled') === '1';
				if (inst === self.instance) {
					self.formAccount = self.defaultFormAccount();
					self._dirty = false;
					if (self.saveBtn)
						self.saveBtn.disabled = true;
					if (self.discardBtn)
						self.discardBtn.disabled = true;
					self.formTicket();
					return self.ensureLocations().then(function (current) {
						if (current && inst === self.instance)
							dom.content(self.formNode, nodes(self.buildFormSections()));
					});
				}
			}).catch(function (e) {
				// A change made is applied whatever the form does: that apply
				// puts the protection the change stored in force.
				if (!ok)
					throw e;
				self.notice(_('The form could not be shown again: %s').format((e && e.message) || e), 'warning');
			}).then(function () {
				// Nor does a status that cannot be read now stop that apply.
				return Promise.resolve().then(function () {
					self.resumeStatusPoll();
					return self.refreshStatus();
				}).catch(function (e) {
					if (!ok)
						throw e;
				});
			}).then(function () {
				if (!ok)
					return;
				self.notice(on ? _('%s now uses %s. Connecting…').format(inst, title)
					: _('%s now uses %s.').format(inst, title), 'info', 5000);
				var shown = Array.isArray(previewed) ? previewed : [];
				var more = Array.isArray(res.notes) ? res.notes.filter(function (t) {
					return typeof t === 'string' && t && shown.indexOf(t) < 0; }) : [];
				if (more.length)
					self.notice(_('%s now uses %s, but: %s.').format(inst, title, more.join('; ')), 'warning');
				if (!on)
					return;
				if (inst === self.instance)
					self.forgetExternalIp();
				return self.applyAsync(inst).then(function (r) {
					// A pooled provider's place is read from the status it runs at.
					if (r && r.state === 'success' && self.pooled(self.accountProvider(aid)))
						return self.refreshStatus().then(function () {
							self.notice(self.connectedText(r.gateway), 'info', 4000);
						});
					if (r && r.state === 'success')
						self.notice(_('Connected via %s.').format(r.gateway || '?'), 'info', 4000);
					else
						self.notice(_('Could not connect: %s').format(self.engineReasonText((r && r.error) || _('unknown error'))), 'warning');
					return self.refreshStatus();
				});
			});
		}).then(function (r) {
			// Whatever part of it went through: a device may have gone from
			// the account left and come on the one joined.
			if (asked)
				return self.registrationChanged([ from, aid ]).then(function () {
					return (moved && extra && typeof extra.after === 'function') ? extra.after() : null;
				}).then(function () { return r; });
			return r;
		}).catch(function (e) {
			self.dismiss(n);
			self.resumeStatusPoll();
			self.notice(_('The change of account did not finish: %s').format((e && e.message) || e), 'error');
			return self.refreshStatus();
		});
	},

	buildConnection: function () {
		var pid = this.providerId();
		var aid = this.accountId();
		var accountRow = this.buildAccountRow();
		// The persisted state is read here rather than in render(), because
		// the whole form is rebuilt on discard and must start from uci again.
		this.hopValue = uci.get('burrow', this.instance, 'hop_mode') || '';
		this._serverChosen = uci.get('burrow', this.instance, 'fixed_server') || '';
		this.poolEntries = [];
		this.hopSeg = null;
		this.hopButtons = {};
		this.transportSel = null;
		this.poolChips = null;
		this.srvTrigger = null;
		this.entryPool = null;
		this.entrySrv = null;
		this.srvRow = null;
		this.poolRow = null;
		this.entryRow = null;
		this.exitMode = null;
		this.entryMode = null;
		this.entryGroup = null;
		this.exitGroup = null;
		this.hopRoute = null;

		if (!pid || !this.accountUsable(aid)) {
			return E('fieldset', { class: 'cbi-section' }, nodes([
				E('legend', {}, nodes(_('Connection'))),
				E('div', { class: 'cbi-section-node' }, nodes([
					accountRow,
					this.row('', [ E('span', { class: 'bw-inline-note' },
						nodes(this.acct(aid) ? _('Locations and servers appear once this account can be used.')
							: _('Choose the account first; its locations and servers appear then.'))) ])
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
			'aria-label': _('Add an exit location'),
			click: L.bind(function (ev) {
				ev.preventDefault();
				ev.stopPropagation();
				this.poolOpenPanel();
			}, this) }, nodes('+ ' + _('Add a location')));
		this.poolPanel = E('div', { class: 'bw-pool-panel bw-pool-acc hidden' });
		this.poolWrap = E('div', { class: 'bw-pool-wrap' }, nodes([ this.poolTrigger, this.poolPanel ]));

		this.srvTrigger = E('button', { type: 'button', class: 'cbi-button bw-pool-trigger bw-srv-trigger',
			'data-bw-focus': 'srv-trigger',
			click: L.bind(function (ev) {
				ev.preventDefault();
				ev.stopPropagation();
				this.srvOpenPanel();
			}, this) });
		this.srvPanel = E('div', { class: 'bw-pool-panel bw-srv-panel hidden' });
		this.srvWrap = E('div', { class: 'bw-pool-wrap' }, nodes([ this.srvTrigger, this.srvPanel ]));

		// How the exit is chosen, saved as `exit_mode`: Chosen locations
		// (`locations`) or a Specific server (`fixed_server`, which turns
		// rotation off). Only the chosen mode is in effect; the other's value
		// is kept, so switching back finds it. A configuration from before
		// exit_mode reads as the backend reads it (burrow.common
		// load_settings): a pin is a specific server.
		//
		// A pooled provider's server is a location: there is no server of
		// its own to pin. An instance that has one pinned from an earlier
		// version shows it as a pinned location, and can switch back.
		var stored = uci.get('burrow', this.instance, 'exit_mode');
		var exitValue = ({ locations: 'chosen', server: 'server' })[stored] ||
			(this._serverChosen ? 'server' : 'chosen');
		var pool = this.pooled();
		var exitOpts = [ E('option', { value: 'chosen' }, nodes(_('Chosen locations'))) ];
		if (!pool || exitValue === 'server')
			exitOpts.push(E('option', { value: 'server' }, nodes(pool ? _('Pinned location') : _('Specific server'))));
		this.exitMode = E('select', { class: 'cbi-input-select', id: 'bw-exit-mode', 'data-bw-focus': 'exit-mode',
			change: L.bind(function () {
				this.updateExitMode();
				this.markDirty();
			}, this) }, nodes(exitOpts));
		this.exitMode.value = exitValue;
		// One choice is no choice: the line under it says how it picks.
		if (exitOpts.length === 1)
			this.exitMode.classList.add('hidden');

		this.hopRoute = E('div', { class: 'bw-route' });
		this.entryGroup = this.buildEntryGroup();
		this.exitGroup = this.buildExitGroup();

		var transportRow = this.buildTransport();

		// Initial repaint: the same hooks a user edit would trigger.
		this.updateHopNote();
		this.updateTransport();
		this.rebuildPoolWidget();
		this.refreshServerList();
		this.updateGroups();
		this.updateExitMode();

		var rows = [ accountRow ];
		if (modes.length > 1)
			rows.push(this.row(_('Hop mode'), [ this.hopSeg, this.hopRoute, this.hopNote ]));
		if (transportRow)
			rows.push(transportRow);
		rows = rows.concat(this.entryGroup.nodes, this.exitGroup.nodes);

		return E('fieldset', { class: 'cbi-section' }, nodes([
			E('legend', {}, nodes(_('Connection'))),
			E('div', { class: 'cbi-section-node' }, nodes(rows))
		]));
	},

	// A group of the Connection section, in the order traffic takes: a
	// heading, the Selection row with a line of help (more behind "?"), the
	// row of each mode, of which only the active one shows, and the server
	// the tunnel uses now. `modeRows` is [ { mode, row } ].
	buildGroup: function (key, select, modeRows) {
		var g = { key: key, select: select, modeRows: modeRows };
		g.title = E('span', { class: 'bw-grp-title' });
		g.sub = E('small', {});
		g.head = E('h3', { class: 'bw-grp' }, nodes([ g.title, g.sub ]));
		g.helpText = E('span', {});
		g.more = E('div', { class: 'bw-more hidden' });
		g.q = E('button', { type: 'button', class: 'bw-q', 'aria-expanded': 'false',
			'data-bw-focus': key + '-more',
			click: L.bind(function (ev) {
				if (ev && ev.preventDefault)
					ev.preventDefault();
				var open = g.q.getAttribute('aria-expanded') !== 'true';
				g.q.setAttribute('aria-expanded', open ? 'true' : 'false');
				g.more.classList.toggle('hidden', !open);
			}, this) }, nodes('?'));
		// One choice is no choice: the select is hidden, and so is its title.
		g.selRow = this.row(select.classList.contains('hidden') ? '' : _('Selection'), [ select,
			E('div', { class: 'bw-help' }, nodes([ g.q, g.helpText ])), g.more ], null, select.id);
		g.live = E('div', { class: 'bw-live' });
		g.nodes = [ g.head, g.selRow ].concat(modeRows.map(function (m) { return m.row; })).concat([ g.live ]);
		return g;
	},

	// Where the tunnel enters, for a hop mode whose entry server the core
	// selects (contract: hop mode entry 'select'). One choice, saved as
	// `entry_mode`: Automatic (near this router, by its time zone), Chosen
	// locations (`entry_locations`, in the same location picker as the exit's,
	// with a state of its own: this.entryPool, see pkKey), or a Specific
	// server (`entry_fixed_server`, in the same chooser as the exit's, with
	// its own state: this.entrySrv, see skKey). Only the chosen mode is in
	// effect; the others' values are kept, so switching back finds them. A
	// configuration from before entry_mode reads as the backend reads it
	// (burrow.common load_settings).
	buildEntryGroup: function () {
		var saved = uci.get('burrow', this.instance, 'entry_locations') || [];
		if (typeof saved === 'string')
			saved = saved.length ? [ saved ] : [];
		var pin = uci.get('burrow', this.instance, 'entry_fixed_server') || '';
		var stored = uci.get('burrow', this.instance, 'entry_mode');
		var mode = ({ auto: 'auto', locations: 'chosen', server: 'server' })[stored] ||
			(pin ? 'server' : (saved.length ? 'chosen' : 'auto'));
		this.entryMode = E('select', { class: 'cbi-input-select', id: 'bw-entry-mode', 'data-bw-focus': 'entry-mode',
			change: L.bind(function () {
				this.updateEntryMode();
				this.markDirty();
			}, this) }, nodes([
			E('option', { value: 'auto' }, nodes(_('Automatic (near this router)'))),
			E('option', { value: 'chosen' }, nodes(_('Chosen locations'))),
			E('option', { value: 'server' }, nodes(_('Specific server')))
		]));
		this.entryMode.value = mode;

		var ep = this.entryPool = { pkPrefix: 'entry-', pkV6: false, poolEntries: [] };
		saved.forEach(L.bind(function (code) {
			var e = this.poolResolve(code);
			if (e)
				ep.poolEntries.push(e);
		}, this));
		ep.poolChips = E('div', { class: 'bw-pool' });
		ep.poolCount = E('span', { class: 'bw-pool-count' });
		ep.poolNote = E('div', { class: 'cbi-value-description' });
		ep.poolTrigger = E('button', { type: 'button', class: 'cbi-button bw-pool-trigger',
			'data-bw-focus': 'entry-add', 'aria-label': _('Add an entry location'),
			click: L.bind(function (ev) {
				ev.preventDefault();
				ev.stopPropagation();
				this.pkOpenPanel(ep);
			}, this) }, nodes('+ ' + _('Add a location')));
		ep.poolPanel = E('div', { class: 'bw-pool-panel bw-pool-acc hidden' });
		ep.poolWrap = E('div', { class: 'bw-pool-wrap' }, nodes([ ep.poolTrigger, ep.poolPanel ]));
		ep.poolRow = this.row(_('Entry locations'), [ E('div', {}, nodes([ ep.poolChips ])), ep.poolWrap, ep.poolNote ]);

		var es = this.entrySrv = { skPrefix: 'entry-', _serversReq: 0, _srvOpen: false, _serverChosen: pin };
		es.srvTrigger = E('button', { type: 'button', class: 'cbi-button bw-pool-trigger bw-srv-trigger',
			'data-bw-focus': 'entry-srv-trigger',
			click: L.bind(function (ev) {
				ev.preventDefault();
				ev.stopPropagation();
				this.skOpenPanel(es);
			}, this) });
		es.srvPanel = E('div', { class: 'bw-pool-panel bw-srv-panel hidden' });
		es.srvWrap = E('div', { class: 'bw-pool-wrap bw-entry-srv' }, nodes([ es.srvTrigger, es.srvPanel ]));
		es.srvRow = this.row(_('Entry server'), [ es.srvWrap ]);

		var g = this.buildGroup('entry', this.entryMode,
			[ { mode: 'chosen', row: ep.poolRow }, { mode: 'server', row: es.srvRow } ]);
		// The Selection row stands for the group: entryIs() asks whether it
		// is on screen.
		this.entryRow = g.selRow;
		return g;
	},

	// The exit (the one server of a mode whose entry is not selected): the
	// view's own picker and chooser.
	buildExitGroup: function () {
		this.poolRow = this.row(_('Exit locations'), [ E('div', {}, nodes([ this.poolChips ])), this.poolWrap, this.poolNote ]);
		this.srvRow = this.row(_('Exit server'), [ this.srvWrap ]);
		return this.buildGroup('exit', this.exitMode,
			[ { mode: 'chosen', row: this.poolRow }, { mode: 'server', row: this.srvRow } ]);
	},

	// Only the active mode's row shows; a row hidden closes its panel.
	updateModeRows: function (g) {
		if (!g)
			return;
		var mode = g.select.value;
		g.modeRows.forEach(function (m) {
			m.row.classList.toggle('hidden', m.mode !== mode);
		});
	},

	updateEntryMode: function () {
		var ep = this.entryPool, es = this.entrySrv;
		if (!ep || !es || !this.entryMode)
			return;
		this.updateModeRows(this.entryGroup);
		var mode = this.entryMode.value;
		if (mode !== 'chosen' && ep._poolOpen)
			this.pkClosePanel(ep);
		if (mode !== 'server' && es._srvOpen)
			this.skClosePanel(es);
		this.updateHelp();
	},

	updateExitMode: function () {
		if (!this.exitMode)
			return;
		this.updateModeRows(this.exitGroup);
		var mode = this.exitMode.value;
		if (mode !== 'chosen' && this._poolOpen)
			this.poolClosePanel();
		if (mode !== 'server' && this._srvOpen)
			this.srvClosePanel();
		// A specific exit server turns rotation off, whatever is pinned yet.
		this.updateRotationAvailability();
		this.updateHelp();
	},

	// Whether the exit is a specific server: rotation and the watchdog stop.
	exitPinned: function () {
		return this.exitMode ? this.exitMode.value === 'server' : !!this._serverChosen;
	},

	// Whether the mode on screen selects its entry: two groups, Entry and
	// Exit; otherwise one, Server.
	hopSelectsEntry: function () {
		var info = this.hopInfo(this.hopMode());
		return !!(info && info.entry === 'select');
	},

	// The groups as the hop mode has them: the Entry group only in a mode
	// whose entry the core selects, the exit's titled Exit there and Server
	// otherwise, and the route under the hop mode saying which.
	updateGroups: function () {
		var multi = this.hopSelectsEntry();
		if (this.hopRoute)
			dom.content(this.hopRoute, nodes(multi ? _('Router → Entry → Exit → Internet')
				: _('Router → Server → Internet')));
		var eg = this.entryGroup, xg = this.exitGroup;
		if (eg) {
			eg.nodes.forEach(function (n) { n.classList.toggle('hidden', !multi); });
			if (multi)
				this.updateModeRows(eg);
			dom.content(eg.title, nodes(_('Entry')));
			dom.content(eg.sub, nodes(_('where traffic enters the VPN')));
			eg.select.setAttribute('aria-label', _('Entry selection'));
			eg.q.setAttribute('aria-label', _('More about the entry selection'));
		}
		if (xg) {
			// A pooled provider's one hop is a location, not a server.
			var pool = this.pooled();
			dom.content(xg.title, nodes(multi ? _('Exit') : (pool ? _('Location') : _('Server'))));
			dom.content(xg.sub, nodes(multi ? _('where traffic leaves to the internet') : ''));
			xg.select.setAttribute('aria-label', multi ? _('Exit selection')
				: (pool ? _('Location selection') : _('Server selection')));
			xg.q.setAttribute('aria-label', multi ? _('More about the exit selection')
				: (pool ? _('More about the location selection') : _('More about the server selection')));
			this.setRowTitle(this.poolRow, multi ? _('Exit locations') : _('Locations'));
			this.setRowTitle(this.srvRow, multi ? _('Exit server') : (pool ? _('Location') : _('Server')));
			if (this.poolTrigger)
				this.poolTrigger.setAttribute('aria-label', multi ? _('Add an exit location') : _('Add a location'));
		}
		this.skRenderTrigger(this);
		// The entry's server list is the mode's: asked when it shows.
		if (multi && this.entrySrv)
			this.skRefresh(this.entrySrv);
		this.updateHelp();
		this.updateLiveLines();
	},

	setRowTitle: function (row, text) {
		var title = row && row.children && row.children[0];
		if (title)
			dom.content(title, nodes(text));
	},

	// The line under each Selection, by its mode, and the longer text
	// behind its "?".
	updateHelp: function () {
		var multi = this.hopSelectsEntry();
		var eg = this.entryGroup, xg = this.exitGroup;
		if (eg && this.entryMode) {
			var zone = ((this.status || {}).entry_detail || {}).zone;
			var em = this.entryMode.value;
			dom.content(eg.helpText, nodes(em === 'auto'
				? (zone ? _('Picked near this router by its time zone, %s.').format(zone)
					: _('Picked near this router by its time zone.'))
				: (em === 'chosen' ? _('The entry is picked from these places.')
					// The exit rotates only while it uses its locations.
					: ((this.exitMode && this.exitMode.value === 'server') ? _('The entry stays on this server.')
						: _('The entry stays on this server; the exit keeps rotating.')))));
			dom.content(eg.more, nodes(_('Automatic finds the router\'s city from its time zone (System, Time zone) and enters in a city with servers within 500 km of the nearest one. No automatic or chosen-locations entry is in the exit\'s country while another is left; a pinned entry is used as pinned. Chosen locations and a pinned server are kept when you switch away, and come back when you switch back.')));
		}
		if (xg && this.exitMode) {
			var text;
			var pool = this.pooled();
			if (this.exitMode.value === 'server')
				text = multi ? _('Rotation is off while the exit is pinned.')
					: (pool ? _('Rotation is off while the location is pinned.') : _('Rotation is off while the server is pinned.'));
			else
				text = (multi ? _('The exit is picked from these places.')
					: (pool ? _('The location is picked from these places.') : _('The server is picked from these places.'))) +
					' ' + this.rotationSummary();
			dom.content(xg.helpText, nodes(text));
			dom.content(xg.more, nodes(pool
				? _('Every connection and every rotation uses one of these locations. Each is one address that the provider balances across servers of its own, so there is no single server to pin. A location pinned by an earlier version stays in use, without rotation, until you switch to Chosen locations; your locations are kept meanwhile.')
				: _('Chosen locations: every connection and every rotation picks a server from these places. Specific server: every connection uses this one server, and rotation stops until you switch back. Your locations are kept meanwhile.')));
		}
	},

	// The rotation schedule in a few words, as the rotation rows set it.
	rotationSummary: function () {
		var on = this.rotEnable ? this.rotEnable.checked
			: (uci.get('burrow', this.instance, 'rotation_enabled') === '1');
		if (!on)
			return _('Rotation: off.');
		var timeMode = this.rotModeTime ? this.rotModeTime.checked
			: (uci.get('burrow', this.instance, 'rotation_mode') === 'time');
		if (timeMode)
			return _('Rotation: daily at %s.').format((this.rotTime && this.rotTime.value) ||
				uci.get('burrow', this.instance, 'rotation_time') || '04:30');
		var minutes = +((this.rotInterval && this.rotInterval.value) ||
			uci.get('burrow', this.instance, 'rotation_interval') || 360);
		var hours = Math.round(minutes / 60);
		return N_(hours, 'Rotation: every hour.', 'Rotation: every %d hours.').format(hours);
	},

	// What the tunnel uses now, under each group, from the status: the
	// entry's server under Entry, the exit's under Exit (the one server in
	// a one-hop mode). "Not connected" while it is not.
	updateLiveLines: function () {
		var st = this.status || {};
		var up = this.tunnelUp();
		var line = L.bind(function (g, id, cc, city) {
			if (!g || !g.live)
				return;
			g.live.classList.toggle('bw-live-off', !(up && id));
			if (!(up && id)) {
				dom.content(g.live, nodes(_('Not connected')));
				return;
			}
			var names = this.locationNames(cc, city);
			var place = names[1] ? names[0] + ', ' + names[1] : names[0];
			// A pooled provider's id is its name for the place: a tooltip.
			if (this.pooled() && place)
				dom.content(g.live, nodes([ _('Connected now:') + ' ', this.flagNode(cc), ' ',
					E('b', { title: id }, nodes(place)) ]));
			else
				dom.content(g.live, nodes([ _('Connected now:') + ' ', this.flagNode(cc), ' ',
					E('b', {}, nodes(place)), ' ', E('span', { class: 'bw-sid' }, nodes(id)) ]));
		}, this);
		var ed = st.entry_detail || {};
		line(this.entryGroup, st.entry, ed.country, ed.city);
		var loc = st.location || {};
		line(this.exitGroup, st.gateway, loc.country, loc.city);
	},

	// What the picker holds, whatever the mode, as saved: country and city
	// codes in the order they were picked. Like the exit's Locations, an
	// entry the current hop mode does not offer is kept, not dropped.
	entryPicked: function () {
		return ((this.entryPool || {}).poolEntries || []).map(function (e) { return e.code; });
	},

	// The entry locations to save: none for Automatic.
	entryValues: function () {
		if (this.entryMode && this.entryMode.value !== 'chosen')
			return [];
		return this.entryPicked();
	},

	// Whether the entry choice is on screen and asks for chosen locations.
	entryChosen: function () {
		return this.entryIs('chosen');
	},

	// Whether the entry choice is on screen and set to `mode`.
	entryIs: function (mode) {
		return !!(this.entryRow && !this.entryRow.classList.contains('hidden') && this.entryMode &&
			this.entryMode.value === mode);
	},

	// The instance's form, from uci. The provider settings on the Providers
	// tab are not part of it: they have their own Save and Discard. The
	// options of the instance that its provider declares (renderInstance
	// Settings) are, in a section of their own, built afresh with the form.
	buildFormSections: function () {
		this.refs = {};
		this._formLoading = false;
		// Nothing to edit until an instance exists.
		if (!this.instance)
			return [];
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
		var aid = this.accountId();
		var pl = this.accountUsable(aid) ? this.accountPlugin(aid) : null;
		if (!pl || typeof pl.renderInstanceSettings !== 'function')
			return '';
		var block = null;
		try {
			block = pl.renderInstanceSettings(this.instanceApi(aid)) || null;
		} catch (e) {
			block = null;
		}
		if (!block || !block.node)
			return '';
		this._instSettings = block;
		return E('fieldset', { class: 'cbi-section bw-inst-settings', 'data-provider': pid, 'data-account': aid }, nodes([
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
		this.noRouteNote = null;
		this.steerBoxes = {};
		this.steerRow = null;
		this.v6Sel = null;
		this.v6Only = null;
		this.v6OnlyRow = null;

		var iface = (this.status || {}).interface || g('interface', 'pv_' + this.instance);
		var tbl = g('routing_table', '') || iface;
		body.appendChild(this.row(_('Interface and table'), [
			E('span', { class: 'bw-inline-note' },
				nodes(this.processProviderGone() ? _('Interface %s, routing table %s.').format(iface, tbl)
					: _('Interface %s, routing table %s. Both can be changed under Advanced settings.').format(iface, tbl)))
		]));

		if (this.processTunnel()) {
			this.buildProcessRouting(body, rt);
		} else if (rt.mode === 'manual') {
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

			var nets = rt.networks || [];
			this.steerWrap = this.steerChoices(nets);

			body.appendChild(this.row(_('Traffic routing'), [
				E('label', { class: 'bw-check' }, nodes([ this.autoRouting, _('Route all LAN traffic through the VPN') ]))
			], _('Sends the whole LAN zone through this instance, using a firewall zone and a default route; turning it off removes both. While it is on, Steered networks does not apply.')));
			this.steerRow = this.row(_('Steered networks'), [ this.steerWrap ],
				_('Without "Route all LAN traffic", only the networks ticked here go through this instance; the others keep using your internet connection directly.'));
			if (nets.length)
				body.appendChild(this.steerRow);
			// Nothing is routed until the user picks it: said under the
			// controls that change it, while it is true.
			this.noRouteNote = this.row('', [ E('div', { class: 'cbi-value-description bw-inline-note' },
				nodes(this.noRouteText(nets.length > 0))) ]);
			this.noRouteNote.classList.add('bw-noroute');
			body.appendChild(this.noRouteNote);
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

	// The steered networks' boxes, one per network in `nets`.
	steerChoices: function (nets) {
		var current = uci.get('burrow', this.instance, 'source_network');
		var currentList = Array.isArray(current) ? current : (current ? [ current ] : []);
		// Two instances steering one network give it two policy rules at
		// the same priority and one shared IPv6 addressing record, so
		// whichever is torn down first re-addresses the other's clients.
		// The page writes uci directly, so the choice is refused here.
		var takenBy = this.networkOwners();
		// A process instance's networks the core refused to it are marked
		// where they are ticked, by who holds them when that is an instance
		// on this page.
		var refused = this.processTunnel() ? this.refusedClaims(this.status || {}) : {};
		var locked = this.processProviderGone();
		return E('div', { class: 'bw-inline', style: 'gap:1em' }, nodes(nets.map(L.bind(function (n) {
			var owner = takenBy[n];
			var cb = E('input', { type: 'checkbox', change: L.bind(this.onRoutingToggle, this) });
			cb.checked = currentList.indexOf(n) >= 0;
			// Never lock a box this instance already owns, or the network
			// could not be handed back.
			cb.disabled = !!owner && !cb.checked;
			var mark = null;
			if (cb.disabled)
				mark = _('(steered by %s)').format(owner);
			else if (cb.checked && refused[n] != null) {
				var holder = this.claimHolder(refused[n]) || owner;
				mark = holder ? _('(steered by %s)').format(holder) : _('(refused: %s)').format(refused[n]);
			}
			// Shown as stored, and left so, while the provider is gone.
			if (locked)
				cb.disabled = true;
			this.steerBoxes[n] = cb;
			var label = E('label', { class: 'bw-check' }, nodes([ cb, n ]));
			if (mark)
				label.appendChild(E('span', { class: 'bw-inline-note' }, nodes(mark)));
			return label;
		}, this))));
	},

	// The routing of a process instance, into `body`: it runs in one shape
	// only, which the core holds it to whatever is configured (steered
	// networks through a table of its own, the kill switch on, IPv6
	// blocked). What cannot be chosen is said, not offered; a manual
	// scheme on its interface is refused, so it is named as such.
	buildProcessRouting: function (body, rt) {
		var nets = rt.networks || [];
		if (this.processProviderGone())
			body.appendChild(this.row('', [ E('div', { class: 'cbi-value-description bw-inline-note' },
				nodes(_('The provider package for this instance is not installed or cannot be loaded; its settings cannot be changed until it is back.'))) ]));
		this.ksBox = null;
		this.ksLabel = null;
		this.autoRouting = E('input', { type: 'checkbox', disabled: true });
		this.autoRouting.disabled = true;
		this.autoRouting.checked = false;
		this.steerWrap = this.steerChoices(nets);
		body.appendChild(this.row(_('Traffic routing'), [
			E('label', { class: 'bw-check' }, nodes([ this.autoRouting, _('Route all LAN traffic through the VPN') ]))
		], _('Not available for this provider: its tunnel carries only the networks steered through it, so choose them under Steered networks. Manual routing (routes or rules of your own on its interface) is not supported either.')));
		if (rt.mode === 'manual')
			body.appendChild(this.row('', [ E('div', { class: 'cbi-value-description bw-inline-note' },
				nodes(_('Routes or rules of your own on this interface are not supported for this provider: remove them, or the tunnel does not come up.'))) ]));
		this.steerRow = this.row(_('Steered networks'), [ this.steerWrap ],
			_('Only the networks ticked here go through this instance; the others keep using your internet connection directly.'));
		if (nets.length)
			body.appendChild(this.steerRow);
		this.noRouteNote = this.row('', [ E('div', { class: 'cbi-value-description bw-inline-note' },
			nodes(this.noRouteText(nets.length > 0, true))) ]);
		this.noRouteNote.classList.add('bw-noroute');
		body.appendChild(this.noRouteNote);
		this.ksRow = this.row(_('Kill switch'), [ E('span', {}, nodes(_('Always on for this provider'))) ],
			_('While the instance is enabled, its networks are blocked whenever its tunnel is down, so they never go around it.'));
		this.v6Row = this.row(_('IPv6'), [ E('span', {}, nodes(_('Blocked'))) ],
			_('This provider does not carry IPv6: it is blocked on these networks, so it never goes around the tunnel.'));
		body.appendChild(this.ksRow);
		body.appendChild(this.v6Row);
		body.appendChild(this.row('', [ E('div', { class: 'cbi-value-description bw-inline-note' },
			nodes(_('Networks routed through this provider reach only the tunnel (not your other local networks).'))) ]));
		this.onRoutingToggle(true);
	},

	// What an instance that routes nothing is told, naming the controls that
	// change it; `steer` when there are networks to steer, `steerOnly` when
	// steering them is the only way (a process instance).
	noRouteText: function (steer, steerOnly) {
		if (steerOnly)
			return steer ? _('No traffic goes through this instance yet. Choose Steered networks under Traffic routing.')
				: _('No traffic goes through this instance yet: there is no network to steer through it.');
		return steer
			? _('No traffic goes through this instance yet. Tick "Route all LAN traffic through the VPN" or choose Steered networks under Traffic routing.')
			: _('No traffic goes through this instance yet. Tick "Route all LAN traffic through the VPN" under Traffic routing.');
	},

	// What a process instance not set up yet still needs before Connect can
	// set it up, from its saved settings, as phrases; none when nothing.
	draftLacks: function (name) {
		var out = [];
		if (!name)
			return out;
		if (!this.instanceNetworks(name))
			out.push(_('no network is ticked under Steered networks'));
		var locs = uci.get('burrow', name, 'locations');
		var pinned = uci.get('burrow', name, 'exit_mode') === 'server';
		if (pinned ? !uci.get('burrow', name, 'fixed_server')
			: !((Array.isArray(locs) ? locs.length : !!locs) || uci.get('burrow', name, 'country_code')))
			out.push(_('no location is chosen under Server'));
		return out;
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
		if (this.noRouteNote) this.noRouteNote.classList.toggle('hidden', !!on);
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
		// Only a pin in effect (a specific exit server), and only a server the
		// list has and the requirement excludes: one the list does not hold
		// (yet) is no reason to drop anything, and a pin kept aside while the
		// locations are in use is kept whatever it can carry.
		var pinned = (this.exitPinned() && this._serverChosen) ? this.srvRelayByHost(this._serverChosen) : null;
		if (!init && pinned && this.requireV6Active() && !this.relayHasV6(pinned)) {
			var lost = this._serverChosen;
			this.srvSetChosen('');
			// Back on the locations, as before the pin.
			if (this.exitMode && this.exitMode.value === 'server') {
				this.exitMode.value = 'chosen';
				this.updateExitMode();
			}
			this.notice(_('%s does not forward IPv6 and is no longer pinned.').format(lost),
				'warning', 8000);
		}
		if (this._srvOpen)
			this.srvRenderPanel();
		this.srvRenderTrigger();
	},

	// Whether the pinned server is one the picker may still offer: present in
	// the list and not excluded by the requirement.
	skChosenOfferable: function (v) {
		var r = this.skRelayByHost(v, v._serverChosen);
		if (!r)
			return false;
		return v !== this || !this.requireV6Active() || this.relayHasV6(r);
	},

	srvChosenOfferable: function () {
		return this.skChosenOfferable(this);
	},


	buildRotation: function () {
		var enabled = (uci.get('burrow', this.instance, 'rotation_enabled') === '1');
		var mode = uci.get('burrow', this.instance, 'rotation_mode') || 'interval';
		var interval = uci.get('burrow', this.instance, 'rotation_interval') || '360';
		var time = uci.get('burrow', this.instance, 'rotation_time') || '04:30';

		// The box is the user's choice until a gate (a pinned server, one
		// location) greys it out: then it shows unticked, and the choice
		// is kept aside in rotWanted, is what a save writes meanwhile, and
		// is back in the box once the gate lifts.
		this.rotWanted = enabled;
		this.rotGated = false;
		this.rotEnable = E('input', { type: 'checkbox', change: L.bind(this.onRotationToggle, this) });
		this.rotEnable.checked = enabled;

		this.rotModeInterval = E('input', { type: 'radio', name: 'bw-rotmode', value: 'interval', change: L.bind(this.onRotationToggle, this) });
		this.rotModeTime = E('input', { type: 'radio', name: 'bw-rotmode', value: 'time', change: L.bind(this.onRotationToggle, this) });
		(mode === 'time' ? this.rotModeTime : this.rotModeInterval).checked = true;

		this.rotInterval = E('select', { class: 'cbi-input-select', change: L.bind(this.onRotationToggle, this) });
		[ [ '60', _('Every hour') ], [ '180', _('Every 3 hours') ], [ '360', _('Every 6 hours') ],
		  [ '720', _('Every 12 hours') ], [ '1440', _('Every 24 hours') ] ].forEach(L.bind(function (o) {
			this.rotInterval.appendChild(E('option', { value: o[0], selected: (o[0] === interval) || null }, nodes(o[1])));
		}, this));
		this.rotInterval.value = interval;

		this.rotTime = E('input', { type: 'time', class: 'cbi-input-text', value: time, style: 'width:auto', change: L.bind(this.onRotationToggle, this) });
		this.refs.rotation_interval = this.rotInterval;
		this.refs.rotation_time = this.rotTime;

		var pool = this.pooled();
		this.rotFixedNote = E('div', { class: 'cbi-value-description bw-inline-note hidden' }, nodes(pool
			? _('Automatic rotation is unavailable while a location is pinned.')
			: _('Automatic rotation is unavailable while a specific server is pinned.')));
		// A pooled provider's set of one location leaves nothing to rotate.
		this.rotSingleNote = pool ? E('div', { class: 'cbi-value-description bw-inline-note hidden' },
			nodes(_('There is one location to use: choose more locations to rotate between them.'))) : null;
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
					E('label', { class: 'bw-check' }, nodes([ this.rotEnable, pool
						? _('Move between the chosen locations on a schedule')
						: _('Change server automatically on a schedule') ])),
					this.rotFixedNote
				].concat(this.rotSingleNote ? [ this.rotSingleNote ] : [])),
				this.rotModeRow, this.rotIntervalRow, this.rotTimeRow, this.rotNextRow
			]))
		]));

		this.onRotationToggle();
		if (this.processProviderGone())
			[ this.rotEnable, this.rotModeInterval, this.rotModeTime, this.rotInterval, this.rotTime ].forEach(function (el) {
				el.disabled = true;
			});
		return section;
	},

	nextRotationText: function () {
		var r = ((this.status || {}).rotation) || {};
		// The row is the saved configuration's, shown while the box is
		// ticked: a rotation the saved configuration does not run (off, or
		// held by a pin or one location) starts with the save.
		if (!this.rotationInForce(this.status))
			return (this.rotEnable && this.rotEnable.checked) ? _('Once the change is saved') : _('Disabled');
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
		var on = this.rotEnable && this.rotEnable.checked && !this.exitPinned();
		var timeMode = this.rotModeTime && this.rotModeTime.checked;
		if (this.rotModeRow) this.rotModeRow.classList.toggle('hidden', !on);
		if (this.rotIntervalRow) this.rotIntervalRow.classList.toggle('hidden', !on || timeMode);
		if (this.rotTimeRow) this.rotTimeRow.classList.toggle('hidden', !on || !timeMode);
		if (this.rotNextRow) this.rotNextRow.classList.toggle('hidden', !on);
		// The exit's help line names the schedule.
		this.updateHelp();
	},

	// With a pinned server there is nothing to rotate between and the
	// watchdog never fires, so those controls are disabled or hidden rather
	// than silently ignored.
	updateRotationAvailability: function () {
		var fixed = this.exitPinned();
		var single = !fixed && this.poolSingle();
		if (this.rotEnable) {
			this.rotEnable.disabled = !!fixed || single || this.processProviderGone();
			if (!this.rotGated)
				this.rotWanted = this.rotEnable.checked;
			this.rotGated = !!(fixed || single);
			this.rotEnable.checked = this.rotGated ? false : !!this.rotWanted;
		}
		if (this.rotFixedNote)
			this.rotFixedNote.classList.toggle('hidden', !fixed);
		if (this.rotSingleNote)
			this.rotSingleNote.classList.toggle('hidden', !single);
		if (this.maxRetriesRow)
			this.maxRetriesRow.classList.toggle('hidden', !!fixed);
		if (this.wdRow)
			this.wdRow.classList.toggle('hidden', !!fixed);
		this.onRotationToggle();
	},

	// Whether status `st` has rotation on and able to run: the stored
	// choice is kept under a pinned server, and for this form's pooled
	// instance under a saved set of one location, but runs under neither.
	rotationInForce: function (st) {
		if (!st || !st.rotation || !st.rotation.enabled || st.fixed)
			return false;
		return !((st.instance === this.instance) ? this.savedPoolSingle() : this.savedSingleOf(st.instance));
	},

	// The saved locations of instance `inst`, as a list.
	savedLocations: function (inst) {
		var saved = uci.get('burrow', inst, 'locations') || [];
		if (typeof saved === 'string')
			saved = saved.length ? [ saved ] : [];
		return saved;
	},

	// The same for the saved set, which is what the core rotates within.
	savedPoolSingle: function () {
		if (!this.pooled())
			return false;
		return this.locationCount(this.savedLocations(this.instance).map(L.bind(this.poolResolve, this))) === 1;
	},

	// The server tree of account `aid` as the page last had it, for the
	// instances list: the form's own, or one it had before switching away.
	keepTree: function (aid, loc) {
		if (aid)
			(this._trees = this._trees || {})[aid] = loc || {};
	},

	// savedPoolSingle() for an instance that is not the form's: its saved set
	// counted in its account's tree, in its saved hop mode. False whenever
	// that cannot be told: a provider that is not pooled, or no tree of its
	// account on the page yet.
	savedSingleOf: function (inst) {
		var aid = uci.get('burrow', inst, 'account') || '';
		var pid = this.accountProvider(aid);
		if (!pid || !this.pooled(pid))
			return false;
		var tree = (aid === this.locationsFor) ? this.locations : (this._trees || {})[aid];
		if (!tree || !Array.isArray(tree.countries))
			return false;
		var modes = this.caps(pid).hop_modes || [];
		var hop = uci.get('burrow', inst, 'hop_mode') || '';
		if (!modes.some(function (m) { return m && m.id === hop; }))
			hop = (modes[0] && modes[0].id) || '';
		var self = this;
		return this.locationCount(this.savedLocations(inst).map(function (code) {
			var cc = String(code || '').split('-')[0];
			for (var i = 0; i < tree.countries.length; i++) {
				var c = tree.countries[i];
				if (c.code !== cc)
					continue;
				if (c.code === code)
					return { code: code, count: self.countOf(c, hop) };
				var cities = c.cities || [];
				for (var j = 0; j < cities.length; j++)
					if (cities[j].code === code)
						return { code: code, count: self.countOf(cities[j], hop) };
			}
			return { code: code, count: null };
		})) === 1;
	},

	// The locations entries `list` ({ code, count }) come to: each counted
	// once, and a city whose whole country is in the set already counted
	// with it. An entry the list does not know (no count) adds nothing.
	locationCount: function (list) {
		var countries = {}, seen = {}, n = 0;
		list.forEach(function (e) {
			if (e && /^[a-z]{2}$/.test(e.code))
				countries[e.code] = true;
		});
		list.forEach(function (e) {
			if (!e || seen[e.code])
				return;
			seen[e.code] = true;
			if (!/^[a-z]{2}$/.test(e.code) && countries[String(e.code).split('-')[0]])
				return;
			n += e.count || 0;
		});
		return n;
	},

	// Whether the chosen locations of a pooled provider come to one server,
	// which is one location: nothing to rotate between. An empty set is not
	// that case, nor one whose list is not loaded (its entries have no count).
	poolSingle: function () {
		if (!this.pooled())
			return false;
		return this.locationCount(this.poolEntries || []) === 1;
	},

	// The DNS variants the provider declares, with their addresses: the
	// page shows what will actually be pushed. Off means the same for a
	// process instance as for WireGuard (burrow does not touch DNS); a
	// process instance has no key registration to hand a resolver out.
	dnsOptions: function () {
		var pl = this.plugin();
		var proc = this.processTunnel();
		var out = [ [ 'off', _('Off: use the system resolver') ] ];
		(this.caps().dns || []).forEach(function (d) {
			if (!d || !d.id || d.id === 'off')
				return;
			var label = (pl && pl.dns && pl.dns[d.id]) || d.id;
			var addrs = (d.v4 || []).concat(d.v6 || []);
			out.push([ d.id, label, addrs.length ? addrs.join(', ')
				: ((d.from_registration && !proc) ? _('from the key registration') : '') ]);
		});
		return out;
	},

	buildAdvanced: function () {
		var self = this;
		var g = function (o, d) { return uci.get('burrow', self.instance, o) || d; };
		var gs = function (o, d) { return uci.get('burrow', self.globalsSection(), o) || d; };
		// The server-list cache options are shared by all instances: editing
		// them here changes something global, and the form says so.
		var shared = function (text) {
			var note = _('Shared by all instances.');
			return text ? text + ' ' + note : note;
		};
		this.cacheRow = E('span', {}, nodes(this.cacheSummary()));

		// MTU with a recommendation derived from the WAN (WAN MTU minus 80).
		// A process tunnel has a default of its own and no recommendation:
		// the WAN's says nothing about the engine's overhead. A WireGuard
		// provider may declare the MTU its service expects (capabilities.mtu):
		// an empty field then means that value, which the core writes to the
		// interface, and the recommendation is the lower of it and the WAN's
		// figure, taken from the WAN MTU itself: the core's recommendation
		// stops at 1420, the ceiling of the system default, which is no
		// ceiling for a provider that expects more. The IPv6 minimum stays
		// the floor.
		var proc = this.processTunnel();
		var rtx = (this.status || {}).routing || {};
		var wanMtu = rtx.wan_mtu || 0;
		var hint = (!proc && typeof this.caps().mtu === 'number') ? this.caps().mtu : null;
		var recMtu = proc ? null : rtx.recommended_mtu;
		if (hint != null)
			recMtu = (wanMtu > 0) ? Math.max(1280, Math.min(wanMtu - 80, hint)) : null;
		var curMtu = g('mtu', '');
		var atRec = recMtu && curMtu !== '' && parseInt(curMtu, 10) === recMtu;
		var mtuInput = this.input('mtu', 'number', g('mtu', ''),
			{ min: 1280, max: 1500, style: 'width:90px',
				placeholder: proc ? '1280' : (hint != null ? ('' + hint) : (recMtu ? ('' + recMtu) : '1420')) });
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
			? ((hint != null)
				? _('This is the recommended MTU for your WAN (MTU %d). Empty means %d, the value this provider expects.').format(wanMtu, hint)
				: _('This is the recommended MTU for your WAN (MTU %d). Empty means the system default (1420).').format(wanMtu))
			: (recMtu
				? ((hint != null)
					? _('Recommended %d for your WAN (MTU %d). Empty means %d, the value this provider expects. Lower it if sites hang or throughput is poor; LTE and 5G often need less.').format(recMtu, wanMtu, hint)
					: _('Recommended %d for your WAN (MTU %d). Empty means the default (1420). Lower it if sites hang or throughput is poor; LTE and 5G often need less.').format(recMtu, wanMtu))
				: (proc ? _('Tunnel interface MTU. Empty means 1280 by default for this provider.')
					: ((hint != null)
						? _('WireGuard interface MTU. Empty means %d, the value this provider expects.').format(hint)
						: _('WireGuard interface MTU. Empty means the system default (1420).'))));

		this.wdBox = E('input', { type: 'checkbox', change: L.bind(this.markDirty, this) });
		this.wdBox.checked = (g('watchdog', '0') === '1');

		// With its provider gone, a process instance's resolver is shown as
		// stored and cannot be changed: there is nothing to choose it from.
		var gone = this.processProviderGone();
		var dnsList = gone ? (g('vpn_dns', '') ? [ [ g('vpn_dns', ''), g('vpn_dns', '') ] ] : []) : this.dnsOptions();
		// A process instance not given one yet (a draft) proposes the
		// provider's first.
		var dnsVariants = dnsList.filter(function (o) { return o[0] !== 'off'; });
		var dnsFirst = (proc && dnsVariants.length) ? dnsVariants[0][0] : 'off';
		var dnsMode = g('vpn_dns', dnsFirst);
		if (!dnsList.some(function (o) { return o[0] === dnsMode; }))
			dnsMode = dnsFirst;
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
		if (gone)
			this.dnsSel.disabled = true;
		showAddrs();

		var aid = this.accountId();
		var listed = this.accountUsable(aid);
		// A process instance needs a routing table of its own: its interface's
		// name is proposed, written with the next save.
		var ifname = g('interface', 'pv_' + this.instance);
		var body = E('div', { class: 'cbi-section-node' }, nodes([
			this.row(_('Interface name'), [ this.input('interface', 'text', ifname) ],
				proc ? _('Name of the tunnel interface. Changing it after setup recreates the tunnel under the new name and leaves the old interface\'s firewall and routing objects behind.')
					: _('Name of the managed WireGuard interface. Changing it after setup recreates the tunnel under the new name and leaves the old interface\'s firewall and routing objects behind.')),
			proc ? this.row(_('Routing table'), [ this.input('routing_table', 'text', g('routing_table', ifname), { placeholder: ifname }) ],
				_('A routing table of its own, which no other instance uses: the interface name is proposed.'))
				: this.row(_('Routing table'), [ this.input('routing_table', 'text', g('routing_table', ''), { placeholder: 'main' }) ],
					_('Custom routing table. Empty means the interface name when steering, otherwise the main table.')),
			this.row(_('MTU'), mtuCtl, mtuDesc),
			this.row(_('Connection wait (seconds)'), [ this.input('verify_timeout', 'number', g('verify_timeout', '8'), { min: 2, max: 30, style: 'width:80px' }) ],
				proc ? _('How long to wait for traffic to pass through the tunnel before giving up on a server')
					: _('How long to wait for a WireGuard handshake before giving up on a server')),
			this.maxRetriesRow = this.row(_('Max server attempts'), [ this.input('max_retries', 'number', g('max_retries', '10'), { min: 1, max: 50, style: 'width:80px' }) ],
				_('How many candidate servers a rotation may try')),
			this.wdRow = this.row(_('Auto-reconnect (watchdog)'), [
				E('label', { class: 'bw-check' }, nodes([ this.wdBox, _('Reconnect automatically when the tunnel goes stale') ]))
			], proc ? _('Restarts the engine and refreshes credentials when the tunnel stops passing traffic; changes server only when this is on and no server is pinned.')
				: _('Based on the handshake only, with no external probe. Off while a specific server is pinned.')),
			this.row(_('Cache directory'), [ this.input('cache_dir', 'text', gs('cache_dir', ''), { placeholder: '/tmp/burrow' }) ],
				shared(_('Where downloaded server lists are stored. Empty means /tmp/burrow.'))),
			this.row(_('Server cache'), [
				E('div', { class: 'bw-inline' }, nodes([
					this.cacheRow,
					listed ? E('button', { class: 'cbi-button', click: L.bind(this.refreshCache, this) }, nodes(_('Update server list'))) : ''
				]))
			], listed ? _('The server list of %s.').format(this.accountTitle(aid)) : ''),
			this.row(_('DNS'), [ this.dnsSel, this.dnsAddrs ], proc
				? _('Which resolver to use while connected. The provider\'s resolvers only work through the tunnel.') + ' ' +
					_('With one of them, names only the router knows do not resolve, unless a firewall rule of yours sends DNS to a local resolver; with Off, burrow does not touch DNS.')
				: _('Which resolver to use while connected. The provider\'s resolvers only work through the tunnel.'))
		]));

		if (this.exitPinned()) {
			this.maxRetriesRow.classList.add('hidden');
			this.wdRow.classList.add('hidden');
		}
		// With its provider gone, a process instance's settings are shown
		// as stored and left so (the shared cache options are no setting of
		// the instance).
		if (gone) {
			[ 'interface', 'routing_table', 'verify_timeout', 'max_retries', 'mtu' ].forEach(L.bind(function (k) {
				if (this.refs[k])
					this.refs[k].disabled = true;
			}, this));
			this.wdBox.disabled = true;
		}

		return E('details', { class: 'bw-advanced cbi-section' }, nodes([
			E('summary', {}, nodes(_('Advanced settings'))),
			body
		]));
	},

	// What a list that arrived for account `aid` holds, in the provider's
	// unit: locations for a pooled one, servers otherwise.
	listUpdatedText: function (aid, res) {
		var st = (res || {}).stats || {};
		if (this.pooled(this.accountProvider(aid))) {
			var n = st.cities || st.gateways || 0;
			return N_(n, 'Server list updated: %d location.', 'Server list updated: %d locations.').format(n);
		}
		return _('Server list updated: %d servers.').format(st.gateways || 0);
	},

	cacheSummary: function () {
		var l = this.locations || {};
		if (!l.available)
			return _('Server list not loaded');
		// A stamp that is not a date is shown as it came: it is still
		// what the backend said.
		var when = l.cached_at ? (fmtStamp(l.cached_at) || l.cached_at) : '';
		var count = (l.stats && l.stats.gateways) ? l.stats.gateways : 0;
		var txt;
		if (this.pooled()) {
			count = (l.stats && l.stats.cities) || count;
			txt = when ? N_(count, '%d location, updated %s', '%d locations, updated %s').format(count, when)
				: N_(count, '%d location', '%d locations').format(count);
		} else
			txt = when ? _('%d servers, updated %s').format(count, when) : _('%d servers').format(count);
		if (l.state === 'stale')
			txt += ' ' + _('(stale)');
		return txt;
	},

	refreshCache: function (ev) {
		var btn = ev.target;
		btn.disabled = true;
		dom.content(this.cacheRow, nodes(_('Refreshing…')));
		return this.handleRefreshLocations(this.accountId()).then(L.bind(function () {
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
			this.formAccount = this.defaultFormAccount();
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
		// A process instance whose provider is gone keeps its settings as
		// stored: nothing in the form can say what they should be.
		var gone = this.processProviderGone();
		[ 'interface', 'routing_table', 'verify_timeout', 'max_retries', 'mtu' ].forEach(L.bind(function (k) {
			if (this.refs[k] && !gone) setv(k, (this.refs[k].value || '').trim());
		}, this));
		if (this.refs.cache_dir) {
			// LuCI sets options only in a section that exists.
			if (!uci.get('burrow', this.globalsSection()))
				uci.add('burrow', 'globals', this.globalsSection());
			setv('cache_dir', (this.refs.cache_dir.value || '').trim(), this.globalsSection());
		}

		// The provider's options of this instance write their own `<id>_*`.
		var ib = this._instSettings;
		if (ib && typeof ib.collect === 'function')
			ib.collect();

		// An instance without an account takes the one picked in its form.
		// Moving an instance that has one is set_instance_account's, never
		// a plain write. An account whose provider runs a process tunnel
		// makes it a process instance, stored as the core stores one
		// (burrow.account set_instance_account, burrow.apply create): the
		// core reads the kind from that option.
		if (this.formAccount && !this.boundAccount()) {
			uci.set('burrow', inst, 'account', this.formAccount);
			if (this.providerLoaded() && this.processTunnel())
				uci.set('burrow', inst, 'tunnel', 'process');
		}

		if (this.hopSeg)
			uci.set('burrow', inst, 'hop_mode', this.hopMode());

		// Written only when it says something else than what is stored: an
		// untouched field adds no option, and UDP is the absence of one.
		if (this.transportSel) {
			var transport = this.transportSel.value;
			if (transport !== (uci.get('burrow', inst, 'transport') || 'udp'))
				setv('transport', transport === 'udp' ? null : transport);
		}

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
			// The mode decides what is in effect; both modes' values are kept.
			if (this.exitMode)
				setv('exit_mode', this.exitMode.value === 'server' ? 'server' : 'locations');
			setv('fixed_server', this._serverChosen || '');
		}

		if (this.entryPool && this.entryRow && !this.entryRow.classList.contains('hidden')) {
			// The mode decides what is in effect; every mode's value is kept.
			setv('entry_mode', ({ auto: 'auto', chosen: 'locations', server: 'server' })[this.entryMode.value] || 'auto');
			var entries = this.entryPicked();
			if (entries.length)
				uci.set('burrow', inst, 'entry_locations', entries);
			else
				uci.unset('burrow', inst, 'entry_locations');
			if (this.entrySrv)
				setv('entry_fixed_server', this.entrySrv._serverChosen || '');
		}

		// Routing toggles exist only when no manual scheme was detected; a
		// manual setup's options are never written. A process instance has
		// them whatever was detected: it runs in one shape only.
		// So do its routing and resolver.
		if (this.autoRouting && !gone) {
			// A process instance is saved in the one shape it runs in.
			var proc = this.processTunnel();
			var autoOn = !proc && this.autoRouting.checked;
			var steered = autoOn ? [] : this.steeredNetworks();
			uci.set('burrow', inst, 'auto_routing', autoOn ? '1' : '0');
			uci.set('burrow', inst, 'killswitch', (proc || (this.ksBox && this.ksBox.checked)) ? '1' : '0');
			// Where the backend would ignore 'auto', the 'block' it behaves as
			// is stored, never an 'auto' the control no longer shows. A missing
			// routing table is filled in below instead.
			var v6 = (!proc && this.v6Sel && this.v6Sel.value) || 'block';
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
		if (this.dnsSel && !gone)
			uci.set('burrow', inst, 'vpn_dns', this.dnsSel.value || 'off');

		if (gone)
			return;
		var rotOn = this.rotEnable && this.rotEnable.checked && !this.exitPinned();
		// Greyed out by a gate, the box says nothing of the choice: the
		// choice is saved as it stands.
		var rotGated = this.rotEnable && (this.exitPinned() || this.poolSingle());
		uci.set('burrow', inst, 'rotation_enabled', (rotGated ? this.rotWanted : rotOn) ? '1' : '0');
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
		if (!this.acct(this.accountId()))
			return _('Choose the account of this instance first.');
		var transport = this.transportProblem();
		if (transport)
			return transport;
		var multi = this.hopSelectsEntry();
		if (this.poolChips && !this.exitPinned()) {
			// A location set that resolves to nothing in the current mode
			// would leave the backend with no candidates at all.
			var valid = (this.poolEntries || []).filter(function (e) { return e.count != null; });
			if (!valid.length)
				return multi ? _('Pick at least one exit location that has servers in this mode.')
					: _('Pick at least one location that has servers in this mode.');
		}
		if (this.poolChips && this.exitPinned()) {
			var xpin = this._serverChosen;
			if (!xpin)
				return multi ? _('Pick the exit server, or set the exit to Chosen locations.')
					: _('Pick the server, or set it to Chosen locations.');
			var xr = this.srvRelayByHost(xpin);
			if (xr && this.requireV6Active() && !this.relayHasV6(xr))
				return _('%s does not carry IPv6, which this instance requires. Pick another server, or set it to Chosen locations.')
					.format(xpin);
			if (this._serverData && !this._serverError && !xr)
				return _('The server %s is not in the server list for this mode. Pick another, or set it to Chosen locations.')
					.format(xpin);
		}
		if (this.entryChosen() && !((this.entryPool || {}).poolEntries || []).some(function (e) { return e.count != null; }))
			return _('Pick at least one entry location, or set the entry to Automatic.');
		if (this.entryIs('server')) {
			var epin = (this.entrySrv || {})._serverChosen;
			if (!epin)
				return _('Pick the entry server, or set the entry to Automatic.');
			if (this.exitPinned() && this._serverChosen && this._serverChosen === epin)
				return _('The entry and the exit are the same server. Pick another entry or exit server.');
			var es = this.entrySrv;
			if (es._serverData && !es._serverError && !this.skRelayByHost(es, epin))
				return _('The entry server %s is not in the server list. Pick another, or set the entry to Automatic.')
					.format(epin);
		}
		// Not while its provider is gone: the table is then kept as stored.
		if (this.processTunnel() && this.refs.routing_table && !this.processProviderGone()) {
			var tableWhy = this.tableProblem((this.refs.routing_table.value || '').trim());
			if (tableWhy)
				return tableWhy;
		}
		var ib = this._instSettings;
		return (ib && typeof ib.validate === 'function') ? (ib.validate() || null) : null;
	},

	// Why routing table `t` cannot be a process instance's, as the core
	// would refuse it, or null: one is needed, of a name the core accepts,
	// none of the router's own tables, and none another instance uses.
	tableProblem: function (t) {
		if (!t)
			return _('This instance needs a routing table of its own: enter one under Advanced settings.');
		if (!/^[A-Za-z0-9_]+$/.test(t))
			return _('The routing table name %s can only have letters, digits and underscores.').format(t);
		// A name and its number are one table, as the kernel's own are.
		var sys = { unspec: 0, 'default': 253, main: 254, local: 255 };
		var id = function (x) {
			if (/^[0-9]+$/.test(x))
				return parseInt(x, 10);
			return Object.prototype.hasOwnProperty.call(sys, x) ? sys[x] : x;
		};
		var mine = id(t);
		if ([ 0, 253, 254, 255 ].indexOf(mine) >= 0)
			return _('Routing table %s is one of the router\'s own tables (main, local, default, unspec): this instance needs one of its own.').format(t);
		var user = null;
		uci.sections('burrow', 'instance', L.bind(function (sec, name) {
			var other = sec.routing_table;
			if (user == null && (name || sec['.name']) !== this.instance && other && id(other) === mine)
				user = name || sec['.name'];
		}, this));
		return user ? _('Routing table %s is already used by instance %s: this instance needs one of its own.').format(t, user) : null;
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
		// Its account as saved (an instance without one takes it with this
		// Save): the apply may register a device on it, so it is asked again
		// once the apply is done, whatever the outcome and whatever form is on
		// screen by then.
		var aid = uci.get('burrow', inst, 'account') || '';
		var proc = this.instanceProcess(inst);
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
				self.formAccount = self.defaultFormAccount();
			}
			self.clearChangeIndicator();
			self.dismiss(p);
			p = self.notice(_('Applying and reconnecting…'), 'info');
			if (inst === self.instance)
				self.forgetExternalIp();
			return self.applyAsync(inst);
		}).then(function (res) {
			self.dismiss(p);
			var later = null;
			if (res && res.error)
				self.notice(_('Apply failed: %s').format(self.engineReasonText(res.error)), 'error');
			else if (res && res.state === 'success' && self.pooled(self.accountProvider(aid)))
				// A pooled provider's place is read from the status it runs at.
				later = function () { self.notice(self.connectedText(res.gateway), 'info', 4000); };
			else if (res && res.state === 'success')
				self.notice(_('Connected via %s.').format(res.gateway || '?'), 'info', 4000);
			else if (res && res.state === 'partial_failure')
				// Settings are saved and the interface is up; only the
				// handshake is missing.
				self.notice(proc ? _('Settings saved, but no traffic passed through the tunnel. Try reconnecting or pick another location.')
					: _('Settings saved, but the server never answered the handshake. The interface is up. Try reconnecting or pick another location.'), 'warning');
			else
				self.notice(_('Could not connect: %s')
					.format((res && res.error) || _('unknown error')), 'error');
			// Rebuild the whole form: a saved change can flip the detected
			// routing mode, and the panel's shape follows it.
			return self.refreshStatus().then(function () {
				if (later)
					later();
				if (unedited())
					dom.content(self.formNode, nodes(self.buildFormSections()));
				else if (still())
					// The result above is the saved configuration's; the edits
					// made since stay on the form, dirty, for the next Save.
					self.notice(_('Your changes made while it was applying are not saved yet.'), 'info', 8000);
			}).then(function () {
				return self.registrationChanged([ aid ]);
			}).then(function () {
				self.pluginSaved(aid, inst);
			});
		}).catch(function (e) {
			self.dismiss(p);
			self.notice(_('Save failed: %s').format(e), 'error');
		});
	},

	// The plugin of account `aid` is told that instance `inst` was saved and
	// applied (its registration may have come, gone or changed).
	pluginSaved: function (aid, inst) {
		var pl = this.accountPlugin(aid);
		if (!pl || typeof pl.instanceSaved !== 'function')
			return;
		try {
			pl.instanceSaved(this.accountApi(aid), { instance: inst });
		} catch (e) {}
	},

	// A change of the instance's options that the provider can make only
	// with a new registration (a device only one instance may use): the
	// options are saved, the instance's registration is cleared, which takes
	// its tunnel down, and then the instance is applied in full. The
	// instance, its account and the registration this page shows are read
	// before anything is asked; a registration that changed meanwhile (in
	// another window) stops it before anything is written, and a clear that
	// fails puts the options back and applies nothing. Unsaved edits in the
	// form stop it too: the form is rebuilt from what is saved.
	// Answers { ok } or { ok: false, error }, and says it in notices.
	reregisterInstance: function (aid, values) {
		var self = this;
		var inst = this.instance;
		var pid = this.accountProvider(aid);
		var shown = (this.statusOf(inst) || {}).registration;
		var had = (shown && shown.present === true) ? (shown.id || null) : null;
		var fail = function (why) {
			self.notice(why, 'error');
			return { ok: false, error: why };
		};
		if (!inst || (uci.get('burrow', inst, 'account') || '') !== aid)
			return Promise.resolve(fail(_('This instance no longer uses that account; nothing was changed.')));
		if (this._dirty)
			return Promise.resolve(fail(_('Save or discard the changes in this form first; nothing was changed.')));
		var names = Object.keys(values || {});
		var old = {};
		names.forEach(function (k) { old[k] = uci.get('burrow', inst, pid + '_' + k); });
		var put = function (src) {
			names.forEach(function (k) {
				var v = src[k];
				if (v == null || v === '')
					uci.unset('burrow', inst, pid + '_' + k);
				else
					uci.set('burrow', inst, pid + '_' + k, String(v));
			});
			return uci.save().then(function () { return callUciApply(0, false); });
		};
		var still = this.formTicket();
		var n = this.notice(_('Setting up %s again…').format(inst), 'info');
		return Promise.resolve(callStatus(inst)).then(function (st) {
			if (!st || typeof st !== 'object' || st.error)
				return { ok: false, error: _('The status of %s could not be read (%s); nothing was changed.')
					.format(inst, (typeof st === 'number') ? _('the router refused the call (status %d)').format(st)
						: (st && st.error) ? String(st.error) : _('no response')) };
			var now = st.registration;
			var cur = (now && now.present === true) ? (now.id || null) : null;
			if (cur !== had)
				return { ok: false, error: _('The registration of %s changed in another window; nothing was changed. The page now shows it as it is.').format(inst) };
			return put(values).then(function () {
				// A call that did not reach the router is no clear either.
				return Promise.resolve(callClearCredentials(inst)).catch(function (e) {
					return { error: (e && e.message) || String(e) };
				});
			}).then(function (res) {
				// Only the core's own { ok: true } is a clear: an error, a
				// refused call's status number or anything else is not.
				if (!res || typeof res !== 'object' || res.ok !== true)
					return put(old).then(function () {
						return { ok: false, error: _('The registration of %s could not be cleared: %s. Nothing was changed.')
							.format(inst, (typeof res === 'number') ? _('the router refused the call (status %d)').format(res)
								: (res && res.error) ? String(res.error) : _('no response')) };
					});
				if (inst === self.instance)
					self.forgetExternalIp();
				return self.applyAsync(inst).then(function (r) {
					if (r && r.state === 'success')
						self.notice(_('Connected via %s.').format(r.gateway || '?'), 'info', 4000);
					else
						self.notice(_('Could not connect: %s').format(self.engineReasonText((r && r.error) || _('unknown error'))), 'warning');
					return { ok: true, result: r };
				});
			});
		}).catch(function (e) {
			return { ok: false, error: _('The change did not finish: %s').format((e && e.message) || e) };
		}).then(function (out) {
			self.dismiss(n);
			if (!out.ok)
				self.notice(out.error, 'error');
			uci.unload('burrow');
			return uci.load('burrow').then(function () {
				return self.refreshStatus();
			}).catch(function () { return null; }).then(function () {
				if (still() && !self._dirty)
					dom.content(self.formNode, nodes(self.buildFormSections()));
				return self.registrationChanged([ aid ]);
			}).then(function () {
				self.pluginSaved(aid, inst);
				return out;
			});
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
		this.accts = {};
		this.accountIds = [];
		this.setAccounts(data.accounts || []);
		this._acctInfo = {};
		this._plugins = {};
		this._settings = {};
		this._provDirty = {};
		this._provRows = {};
		this._provOrder = [];
		this._provOpen = {};
		// The first instance is the one the page opens on; with none there is
		// nothing to edit, and the instances list says how to add one.
		this.instance = this.instances.length ? this.instances[0].instance : null;
		this.status = this.statusOf(this.instance) || {};
		this.formAccount = data.formAccount || '';
		this.locations = data.locations || {};
		this.locationsFor = data.locationsFor || null;
		this._trees = {};
		this.keepTree(this.locationsFor, this.locations);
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
		this.addAcctBtn = E('button', { class: 'cbi-button cbi-button-add', 'data-bw-focus': 'add-account',
			click: L.bind(function (ev) {
				if (ev && ev.preventDefault)
					ev.preventDefault();
				return this.showAddAccountModal();
			}, this) }, nodes('+ ' + _('Add account')));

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
					E('legend', {}, nodes(_('Provider accounts'))),
					E('div', { class: 'cbi-section-node' }, nodes([
						this.provListEl,
						E('div', { class: 'bw-prov-add' }, nodes([ this.addAcctBtn ])),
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
		this.accountOrder().forEach(L.bind(function (aid) {
			this.loadAccount(aid);
		}, this));
		// The bound function is kept because poll.remove() matches on
		// identity, and an apply takes this poller off the queue meanwhile.
		this._applyRuns = 0;
		this._statusPoll = L.bind(this.refreshStatus, this);
		poll.add(this._statusPoll, STATUS_POLL_S);
		// The form's account has no server list on the router yet.
		if (this.locationsFor && this.locations && this.locations.available === false && this.locations.state === 'missing')
			this.fetchMissingList(this.locationsFor);
		return body;
	}
});
