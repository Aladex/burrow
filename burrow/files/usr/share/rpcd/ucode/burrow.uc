#!/usr/bin/env ucode
// SPDX-License-Identifier: MIT
// rpcd ubus object 'burrow'. Thin glue over the backend modules with a
// fixed request schema per method. Read methods never mutate; write methods
// delegate to the shared apply/rotation workers. No secret is ever returned:
// sessions and tokens stay in the providers' secret stores, and a login
// payload is relayed to the provider unchanged.
//
// Everything provider-specific goes through the instance's provider
// (burrow.instance): sign-in is one generic `login` method that carries the
// provider's own steps (`next`), and a provider's extra calls go through
// `provider_rpc` (read) and `provider_rpc_write` (write), so the two halves
// of the LuCI ACL decide who may call which (contract §12).

'use strict';

import { cursor } from 'uci';
// An rpc handler never waits for an instance's lock: rpcd answers one call
// at a time, and a wait behind an apply or a rotation would stall every other
// request (the UI's included). Busy is answered at once, and the UI retries.
// The daemon and the detached apply worker are the ones that wait.
const RPC_WAIT_MS = 0;

const _common = require('burrow.common');
const validate_instance = _common.validate_instance,
      validate_country_code = _common.validate_country_code,
      validate_location_code = _common.validate_location_code,
      load_settings = _common.load_settings,
      list_instances = _common.list_instances,
      cache_file_path = _common.cache_file_path;
const status_mod = require('burrow.status');
const _apply = require('burrow.apply');
const _rotate = require('burrow.rotate');
const next_rotation = require('burrow.service').next_rotation;
const detect_routing = require('burrow.routing').detect;
const _cache = require('burrow.cache');
const _cachefile = require('burrow.cachefile');

// A provider's list as rpcd reads it: walked a country at a time, never held
// whole, waiting less for a reader slot than background work does, since
// rpcd answers one call at a time (burrow.cachefile).
function list_source(path) {
	return { path: path, wait_ms: _cachefile.RPC_READER_WAIT_MS };
}
const LIST_BUSY = 'the server list is being read by other work; try again shortly';
const _instance = require('burrow.instance');
const _loader = require('burrow.provider');

function req_instance(uci, request) {
	let a = (request && request.args) ? request.args : {};
	let name = (a.instance == null || a.instance == '') ? 'main' : validate_instance(a.instance);
	if (!name || uci.get('burrow', name) == null)
		return null;
	return name;
}

// Full status object: runtime status + rotation.last_success/next_run +
// routing detection.
function build_status(uci, name) {
	let st = status_mod.status(uci, name);
	let state = _rotate.read_state(name);
	if (state && state.last_success)
		st.rotation.last_success = state.last_success;
	let s = load_settings(uci, name);
	st.rotation.next_run = next_rotation(s, _rotate.last_attempt_ts(name), time());
	st.routing = detect_routing(uci, s, true);
	return st;
}

const methods = {};

// ── Read methods ─────────────────────────────────────────────────────────

methods.status = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let name = req_instance(uci, request);
		if (!name)
			return { error: 'no such instance' };
		return build_status(uci, name);
	}
};

methods.instances = {
	call: function(request) {
		let uci = cursor();
		let out = [];
		for (let name in list_instances(uci))
			push(out, build_status(uci, name));
		return { instances: out };
	}
};

// The provider a request is about: `provider` when given, else the
// provider of `instance` (default 'main'). { provider } or { error }.
function req_provider(uci, request) {
	let a = (request && request.args) ? request.args : {};
	let id = (a.provider != null && a.provider != '') ? _common.validate_provider_id('' + a.provider) : null;
	if (id == null) {
		if (a.provider != null && a.provider != '')
			return { error: 'invalid provider id' };
		let name = req_instance(uci, request);
		id = name ? load_settings(uci, name).provider : null;
		if (!id)
			return { error: 'no provider: pass "provider" or an instance that has one' };
	}
	let r = _instance.provider(id);
	return r.ok ? { provider: r.provider } : { error: join('; ', r.problems) };
}

// A provider's answer to the UI: the result as it is, or the error message
// with the contract code kept alongside, so the page can react to
// not_logged_in, device_limit and the like.
function answer_of(res) {
	if (type(res) == 'object' && res.ok === false && type(res.error) == 'object')
		return { ok: false, error: res.error.message, code: res.error.code,
			retry_after: res.error.retry_after };
	return res;
}

// The capabilities as the UI may see them: JSON only, so an option's
// pattern travels as its source text.
function public_caps(caps) {
	let out = {};
	for (let k, v in caps)
		out[k] = v;
	let opts = [];
	for (let o in (caps.options || [])) {
		let c = {};
		for (let k, v in o)
			c[k] = (k == 'pattern' && type(v) == 'regexp') ? ('' + v) : v;
		push(opts, c);
	}
	out.options = opts;
	return out;
}

// The installed providers, for the instance form and the sign-in card.
methods.providers = {
	call: function(request) {
		let out = [];
		for (let id in _loader.installed()) {
			let r = _instance.provider(id);
			if (r.ok)
				push(out, { id: id, name: r.provider.name, contract_version: r.provider.contract_version,
					capabilities: public_caps(r.provider.capabilities),
					rpc: map(keys(r.provider.rpc || {}), function(n) {
						return { name: n, access: r.provider.rpc[n].access }; }) });
			else
				push(out, { id: id, unavailable: true, problems: r.problems });
		}
		return { providers: out };
	}
};

// The provider's session, for the sign-in card. Local by contract: the page
// polls it.
methods.session_state = {
	args: { provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_provider(uci, request);
		if (p.error)
			return { error: p.error };
		let st = _instance.call(p.provider, 'session_status', { uci: uci }, []);
		if (type(st) != 'object')
			return { error: 'the provider reported no session state' };
		st.provider = p.provider.id;
		return st;
	}
};

methods.locations = {
	args: { provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_provider(uci, request);
		if (p.error)
			return { error: p.error };
		let id = p.provider.id;
		let path = cache_file_path(load_settings(uci), id);
		let head = _cache.cache_head(path);
		let src = list_source(path);
		let countries = head ? _cache.locations_tree(src, p.provider.capabilities) : null;
		if (head && !countries && src.error == 'busy')
			return { error: LIST_BUSY, provider: id };
		if (!countries)
			return { available: false, state: 'missing', provider: id,
				fetch: _cache.read_fetch_status(id) };
		return {
			available: true,
			provider: id,
			state: _cache.cache_is_stale(path) ? 'stale' : 'ready',
			countries: countries,
			stats: head.stats,
			cache_info: head.cache_info,
			cached_at: head.cached_at,
			fetch: _cache.read_fetch_status(id)
		};
	}
};

// Relays for a location set (or the legacy country/city pair). No reply may
// exceed one ubus message: ubusd disconnects rpcd for a larger one, and rpcd
// exits. A large country does not fit, so the list is paged — but
// only for a caller that asks with `offset`, then follows `next` as `offset`
// until a page comes back without it. `generation` names the cache a page was
// cut from; pages of two different caches do not belong in one list.
//
// Without `offset` the answer is the original one, { relays, available }, as
// long as it fits. A caller from before the paging — an already-open LuCI
// page, a script — reads `relays` as the whole list, so a selection too large
// for one reply is refused with { error, paged: true } rather than cut short.
const SERVERS_TOO_LARGE = 'too many servers for one reply: reload the page to load ' +
	'them in pages (scripts: pass "offset", then follow "next")';

methods.servers = {
	args: { provider: '', instance: '', country: '', city: '', hop_mode: '', locations: [], offset: 0 },
	call: function(request) {
		let a = request.args;
		let uci = cursor();
		let p = req_provider(uci, request);
		if (p.error)
			return { error: p.error, relays: [], available: false };
		let path = cache_file_path(load_settings(uci), p.provider.id);
		let head = _cache.cache_head(path);
		if (!head)
			return { relays: [], available: false };
		let src = list_source(path);
		let busy = function() {
			return (src.error == 'busy') ? { error: LIST_BUSY, available: true }
				: (src.error ? { relays: [], available: false } : null);
		};

		// Built while the list is walked, holding no more than the reply:
		// one page, or the whole selection only as long as it fits one reply.
		let reply = function(filter) {
			let budget = _cache.SERVERS_PAGE_BUDGET;
			if (a.offset == null) {
				// The exact wire size of { relays, available }, counted as the
				// servers are collected.
				let base = _cache.reply_size({ available: true }) + _cache.blob_size('relays', []);
				let r = _cache.collect_scan(src, filter, _cache.REPLY_LIMIT, base, budget);
				if (!r)
					return busy() || { relays: [], available: false };
				if (r.error)
					return { error: r.error, available: true };
				if (r.too_large)
					return { error: SERVERS_TOO_LARGE, paged: true, available: true };
				return { relays: r.list, available: true };
			}
			let p = _cache.page_scan(src, filter, a.offset, budget);
			if (!p)
				return busy() || { relays: [], available: false };
			if (p.error)
				return { error: p.error, available: true };
			p.available = true;
			p.generation = _cache.cache_generation(path, head);
			// The page budget leaves room for these fields; this is the check
			// that holds whatever they turn out to weigh.
			if (_cache.reply_size(p) > _cache.REPLY_LIMIT)
				return { error: 'page too large to send', available: true };
			return p;
		};
		let hop = '' + (a.hop_mode || '');
		// A location set wins over the single country/city arguments, mirroring
		// how the backend itself selects.
		if (type(a.locations) == 'array' && length(a.locations) > 0) {
			let set = [];
			for (let e in a.locations) {
				if (type(e) != 'string')
					continue;
				let cc = validate_country_code(e);
				if (cc) {
					push(set, cc);
					continue;
				}
				let lc_ = validate_location_code(e);
				if (lc_)
					push(set, lc_);
			}
			if (!length(set))
				return { relays: [], available: true };
			return reply(_cache.relay_filter(set, null, null, hop));
		}

		let cc = validate_country_code('' + (a.country || ''));
		let city = a.city ? validate_location_code('' + a.city) : '';
		if (!cc && !city)
			return { relays: [], available: true };
		return reply(_cache.relay_filter(null, cc || '', city || '', hop));
	}
};

methods.external_ip = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let name = req_instance(uci, request);
		if (!name)
			return { error: 'no such instance' };
		let iface = load_settings(uci, name).interface;
		// Bound to the tunnel device on purpose: this is the one check that
		// proves traffic really leaves through the VPN, which a handshake
		// alone does not.
		for (let url in [ 'https://api.ipify.org', 'https://ifconfig.me/ip' ]) {
			let r = _common.run([ 'curl', '-s', '-m', '8', '--interface', iface, url ]);
			let ip = trim(r.stdout || '');
			// one_line() first: this is a third party's HTTP response, and
			// `^...$` matches a LINE, so without it anything at all was
			// accepted as long as the first line looked like an address.
			if (r.code == 0 && length(ip) > 0 && length(ip) <= 45 &&
			    _common.one_line(ip) && match(ip, /^[0-9a-fA-F:.]+$/))
				return { ip: ip, interface: iface };
		}
		return { error: 'could not determine the external IP' };
	}
};

// The account card: the provider's account_info (online, on demand).
methods.account = {
	args: { provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_provider(uci, request);
		if (p.error)
			return { error: p.error };
		if (!p.provider.account_info)
			return { error: 'this provider has no account card', code: 'unsupported' };
		return answer_of(_instance.call(p.provider, 'account_info', { uci: uci }, []));
	}
};

// The account's devices, where the provider limits them (device_limit). The
// UI marks which belong to which instance by matching ids against the
// registrations; the provider only lists them.
methods.devices = {
	args: { provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_provider(uci, request);
		if (p.error)
			return { error: p.error };
		if (!p.provider.list_devices)
			return { error: 'this provider does not limit devices', code: 'unsupported' };
		return answer_of(_instance.call(p.provider, 'list_devices', { uci: uci }, []));
	}
};

// A provider's own call. The access the provider declared for the method
// must match the rpcd method used, so the read half of the ACL can never
// reach a write method.
function relay_rpc(request, access) {
	let uci = cursor();
	let p = req_provider(uci, request);
	if (p.error)
		return { ok: false, error: p.error, code: 'invalid_input' };
	let a = request.args;
	let name = '' + (a.method || '');
	let r = (type(p.provider.rpc) == 'object') ? p.provider.rpc[name] : null;
	if (type(r) != 'object')
		return { ok: false, error: sprintf('%s has no method "%s"', p.provider.name, name), code: 'unsupported' };
	if (r.access != access)
		return { ok: false, error: sprintf('method "%s" needs %s access', name, r.access), code: 'invalid_input' };
	let args = (type(a.args) == 'object') ? a.args : {};
	let ctx = _instance.context(p.provider, { uci: uci });
	let res = _loader.invoke(r, 'call', [ ctx, args ]);
	return answer_of(res);
}

methods.provider_rpc = {
	args: { provider: '', instance: '', method: '', args: {} },
	call: function(request) {
		return relay_rpc(request, 'read');
	}
};

// ── Write methods ────────────────────────────────────────────────────────

// Sign in: the payload goes to the provider unchanged and its answer comes
// back unchanged — { ok }, { ok: false, next: { step, data } } for another
// step, or an error. The payload's values are redacted from anything the
// provider logs during the call. A successful sign-in starts a refresh of a
// list that needs a session, since the list may depend on the account.
methods.login = {
	args: { provider: '', instance: '', payload: {} },
	call: function(request) {
		let uci = cursor();
		let p = req_provider(uci, request);
		if (p.error)
			return { error: p.error };
		let payload = request.args.payload;
		if (type(payload) != 'object')
			return { error: 'the login payload must be an object', code: 'invalid_input' };
		let res = _instance.call(p.provider, 'login', { uci: uci, payload: payload }, [ payload ]);
		if (res.ok && p.provider.capabilities.servers_need_login)
			_common.run([ 'sh', '-c', '/usr/bin/burrow-cache-update ' + p.provider.id + ' >/dev/null 2>&1 &' ]);
		return answer_of(res);
	}
};

// Refresh the session now (maintain with force), whatever the clock says.
methods.refresh_session = {
	args: { provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_provider(uci, request);
		if (p.error)
			return { error: p.error };
		if (!p.provider.maintain)
			return { error: 'this provider has no session to refresh', code: 'unsupported' };
		return answer_of(_instance.call(p.provider, 'maintain', { uci: uci }, [ { force: true } ]));
	}
};

// Signing out invalidates every credential the provider's tunnels depend
// on, so they are taken down first rather than left up on a session that no
// longer exists. Instances of other providers are not touched. Their keys
// stay registered: registrations outlive sessions.
methods.logout = {
	args: { provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_provider(uci, request);
		if (p.error)
			return { error: p.error };
		// Every one of them stopped first, or no sign-out: an instance that
		// could not be stopped (another operation of it still runs) would
		// keep running on a session that no longer exists. The ones already
		// stopped are named, and the sign-out can simply be asked again.
		let stopped = [];
		for (let name in list_instances(uci)) {
			if (load_settings(uci, name).provider != p.provider.id)
				continue;
			let d = _apply.disconnect(uci, name, RPC_WAIT_MS);
			if (d.error)
				return { error: sprintf('could not stop %s (%s); not signed out%s', name, d.error,
					length(stopped) ? '; already stopped: ' + join(', ', stopped) : ''),
					code: d.code || 'busy', stopped: stopped };
			push(stopped, name);
		}
		return answer_of(_instance.call(p.provider, 'logout', { uci: uci }, []));
	}
};

// Free one of the account's device slots (after a device_limit refusal).
methods.remove_device = {
	args: { provider: '', instance: '', id: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_provider(uci, request);
		if (p.error)
			return { error: p.error };
		if (!p.provider.remove_device)
			return { error: 'this provider does not limit devices', code: 'unsupported' };
		let id = '' + (request.args.id || '');
		if (!length(id) || !_common.one_line(id) || length(id) > 128)
			return { error: 'invalid device id', code: 'invalid_input' };
		return answer_of(_instance.call(p.provider, 'remove_device', { uci: uci }, [ id ]));
	}
};

methods.provider_rpc_write = {
	args: { provider: '', instance: '', method: '', args: {} },
	call: function(request) {
		return relay_rpc(request, 'write');
	}
};

// Renew the instance's key registration now (normally the daemon does this
// ahead of expiry).
methods.key_renew = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let name = req_instance(uci, request);
		if (!name)
			return { error: 'no such instance' };
		return answer_of(_apply.renew_registration(uci, name, RPC_WAIT_MS));
	}
};

methods.apply = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let name = req_instance(uci, request);
		if (!name)
			return { error: 'no such instance' };
		return _apply.apply(uci, name, RPC_WAIT_MS);
	}
};

// Asynchronous apply for the UI. `apply` above stays synchronous for scripts
// and the CLI, but a first connect can take tens of seconds and rpcd answers
// one call at a time — long enough that the browser's own rollback
// confirmation went unserved and the config was reverted underneath the user.
// Same shape as refresh_locations/refresh_status: start, then poll.
methods.apply_start = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let name = req_instance(uci, request);
		if (!name)
			return { error: 'no such instance' };
		return _apply.start_apply(name);
	}
};

// Apply progress/outcome for the UI.
methods.apply_status = {
	call: function(request) {
		return _apply.apply_status_report() || { state: 'idle' };
	}
};

methods.rotate_now = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let name = req_instance(uci, request);
		if (!name)
			return { error: 'no such instance' };
		return _rotate.rotate(uci, name, RPC_WAIT_MS);
	}
};

methods.disconnect = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let name = req_instance(uci, request);
		if (!name)
			return { error: 'no such instance' };
		return _apply.disconnect(uci, name, RPC_WAIT_MS);
	}
};

// Drop the instance's WireGuard identity (key, peer, certificate) while
// keeping its settings, so it returns to "not configured" rather than
// disappearing. Deliberately separate from disconnect, which only parks the
// tunnel, and from delete_instance, which removes the section as well.
methods.clear_credentials = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let name = req_instance(uci, request);
		if (!name)
			return { error: 'no such instance' };
		return _apply.clear_credentials(uci, name, RPC_WAIT_MS);
	}
};

// Instance management. These deliberately do NOT go through req_instance():
// it defaults an empty argument to 'main', and a create/delete that quietly
// acts on 'main' because the caller sent nothing is not a mistake worth being
// forgiving about — deleting 'main' resets every one of its settings.
function named_instance(request) {
	let a = (request && request.args) ? request.args : {};
	if (a.instance == null || a.instance == '')
		return null;
	return validate_instance(a.instance);
}

methods.create_instance = {
	args: { instance: '', provider: '' },
	call: function(request) {
		let name = named_instance(request);
		if (!name)
			return { error: 'invalid instance name' };
		let p = request.args.provider;
		return _apply.create_instance(cursor(), name, (p != null && p != '') ? '' + p : null, RPC_WAIT_MS);
	}
};

methods.delete_instance = {
	args: { instance: '' },
	call: function(request) {
		let name = named_instance(request);
		if (!name)
			return { error: 'invalid instance name' };
		let uci = cursor();
		if (uci.get('burrow', name) == null)
			return { error: 'no such instance' };
		return _apply.delete_instance(uci, name, RPC_WAIT_MS);
	}
};

// A provider's own options (scope 'globals'), written and committed by the
// backend: the LuCI row that edits them sends only them, and nothing is
// staged in the caller's uci session. `values` maps an option name without
// the `<id>_` prefix to its value; '' removes it. The provider is named,
// never taken from an instance: these options are the provider's, not an
// instance's.
methods.set_provider_options = {
	args: { provider: '', values: {} },
	call: function(request) {
		let a = (request && request.args) ? request.args : {};
		let id = (a.provider != null && a.provider != '') ? _common.validate_provider_id('' + a.provider) : null;
		if (id == null)
			return { ok: false, error: 'name the provider', code: 'invalid_input' };
		let r = _instance.provider(id);
		if (!r.ok)
			return { ok: false, error: join('; ', r.problems), code: 'invalid_input' };
		let res = _instance.set_provider_options(cursor(), r.provider, a.values);
		if (res.ok)
			return res;
		let out = { ok: false, error: res.error.message, code: res.error.code };
		if (res.error.option != null)
			out.option = res.error.option;
		return out;
	}
};

// Start a refresh of one provider's server list. Detached: the fetch takes
// seconds and must not block the ubus call. A list that needs a session is
// refused without one, before anything starts.
methods.refresh_locations = {
	args: { provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_provider(uci, request);
		if (p.error)
			return { error: p.error };
		let id = p.provider.id;
		if (p.provider.capabilities.servers_need_login) {
			let st = _instance.call(p.provider, 'session_status', { uci: uci }, []);
			if (type(st) != 'object' || st.logged_in !== true)
				return { error: 'not logged in', code: 'not_logged_in' };
		}
		let st = _cache.read_fetch_status(id);
		if (st && st.state == 'running')
			return { already_running: true, fetch: st };
		_common.run([ 'sh', '-c', '/usr/bin/burrow-cache-update ' + id + ' >/dev/null 2>&1 &' ]);
		return { started: true };
	}
};

// Cache-refresh progress for the UI.
methods.refresh_status = {
	args: { provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_provider(uci, request);
		if (p.error)
			return { error: p.error };
		return _cache.read_fetch_status(p.provider.id) || { state: 'idle' };
	}
};

// The methods that change something (the ACL's write half). While the package
// is being removed none of them runs: nothing may be set up again under the
// removal (burrow.common, "Removal of the package"). Each holds
// RPC_WRITE_LOCK for its whole run and looks at the hold once it has it, so
// a write that got in before the hold finishes before the removal takes
// anything back; the removal waits for that lock. The reads are untouched.
const WRITE_METHODS = [ 'login', 'refresh_session', 'logout', 'remove_device', 'provider_rpc_write', 'key_renew',
	'apply', 'apply_start', 'disconnect', 'clear_credentials', 'refresh_locations', 'rotate_now', 'create_instance',
	'delete_instance', 'set_provider_options' ];
for (let name in WRITE_METHODS) {
	let inner = methods[name].call;
	methods[name].call = function(request) {
		let removing = { error: 'burrow is being removed; nothing more is changed', code: 'busy' };
		if (_common.uninstall_held())
			return removing;
		let l = _common.acquire_owned_lock(_common.RPC_WRITE_LOCK);
		if (!l)
			return { error: 'another change is still being made; try again', code: 'busy' };
		if (_common.uninstall_held()) {
			_common.release_owned_lock(l);
			return removing;
		}
		let res, failure;
		try {
			res = inner(request);
		} catch (e) {
			failure = e;
		}
		_common.release_owned_lock(l);
		if (failure)
			die(failure.message);
		return res;
	};
}

return { burrow: methods };
