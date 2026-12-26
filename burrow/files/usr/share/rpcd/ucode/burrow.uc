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
const _routing = require('burrow.routing');
const detect_routing = _routing.detect;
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
const _account = require('burrow.account');

// The private directory (burrow.common private_dir), made as rpcd loads the
// plugin, root's: no engine can be first at its name.
_common.private_dir();

// The instance a request names: { name } or the error to answer with. There
// is no default instance, so a request that names none is refused.
function req_instance(uci, request) {
	let a = (request && request.args) ? request.args : {};
	if (a.instance == null || a.instance == '')
		return { error: 'no instance given: pass "instance"', code: 'invalid_input' };
	let name = validate_instance(a.instance);
	if (!name || uci.get('burrow', name) != 'instance')
		return { error: 'no such instance' };
	return { name: name };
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
	// What an empty MTU comes to at the next connect or rotation, whatever is
	// set now; 1420 is what netifd gives an interface without one. Of no
	// meaning for a process tunnel.
	st.routing.auto_mtu = _routing.automatic_mtu(uci, s.interface, st.routing.wan_mtu,
		_instance.resolve(uci, name).s.provider_mtu) || 1420;
	return st;
}

const methods = {};

// ── Read methods ─────────────────────────────────────────────────────────

methods.status = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let req = req_instance(uci, request);
		if (req.error)
			return req;
		let name = req.name;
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

// The account a request is about, and its provider: `account` when given;
// else the account of `instance`; else `provider`, standing
// for that provider's account while it has exactly one — so a page that
// still names providers keeps working, and is told to name the account as
// soon as there are two. { account, provider, scope, list } or { error, code }.
function req_account(uci, request) {
	let a = (request && request.args) ? request.args : {};
	let id = null;
	if (a.account != null && a.account != '') {
		id = _common.validate_account_id('' + a.account);
		if (!id || uci.get('burrow', id) != 'account')
			return { error: 'no such account', code: 'invalid_input' };
	} else if (a.provider != null && a.provider != '') {
		let pid = _common.validate_provider_id('' + a.provider);
		if (!pid)
			return { error: 'invalid provider id', code: 'invalid_input' };
		// Which account a provider stands for is decided on every account
		// section of it, one being removed included: with two configured,
		// it names neither, even while one of them is held. A held or
		// deleted one is refused below, never swapped for the other.
		let list = [];
		uci.foreach('burrow', 'account', function(sec) {
			let aid = _common.validate_account_id(sec['.name']);
			if (aid && sec.provider == pid)
				push(list, aid);
		});
		if (!length(list)) {
			let r = _instance.provider(pid);
			return r.ok ? { error: 'there is no account of this provider; add one first', code: 'no_account' }
				: { error: join('; ', r.problems), code: 'invalid_input' };
		}
		if (length(list) > 1)
			return { error: 'this provider has several accounts; name the account', code: 'invalid_input' };
		id = list[0];
	} else {
		let req = req_instance(uci, request);
		id = req.name ? load_settings(uci, req.name).account : null;
		if (!id)
			return { error: 'no account: pass "account" or an instance that has one', code: 'invalid_input' };
	}
	if (_common.account_dead(id))
		return { error: 'the account is being removed', code: 'account_removed' };
	let pid = _common.account_provider(uci, id);
	let r = pid ? _instance.provider(pid) : { ok: false, problems: [ 'the account names no provider' ] };
	if (!r.ok)
		return { error: join('; ', r.problems), code: 'account_unavailable' };
	return { account: id, provider: r.provider, scope: { kind: 'account', id: id },
		list: _instance.list_key_of(uci, id) };
}

// The argument burrow-cache-update takes for list `key`.
function list_arg(key) {
	return (type(key) == 'object') ? 'account:' + key.id : '' + key;
}

// The plan tier of account `p` the selection uses, or null for a provider
// whose plans do not differ (burrow.instance fit does the same).
function account_tier_limit(p) {
	if (p.provider.capabilities.tiered !== true)
		return null;
	let t = _common.account_tier(p.account);
	return t ? t.tier : 0;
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
	args: { account: '', provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { error: p.error, code: p.code };
		let st = _instance.call(p.provider, 'session_status', { uci: uci, scope: p.scope }, []);
		if (type(st) != 'object')
			return { error: 'the provider reported no session state' };
		// `account` is the provider's own name for the signed-in user
		// (contract session_status); the burrow account is account_id.
		st.provider = p.provider.id;
		st.account_id = p.account;
		return st;
	}
};

methods.locations = {
	args: { account: '', provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { error: p.error, code: p.code };
		let id = p.provider.id;
		let path = cache_file_path(_common.load_shared(uci), p.list);
		let head = _cache.cache_head(path);
		let src = list_source(path);
		// What the account's plan includes, counted alone.
		let countries = head ? _cache.locations_tree(src, p.provider.capabilities, account_tier_limit(p)) : null;
		if (head && !countries && src.error == 'busy')
			return { error: LIST_BUSY, provider: id, account: p.account };
		if (!countries)
			return { available: false, state: 'missing', provider: id, account: p.account,
				fetch: _cache.read_fetch_status(p.list) };
		return {
			available: true,
			provider: id,
			account: p.account,
			state: _cache.cache_is_stale(path) ? 'stale' : 'ready',
			countries: countries,
			stats: head.stats,
			cache_info: head.cache_info,
			cached_at: head.cached_at,
			fetch: _cache.read_fetch_status(p.list)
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
	args: { account: '', provider: '', instance: '', country: '', city: '', hop_mode: '', locations: [], offset: 0 },
	call: function(request) {
		let a = request.args;
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { error: p.error, code: p.code, relays: [], available: false };
		let path = cache_file_path(_common.load_shared(uci), p.list);
		let tier = account_tier_limit(p);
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
			return reply(_cache.relay_filter(set, null, null, hop, tier));
		}

		let cc = validate_country_code('' + (a.country || ''));
		let city = a.city ? validate_location_code('' + a.city) : '';
		if (!cc && !city)
			return { relays: [], available: true };
		return reply(_cache.relay_filter(null, cc || '', city || '', hop, tier));
	}
};

methods.external_ip = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let req = req_instance(uci, request);
		if (req.error)
			return req;
		let name = req.name;
		let iface = load_settings(uci, name).interface;
		// A process tunnel: the trace of 1.1.1.1 through its TUN, its one
		// `ip=` line (burrow.probe external_ip).
		if (require('burrow.tunnel').is_process(uci, name))
			return require('burrow.probe').external_ip(iface);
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
	args: { account: '', provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { error: p.error, code: p.code };
		if (!p.provider.account_info)
			return { error: 'this provider has no account card', code: 'unsupported' };
		return answer_of(_instance.call(p.provider, 'account_info', { uci: uci, scope: p.scope }, []));
	}
};

// The account's devices, where the provider limits them (device_limit). The
// UI marks which belong to which instance by matching ids against the
// registrations; the provider only lists them.
methods.devices = {
	args: { account: '', provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { error: p.error, code: p.code };
		if (!p.provider.list_devices)
			return { error: 'this provider does not limit devices', code: 'unsupported' };
		return answer_of(_instance.call(p.provider, 'list_devices', { uci: uci, scope: p.scope }, []));
	}
};

// Run fn under the apply lock, taken without waiting. While an apply holds
// it the call is refused busy before anything is asked of a provider, and
// while the call holds it no apply starts.
function under_apply_lock(fn) {
	let l = _common.acquire_lock(_common.APPLY_LOCK_FILE, _common.APPLY_MAX_RUNTIME);
	let refused = l ? null : _common.lock_refused();
	if (refused != null)
		return { error: 'the private directory cannot be used: ' + refused, code: 'unavailable' };
	if (!l)
		return { error: 'an apply is running; try again in a moment', code: 'busy' };
	return _common.holding(l, fn);
}

// A provider's own call. The access the provider declared for the method
// must match the rpcd method used, so the read half of the ACL can never
// reach a write method.
function relay_rpc(request, access) {
	let uci = cursor();
	let p = req_account(uci, request);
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
	// A write method may ask for the apply lock (apply_lock: true): it is
	// taken without waiting then, as remove_device takes it for a provider of
	// exclusive devices.
	let call = function() {
		let ctx = _instance.context(p.provider, { uci: uci, scope: p.scope });
		return answer_of(_loader.invoke(r, 'call', [ ctx, args ]));
	};
	if (access == 'write' && r.apply_lock === true)
		return under_apply_lock(call);
	return call();
}

methods.provider_rpc = {
	args: { account: '', provider: '', instance: '', method: '', args: {} },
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
	args: { account: '', provider: '', instance: '', payload: {} },
	call: function(request) {
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { error: p.error, code: p.code };
		let payload = request.args.payload;
		if (type(payload) != 'object')
			return { error: 'the login payload must be an object', code: 'invalid_input' };
		let res = _instance.call(p.provider, 'login', { uci: uci, scope: p.scope, payload: payload }, [ payload ]);
		if (res.ok && p.provider.capabilities.login == 'device_code') {
			// A device-code sign-in is completed in recorded stages
			// (burrow.account finish_login), from here when this call is
			// the one that signed in, and by the daemon otherwise; the
			// server list is the daemon's, at its next tick.
			_account.finish_login(uci, p.account, { defer_list: true });
		} else if (res.ok) {
			// A new session: the tier of any earlier one is not this one's,
			// and an answer still under way for it is dropped. Then the
			// plan's tier, read for the servers it is offered (contract
			// capabilities.tiered); until it is read, the lowest plan's.
			_common.new_account_session(p.account);
			_account.read_tier(uci, p.account);
			if (p.provider.capabilities.servers_need_login)
				_common.run([ 'sh', '-c', '/usr/bin/burrow-cache-update ' + _common.sh_quote(list_arg(p.list)) +
					' >/dev/null 2>&1 &' ]);
		}
		return answer_of(res);
	}
};

// Refresh the session now (maintain with force), whatever the clock says.
methods.refresh_session = {
	args: { account: '', provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { error: p.error, code: p.code };
		if (!p.provider.maintain)
			return { error: 'this provider has no session to refresh', code: 'unsupported' };
		return answer_of(_instance.call(p.provider, 'maintain', { uci: uci, scope: p.scope }, [ { force: true } ]));
	}
};

// Signing out invalidates every credential the account's tunnels depend
// on, so they are taken down first rather than left up on a session that no
// longer exists. Instances of other accounts are not touched. Their keys
// stay registered: registrations outlive sessions. The plan tier recorded
// goes with the session: the next sign-in may be another plan, and until
// its own tier is read the account is offered the servers every plan has.
methods.logout = {
	args: { account: '', provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { error: p.error, code: p.code };
		// Every one of them stopped first, or no sign-out: an instance that
		// could not be stopped (another operation of it still runs) would
		// keep running on a session that no longer exists. The ones already
		// stopped are named, and the sign-out can simply be asked again.
		let stopped = [];
		for (let name in list_instances(uci)) {
			if (load_settings(uci, name).account != p.account)
				continue;
			// A process tunnel's engine is stopped and its configuration
			// deleted, its guards kept: it stays enabled, its networks
			// blocked until it signs in again (burrow.process).
			let d = require('burrow.tunnel').is_process(uci, name)
				? require('burrow.process').logout_stop(name, RPC_WAIT_MS)
				: _apply.disconnect(uci, name, RPC_WAIT_MS);
			if (d.error)
				return { error: sprintf('could not stop %s (%s); not signed out%s', name, d.error,
					length(stopped) ? '; already stopped: ' + join(', ', stopped) : ''),
					code: d.code || 'busy', stopped: stopped };
			push(stopped, name);
		}
		let res = _instance.call(p.provider, 'logout', { uci: uci, scope: p.scope }, []);
		if (res.ok)
			_common.new_account_session(p.account);
		return answer_of(res);
	}
};

// Free one of the account's device slots (after a device_limit refusal).
methods.remove_device = {
	args: { account: '', provider: '', instance: '', id: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { error: p.error, code: p.code };
		if (!p.provider.remove_device)
			return { error: 'this provider does not limit devices', code: 'unsupported' };
		let id = '' + (request.args.id || '');
		if (!length(id) || !_common.one_line(id) || length(id) > 128)
			return { error: 'invalid device id', code: 'invalid_input' };
		let remove = function() {
			return answer_of(_instance.call(p.provider, 'remove_device', { uci: uci, scope: p.scope }, [ id ]));
		};
		// Devices only one instance may use (contract exclusive_devices): a
		// device becomes an instance's only in an apply, which holds the
		// write lock this method holds (rpcd's apply) or the apply lock (a
		// detached apply). That one is tried here without waiting: while an
		// apply runs, nothing is removed, and while a device is being
		// removed, no apply starts.
		if (!require('burrow.contract').exclusive_devices(p.provider.capabilities))
			return remove();
		return under_apply_lock(remove);
	}
};

methods.provider_rpc_write = {
	args: { account: '', provider: '', instance: '', method: '', args: {} },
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
		let req = req_instance(uci, request);
		if (req.error)
			return req;
		let name = req.name;
		return answer_of(_apply.renew_registration(uci, name, RPC_WAIT_MS));
	}
};

methods.apply = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let req = req_instance(uci, request);
		if (req.error)
			return req;
		let name = req.name;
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
		let req = req_instance(uci, request);
		if (req.error)
			return req;
		let name = req.name;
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
		let req = req_instance(uci, request);
		if (req.error)
			return req;
		let name = req.name;
		return _rotate.rotate(uci, name, RPC_WAIT_MS);
	}
};

methods.disconnect = {
	args: { instance: '' },
	call: function(request) {
		let uci = cursor();
		let req = req_instance(uci, request);
		if (req.error)
			return req;
		let name = req.name;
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
		let req = req_instance(uci, request);
		if (req.error)
			return req;
		let name = req.name;
		return _apply.clear_credentials(uci, name, RPC_WAIT_MS);
	}
};

// Instance management: a create or a delete takes a valid name, whether or
// not a section of that name exists yet.
function named_instance(request) {
	let a = (request && request.args) ? request.args : {};
	if (a.instance == null || a.instance == '')
		return null;
	return validate_instance(a.instance);
}

methods.create_instance = {
	args: { instance: '', account: '', provider: '' },
	call: function(request) {
		let name = named_instance(request);
		if (!name)
			return { error: 'invalid instance name' };
		let uci = cursor();
		let a = request.args;
		let account = null;
		// The account it is created on; a provider stands for its one account
		// (req_account), and neither creates it without one.
		if ((a.account != null && a.account != '') || (a.provider != null && a.provider != '')) {
			let p = req_account(uci, { args: { account: a.account, provider: a.provider } });
			if (p.error)
				return { error: p.error, code: p.code };
			account = p.account;
		}
		return _apply.create_instance(uci, name, account, RPC_WAIT_MS);
	}
};

// ── Accounts ─────────────────────────────────────────────────────────────

// The accounts, for the Providers tab: read locally (burrow.account describe).
methods.accounts = {
	call: function(request) {
		return { accounts: _account.describe(cursor()) };
	}
};

methods.create_account = {
	args: { provider: '', label: '' },
	call: function(request) {
		let a = request.args || {};
		return _account.create(cursor(), '' + (a.provider || ''), a.label);
	}
};

methods.rename_account = {
	args: { account: '', label: '' },
	call: function(request) {
		let a = request.args || {};
		return _account.rename(cursor(), '' + (a.account || ''), a.label);
	}
};

methods.delete_account = {
	args: { account: '' },
	call: function(request) {
		let a = request.args || {};
		return _account.remove(cursor(), '' + (a.account || ''));
	}
};

// Move an instance to another account (burrow.account set_instance_account):
// `preview` answers the settings plan and changes nothing; `confirm` answers
// what the plan asked to confirm.
methods.set_instance_account = {
	args: { instance: '', account: '', confirm: {}, preview: false },
	call: function(request) {
		let a = request.args || {};
		let name = named_instance(request);
		if (!name)
			return { error: 'invalid instance name', code: 'invalid_input' };
		return _account.set_instance_account(cursor(), name, '' + (a.account || ''),
			{ confirm: (type(a.confirm) == 'object') ? a.confirm : null, preview: a.preview === true,
			  wait_ms: RPC_WAIT_MS });
	}
};

// An account's provider options (scope 'account'), checked against their
// declarations and written on the account's section. The account is named (or its provider,
// while that has one account): never taken from an instance, since the
// options are the account's and every instance of it gets them. A write
// already running answers busy at once.
methods.set_provider_options = {
	args: { account: '', provider: '', values: {} },
	call: function(request) {
		let a = (request && request.args) ? request.args : {};
		if ((a.account == null || a.account == '') && (a.provider == null || a.provider == ''))
			return { ok: false, error: 'name the account', code: 'invalid_input' };
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { ok: false, error: p.error, code: p.code };
		let res = _account.set_options(uci, p.account, a.values, 0);
		if (res.ok)
			return res;
		let out = { ok: false, error: res.error, code: res.code };
		if (res.option != null)
			out.option = res.option;
		return out;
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

// Start a refresh of one provider's server list. Detached: the fetch takes
// seconds and must not block the ubus call. A list that needs a session is
// refused without one, before anything starts.
methods.refresh_locations = {
	args: { account: '', provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { error: p.error, code: p.code };
		if (p.provider.capabilities.servers_need_login) {
			let st = _instance.call(p.provider, 'session_status', { uci: uci, scope: p.scope }, []);
			if (type(st) != 'object' || st.logged_in !== true)
				return { error: 'not logged in', code: 'not_logged_in' };
		}
		let st = _cache.read_fetch_status(p.list);
		if (st && (st.state == 'running' || st.state == 'queued'))
			return { already_running: true, fetch: st };
		_common.run([ 'sh', '-c', '/usr/bin/burrow-cache-update ' + _common.sh_quote(list_arg(p.list)) +
			' >/dev/null 2>&1 &' ]);
		return { started: true };
	}
};

// Cache-refresh progress for the UI.
methods.refresh_status = {
	args: { account: '', provider: '', instance: '' },
	call: function(request) {
		let uci = cursor();
		let p = req_account(uci, request);
		if (p.error)
			return { error: p.error, code: p.code };
		return _cache.read_fetch_status(p.list) || { state: 'idle' };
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
	'delete_instance', 'create_account', 'rename_account', 'delete_account', 'set_instance_account',
	'set_provider_options' ];
for (let name in WRITE_METHODS) {
	let inner = methods[name].call;
	methods[name].call = function(request) {
		let removing = { error: 'burrow is being removed; nothing more is changed', code: 'busy' };
		if (_common.uninstall_held())
			return removing;
		let l = _common.acquire_owned_lock(_common.RPC_WRITE_LOCK);
		let refused = l ? null : _common.lock_refused();
		if (refused != null)
			return { error: 'the private directory cannot be used: ' + refused, code: 'unavailable' };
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
