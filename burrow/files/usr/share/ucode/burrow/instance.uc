// SPDX-License-Identifier: MIT
// An instance together with its provider: the one place the core turns an
// instance's settings into "these settings, this provider, this hop mode",
// and the one way the core calls a provider.
//
// Every core path that needs a provider goes through here: apply, rotation,
// the cache refresh, the daemon, the status and rpcd. A call gets a fresh
// context (burrow.ctx), a throw becomes error code 'provider', and an answer
// that is not a contract result is refused rather than half-understood.

'use strict';

const C = require('burrow.contract');
const _common = require('burrow.common');
const P = require('burrow.provider');
const CTX = require('burrow.ctx');

// Functions whose answer is not a result envelope.
const NOT_RESULTS = [ 'session_status', 'validate_options' ];

// The DNS addresses of the instance's variant: from the declaration, or from
// the registration for a variant that says from_registration. Null when the
// variant is 'off' or has no addresses to offer.
function dns_addresses(caps, variant, registration) {
	if (!variant || variant == 'off' || type(caps) != 'object')
		return null;
	for (let d in (caps.dns || [])) {
		if (d.id != variant)
			continue;
		let src = d.from_registration ? ((type(registration) == 'object') ? registration.dns : null) : d;
		if (type(src) != 'object' || type(src.v4) != 'array' || !length(src.v4))
			return null;
		return { v4: src.v4, v6: (type(src.v6) == 'array') ? src.v6 : [] };
	}
	return null;
}

// Fit settings to a provider's capabilities. The hop mode defaults to the
// first declared one and must be one the provider offers: an instance never
// falls back from one fleet to another (a Tor or multi-hop instance must not
// silently become a plain one), nor from its transport to plain UDP. An
// instance with no MTU of its own runs with the one the provider's service
// expects. Returns { ok, s, provider, caps, mode } or { ok: false,
// runnable: false, s, error }.
function fit(s, provider) {
	let caps = provider.capabilities;
	let mode = null;
	if (s.hop_mode == null || s.hop_mode == '')
		mode = caps.hop_modes[0];
	else
		for (let m in caps.hop_modes)
			if (m.id == s.hop_mode)
				mode = m;
	if (!mode)
		return { ok: false, runnable: false, s: s,
			error: sprintf('hop mode "%s" is not offered by %s', s.hop_mode, provider.name) };
	// The transport likewise: one the provider does not offer never becomes
	// plain UDP, which the user turned away from.
	if (s.transport != null && s.transport != 'udp') {
		let t = C.transport(caps, s.transport);
		if (!t)
			return { ok: false, runnable: false, s: s,
				error: sprintf('transport "%s" is not offered by %s', s.transport, provider.name) };
		// Nor does a hop mode it does not carry become another one.
		if (!C.carries(t, mode.id))
			return { ok: false, runnable: false, s: s,
				error: sprintf('transport "%s" does not carry hop mode "%s" at %s', s.transport, mode.id, provider.name) };
		s.relay_mode = t.mode;
	}
	s.provider = provider.id;
	// Whose context the instance's provider calls run in, which list it
	// draws from (the provider's, shared by its accounts, or the account's
	// own: capabilities.servers_scope), and, for a provider whose plans
	// differ in what they may use (capabilities.tiered), the account's tier:
	// the last one read, or 0 — the free servers only — while none is known.
	if (s.account) {
		s.scope = { kind: 'account', id: s.account };
		s.list_key = (caps.servers_scope == 'account') ? { kind: 'account', id: s.account, provider: provider.id }
			: provider.id;
		let t = (caps.tiered === true) ? _common.account_tier(s.account) : null;
		s.tier = (caps.tiered === true) ? (t ? t.tier : 0) : null;
		s.tier_known = (caps.tiered === true) ? (t != null) : null;
	}
	// A process tunnel runs only with its kill switch on and IPv6 blocked:
	// forced here too, for an instance whose interface is not written yet.
	if (C.tunnel_kind(caps) == 'process')
		require('burrow.tunnel').force(s);
	s.hop_mode = mode.id;
	s.mode_entry = mode.entry;
	// Whether this mode can carry IPv6 at all; a server forwards it only when
	// its own flag says so too (burrow.select).
	s.mode_ipv6 = (mode.ipv6 === true && caps.ipv6 != 'none');
	// The DNS variant must be one the provider declares; anything else is
	// treated as 'off' (the core never invents resolvers).
	if (s.vpn_dns != 'off') {
		let known = false;
		for (let d in caps.dns)
			if (d.id == s.vpn_dns)
				known = true;
		if (!known)
			s.vpn_dns = 'off';
	}
	// The resolvers the routing layer writes: from the declaration, or from
	// the instance's registration for a variant bound to it. Loaded at call
	// time: burrow.registration builds on this module.
	let rec = (s.vpn_dns != 'off') ? require('burrow.registration').read(s.name) : null;
	s.dns_servers = dns_addresses(caps, s.vpn_dns, rec ? rec.registration : null);
	// The MTU the provider's service expects is what an instance without one
	// of its own runs with; the interface gets it from the fitted settings,
	// as an apply and a rotation write them. A value of the instance's own
	// wins, and the instance's own option is never written.
	if (s.mtu == null && caps.mtu != null)
		s.mtu = caps.mtu;
	return { ok: true, s: s, provider: provider, caps: caps, mode: mode };
}

// The provider of `id`, or the loader's refusal.
function provider(id, opts) {
	return P.load(id, opts);
}

// Settings + provider of one instance. An instance without option provider,
// or whose provider is missing or broken, is not runnable and says why.
function resolve(uci, name, opts) {
	let s = _common.load_settings(uci, name);
	// An instance whose account is being changed runs nothing until the change
	// is finished (burrow.account set_instance_account): no apply, catch-up,
	// renewal, repair or rotation brings its old tunnel or key back.
	if (uci.get('burrow', s.name, 'account_pending') != null)
		return { ok: false, runnable: false, s: s, action: 'account_change',
			error: 'the change of account is not finished' };
	// The account is what an instance runs with; its provider follows.
	if (!s.account)
		return { ok: false, runnable: false, s: s, action: 'set_account',
			error: s.legacy_provider ? sprintf('instance "%s" names a provider but no account; choose an account', s.name)
				: sprintf('instance "%s" has no account, so it is not runnable', s.name) };
	if (!s.provider)
		return { ok: false, runnable: false, s: s, action: 'set_account',
			error: sprintf('the account of instance "%s" no longer exists; choose another', s.name) };
	if (_common.account_dead(s.account))
		return { ok: false, runnable: false, s: s, action: 'set_account',
			error: sprintf('the account of instance "%s" is being removed; choose another', s.name) };
	let r = P.for_instance(s.name, s.provider, opts);
	if (!r.ok)
		return { ok: false, runnable: false, s: s, action: 'account_unavailable', error: join('; ', r.problems) };
	return fit(s, r.provider);
}

// A context for one call. opts: { instance, settings, uci, payload } plus
// anything burrow.ctx accepts (relocations for tests).
function context(prov, opts) {
	let o = {};
	for (let k, v in (opts || {}))
		o[k] = v;
	o.provider = prov;
	// An instance's calls run in its account's context.
	if (o.scope == null && type(o.settings) == 'object' && type(o.settings.scope) == 'object')
		o.scope = o.settings.scope;
	return CTX.make(o);
}

// Call one provider function with a fresh context. `args` are the arguments
// after the context.
function call(prov, fname, opts, args) {
	let ctx = null;
	try {
		ctx = context(prov, opts);
	} catch (e) {
		return { ok: false, error: { code: 'provider',
			message: 'could not build a context: ' + ((type(e) == 'object') ? e.message : e) } };
	}
	let res = P.invoke(prov, fname, [ ctx, ...(args || []) ]);
	if (index(NOT_RESULTS, fname) >= 0)
		return res;
	let problems = C.validate_result(res, fname == 'login');
	if (length(problems))
		return { ok: false, error: { code: 'provider',
			message: substr(sprintf('%s() answered something that is not a result: %s', fname, problems[0]), 0, 512) } };
	return res;
}

// The providers the instances' accounts are of, each once, in instance
// order.
function providers_in_use(uci) {
	let out = [];
	for (let n in _common.list_instances(uci)) {
		let p = _common.load_settings(uci, n).provider;
		if (p && index(out, p) < 0)
			push(out, p);
	}
	return out;
}

// ── a provider's own options ─────────────────────────────────────────────


function refuse(code, message, option) {
	let e = { code: code, message: message };
	if (option != null)
		e.option = option;
	return { ok: false, error: e };
}

// The write itself, under the lock: the provider's own check over the
// options as they would be, then the globals section and the commit.
function write_options(uci, prov, values, decls, names, account) {
	// The options as they would be, typed, for the provider's own check.
	let raw = CTX.read_options(uci, prov, null, account);
	for (let n in names) {
		if (values[n] == null || values[n] == '')
			delete raw[n];
		else
			raw[n] = values[n];
	}
	if (type(prov.validate_options) == 'function') {
		let typed = {};
		for (let name in keys(decls)) {
			let v = (raw[name] == null) ? null : CTX.typed_option(decls[name], raw[name]);
			typed[name] = (v == null) ? decls[name].default : v;
		}
		let problems = null;
		try {
			problems = prov.validate_options(typed);
		} catch (e) {
			problems = [ 'validate_options() failed: ' + ((type(e) == 'object') ? e.message : e) ];
		}
		for (let p in (type(problems) == 'array' ? problems : [])) {
			let named = null;
			for (let name in keys(decls))
				if (index('' + p, name) == 0 && !match(substr('' + p, length(name), 1), /^[A-Za-z0-9_]$/))
					named = name;
			return refuse('invalid_input', substr('' + p, 0, 256), named);
		}
	}

	// Every change is checked: a set or delete that fails, half way through
	// or on the first option, takes back what this cursor changed and
	// commits nothing. The section is the account's, the one the core reads
	// the options from; an account that is gone, or being removed, is not
	// written to.
	let failed = function(what) {
		let why = uci.error();
		uci.revert('burrow');
		return refuse('config_write', 'the configuration could not be written: ' + what + (why ? ' (' + why + ')' : ''));
	};
	let sect = account;
	if (uci.get('burrow', sect) != 'account' || _common.account_provider(uci, sect) != prov.id)
		return refuse('invalid_input', 'no such account of ' + prov.id);
	if (_common.account_dead(sect))
		return refuse('account_removed', 'the account is being removed');
	let set = {};
	for (let n in names) {
		let opt = prov.id + '_' + n;
		if (values[n] == null || values[n] == '') {
			if (uci.get('burrow', sect, opt) != null && !uci.delete('burrow', sect, opt))
				return failed('removing ' + opt);
			set[n] = null;
		} else {
			if (!uci.set('burrow', sect, opt, values[n]))
				return failed('setting ' + opt);
			set[n] = values[n];
		}
	}
	if (!uci.commit('burrow'))
		return failed('the commit');
	return { ok: true, options: set };
}

// Write some of account `account`'s provider options (scope 'account') and
// nothing else. `values` maps a declared option name, without the `<id>_`
// prefix, to its new raw value; '' or null removes the option, which is its
// default. Every name has to be one the provider declares with the account
// scope (an instance option belongs to its instance's settings), every value
// has to pass its declaration, and the provider's own validate_options() is
// asked about the options as they would be: any problem refuses the whole
// write, naming the option when the problem does. Then the account's section
// is written and burrow committed, under the accounts lock (burrow.common
// with_accounts_lock); a commit that fails is reverted in the cursor and
// reported. Nothing else of the configuration is read into the write or
// touched by it.
//
// Answers { ok: true, options: { <name>: <value or null> } }, the options
// now set, or { ok: false, error: { code, message, option? } } with code
// 'invalid_input', 'account_removed', 'busy' or 'config_write'.
function set_provider_options(uci, prov, values, account, wait_ms) {
	if (type(prov) != 'object' || type(prov.capabilities) != 'object')
		return refuse('invalid_input', 'no such provider');
	if (type(values) != 'object')
		return refuse('invalid_input', 'values has to map option names to values');
	let decls = {};
	for (let d in (type(prov.capabilities.options) == 'array' ? prov.capabilities.options : []))
		decls[d.name] = d;
	let names = sort(keys(values));
	if (!length(names))
		return refuse('invalid_input', 'no option to set');
	for (let n in names) {
		let d = decls[n];
		if (!d)
			return refuse('invalid_input', sprintf('%s declares no option %s', prov.id, n), n);
		if (d.scope != 'account')
			return refuse('invalid_input',
				sprintf('%s_%s belongs to each instance and is saved with its settings', prov.id, n), n);
		let v = values[n];
		if (v != null && type(v) != 'string')
			return refuse('invalid_input', sprintf('the value of %s_%s has to be text', prov.id, n), n);
		if (v != null && v != '' && CTX.typed_option(d, v) == null)
			return refuse('invalid_input', sprintf('%s is not a valid value of %s_%s', v, prov.id, n), n);
	}

	let out = _common.with_accounts_lock(function() {
		if (type(uci.unload) == 'function')
			uci.unload('burrow');
		try {
			return write_options(uci, prov, values, decls, names, account);
		} catch (e) {
			return refuse('config_write', 'the options could not be written: ' + ((type(e) == 'object') ? e.message : e));
		}
	}, wait_ms);
	if (type(out) == 'object' && out.ok === false && out.code == 'busy')
		return refuse('busy', out.error);
	return out;
}

// Ask provider `prov` for account `id`'s plan tier (account_info's
// `account.tier`) and record it (burrow.common write_account_tier) when the
// provider is tiered. The tier recorded, or null when nothing new was
// learned: a failed call, or an answer without an integer 0..99, leaves the
// last one as it is, so a known plan is never widened by an error.
function read_account_tier(uci, prov, id) {
	if (prov.capabilities.tiered !== true || type(prov.account_info) != 'function')
		return null;
	// The answer belongs to the session it was asked in (burrow.common
	// write_account_tier): taken before the call.
	let session = _common.account_session(id);
	let r = call(prov, 'account_info', { uci: uci, scope: { kind: 'account', id: id } }, []);
	let t = (type(r) == 'object' && r.ok === true && type(r.account) == 'object') ? r.account.tier : null;
	if (type(t) != 'int' || t < 0 || t > 99)
		return null;
	return _common.write_account_tier(id, t, session) ? t : null;
}

// The accounts the instances use, each once, in instance order; none that is
// being removed.
function accounts_in_use(uci) {
	let out = [];
	for (let n in _common.list_instances(uci)) {
		let a = _common.load_settings(uci, n).account;
		if (a && _common.account_provider(uci, a) && !_common.account_dead(a) && index(out, a) < 0)
			push(out, a);
	}
	return out;
}

// The list of account `id`: the provider's (a provider id) unless the
// provider keeps one per account (capabilities.servers_scope 'account': an
// account key). Null when the account or its provider cannot be loaded.
function list_key_of(uci, id) {
	let pid = _common.account_provider(uci, id);
	let r = pid ? provider(pid) : { ok: false };
	if (!r.ok)
		return null;
	return (r.provider.capabilities.servers_scope == 'account') ? { kind: 'account', id: id, provider: pid } : pid;
}

// The lists the instances use, each once: list keys (list_key_of).
function lists_in_use(uci) {
	let out = [], seen = {};
	for (let a in accounts_in_use(uci)) {
		let k = list_key_of(uci, a);
		let stem = k ? _common.list_stem(k) : null;
		if (stem && !seen[stem]) {
			seen[stem] = true;
			push(out, k);
		}
	}
	return out;
}

return { NOT_RESULTS, fit, provider, resolve, dns_addresses, context, call, providers_in_use, accounts_in_use,
	list_key_of, lists_in_use, set_provider_options, read_account_tier };
