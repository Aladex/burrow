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
// silently become a plain one). Returns { ok, s, provider, caps, mode } or
// { ok: false, runnable: false, s, error }.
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
	s.provider = provider.id;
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
	let r = P.for_instance(s.name, s.provider, opts);
	if (!r.ok)
		return { ok: false, runnable: false, s: s, error: join('; ', r.problems) };
	return fit(s, r.provider);
}

// A context for one call. opts: { instance, settings, uci, payload } plus
// anything burrow.ctx accepts (relocations for tests).
function context(prov, opts) {
	let o = {};
	for (let k, v in (opts || {}))
		o[k] = v;
	o.provider = prov;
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

// The providers the instances use, each once, in instance order. An
// instance without a valid `option provider` contributes nothing.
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

// Held while this module writes a provider's options, so two such writes
// never interleave their read, check and commit.
const OPTIONS_LOCK = _common.RUN_DIR + '/burrow_provider_options.lock';

function refuse(code, message, option) {
	let e = { code: code, message: message };
	if (option != null)
		e.option = option;
	return { ok: false, error: e };
}

// The write itself, under the lock: the provider's own check over the
// options as they would be, then the globals section and the commit.
function write_options(uci, prov, values, decls, names) {
	// The options as they would be, typed, for the provider's own check.
	let raw = CTX.read_options(uci, prov, null);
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
	// commits nothing. The section is the one the core reads the options
	// from; one that does not exist is not made up here (every install has
	// 'main'), the write is refused.
	let failed = function(what) {
		let why = uci.error();
		uci.revert('burrow');
		return refuse('config_write', 'the configuration could not be written: ' + what + (why ? ' (' + why + ')' : ''));
	};
	let sect = _common.globals_section(uci);
	if (uci.get('burrow', sect) == null)
		return failed('there is no section ' + sect + ' to write to');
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

// Write some of a provider's provider-wide options (scope 'globals') and
// nothing else. `values` maps a declared option name, without the `<id>_`
// prefix, to its new raw value; '' or null removes the option, which is its
// default. Every name has to be one the provider declares with the globals
// scope (an instance option belongs to its instance's settings), every value
// has to pass its declaration, and the provider's own validate_options() is
// asked about the options as they would be: any problem refuses the whole
// write, naming the option when the problem does. Then the globals section
// is written and burrow committed, under OPTIONS_LOCK; a commit that fails
// is reverted in the cursor and reported. Nothing else of the configuration
// is read into the write or touched by it.
//
// Answers { ok: true, options: { <name>: <value or null> } }, the options
// now set, or { ok: false, error: { code, message, option? } } with code
// 'invalid_input', 'busy' or 'config_write'.
function set_provider_options(uci, prov, values) {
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
		if (d.scope == 'instance')
			return refuse('invalid_input',
				sprintf('%s_%s belongs to each instance and is saved with its settings', prov.id, n), n);
		let v = values[n];
		if (v != null && type(v) != 'string')
			return refuse('invalid_input', sprintf('the value of %s_%s has to be text', prov.id, n), n);
		if (v != null && v != '' && CTX.typed_option(d, v) == null)
			return refuse('invalid_input', sprintf('%s is not a valid value of %s_%s', v, prov.id, n), n);
	}

	let lock = _common.acquire_lock(OPTIONS_LOCK, 30);
	if (!lock)
		return refuse('busy', 'another change of provider options is being written; try again shortly');
	let out = null;
	try {
		out = write_options(uci, prov, values, decls, names);
	} catch (e) {
		out = refuse('config_write', 'the options could not be written: ' + ((type(e) == 'object') ? e.message : e));
	}
	_common.release_lock(lock);
	return out;
}

return { NOT_RESULTS, fit, provider, resolve, dns_addresses, context, call, providers_in_use,
	set_provider_options };
