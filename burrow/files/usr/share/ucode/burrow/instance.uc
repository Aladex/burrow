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

return { NOT_RESULTS, fit, provider, resolve, dns_addresses, context, call, providers_in_use };
