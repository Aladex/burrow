// SPDX-License-Identifier: MIT
// The provider loader: from an instance's `option provider` to a provider
// module the core may call, or to the list of reasons it may not.
//
// The steps, in this order (docs/provider-contract.md, "The module" and
// "Versioning"):
//   1. the id has the contract's shape;
//   2. the provider's own files are found the way require() would find the
//      module — the first REQUIRE_SEARCH_PATH entry that holds
//      burrow/provider/<id>.uc — plus every .uc under burrow/provider/<id>/;
//   3. burrow.contract validate_sources() passes on all of them, before any
//      of them runs;
//   4. the entry module loads, and validate_provider() passes on what it
//      returns, which includes the contract_version check;
//   5. it calls itself by the id it was asked for.
//
// There is no default provider. An instance without `option provider` is not
// runnable, and saying so is the loader's answer: guessing a service would
// put a brand into the core and send the instance's traffic to a service its
// owner never chose.

'use strict';

import { readfile, lsdir, stat } from 'fs';
const C = require('burrow.contract');

const PROVIDER_ID_RE = /^[a-z][a-z0-9]{1,15}$/;

// Modules already loaded in this process, by id. Only successes are kept: a
// provider that failed is checked again next time, so installing a fixed
// package needs no restart of whoever asked.
let loaded = {};

// Where require('burrow.provider.<id>') would load the entry module from, or
// null. `search` defaults to the interpreter's own search path, so the file
// checked is the file that would run.
function locate(id, search) {
	for (let pat in (search || REQUIRE_SEARCH_PATH)) {
		if (type(pat) != 'string' || substr(pat, -4) != '*.uc')
			continue;
		let path = substr(pat, 0, length(pat) - 4) + 'burrow/provider/' + id + '.uc';
		let st = stat(path);
		if (st && st.type == 'file')
			return path;
	}
	return null;
}

// The entry module and every .uc file under the directory of the same name,
// sorted so the problems come out in a stable order.
function owned_files(entry) {
	let out = [ entry ];
	let walk = null;
	walk = function(dir) {
		let names = lsdir(dir);
		if (type(names) != 'array')
			return;
		for (let n in sort(names)) {
			let p = dir + '/' + n;
			let st = stat(p);
			if (st && st.type == 'directory')
				walk(p);
			else if (st && st.type == 'file' && match(n, /\.uc$/))
				push(out, p);
		}
	};
	walk(substr(entry, 0, length(entry) - 3));
	return out;
}

function refuse(id, problems) {
	return { ok: false, id: id, problems: problems };
}

// Load provider `id`. Returns { ok: true, provider, files } or
// { ok: false, problems: [ … ] }. opts: { search: [patterns], reload: bool }.
function load(id, opts) {
	opts = opts || {};
	if (id == null || id == '')
		return refuse(id, [ 'no provider is set' ]);
	if (type(id) != 'string' || !match(id, PROVIDER_ID_RE))
		return refuse(id, [ sprintf('provider %J is not a valid provider id (%s)', id, '' + PROVIDER_ID_RE) ]);
	if (!opts.reload && loaded[id])
		return loaded[id];

	let entry = locate(id, opts.search);
	if (!entry)
		return refuse(id, [ sprintf('provider "%s" is not installed (no burrow/provider/%s.uc on the module path)', id, id) ]);

	let files = owned_files(entry);
	let sources = [];
	for (let f in files) {
		let text = readfile(f);
		if (text == null)
			return refuse(id, [ f + ': could not be read' ]);
		push(sources, { name: f, text: text });
	}
	let problems = C.validate_sources(sources);
	if (length(problems))
		return refuse(id, problems);

	let mod = null;
	try {
		mod = loadfile(entry)();
	} catch (e) {
		return refuse(id, [ sprintf('%s: does not load: %s', entry, (type(e) == 'object') ? e.message : '' + e) ]);
	}
	problems = C.validate_provider(mod);
	if (length(problems))
		return refuse(id, problems);
	if (mod.id !== id)
		return refuse(id, [ sprintf('burrow/provider/%s.uc calls itself "%s"', id, mod.id) ]);

	let res = { ok: true, id: id, provider: mod, files: files };
	loaded[id] = res;
	return res;
}

// The provider of one instance, from the value of its `option provider`.
// The answer for an unset option is a refusal with `runnable: false`, so a
// caller can tell "this instance is not set up" from "its provider is broken".
function for_instance(instance, provider_option, opts) {
	if (provider_option == null || provider_option == '') {
		let r = refuse(null, [ sprintf('instance "%s" has no option provider, so it is not runnable', '' + instance) ]);
		r.runnable = false;
		return r;
	}
	let r = load(provider_option, opts);
	if (!r.ok)
		r.runnable = false;
	return r;
}

// Call one provider function the way the contract says the core does: a
// throw does not escape, it becomes error code 'provider' (a provider bug,
// logged by the caller).
//
// Which functions are the core's to call is what the provider's declared
// tunnel kind says (contract tunnel_kind): a peer() exported by a process
// provider, or a tunnel()/credentials() exported by a WireGuard one, is
// refused here without running, whatever the caller asked for. Every
// provider call goes through this function, so no path can reach one.
function invoke(provider, fname, args) {
	let caps = (type(provider) == 'object') ? provider.capabilities : null;
	if (C.foreign_function(caps, fname)) {
		let kind = C.tunnel_kind(caps);
		return { ok: false, error: { code: 'unsupported', message: sprintf(
			'%s() is not called for this provider: it declares a %s tunnel', fname,
			(kind == 'process') ? 'process' : 'WireGuard') } };
	}
	let f = (type(provider) == 'object') ? provider[fname] : null;
	if (type(f) != 'function')
		return { ok: false, error: { code: 'unsupported', message: fname + '() is not provided' } };
	try {
		return f(...(args || []));
	} catch (e) {
		let msg = replace((type(e) == 'object') ? '' + e.message : '' + e, /[[:cntrl:]]/g, ' ');
		return { ok: false, error: { code: 'provider',
			message: substr(fname + '() failed: ' + msg, 0, 512) } };
	}
}

// The ids of the providers installed on the module path, sorted. Whether
// each one loads is load()'s question; this only finds the files.
function installed(search) {
	let out = [];
	for (let pat in (search || REQUIRE_SEARCH_PATH)) {
		if (type(pat) != 'string' || substr(pat, -4) != '*.uc')
			continue;
		let dir = substr(pat, 0, length(pat) - 4) + 'burrow/provider';
		for (let n in (lsdir(dir) || [])) {
			let m = match(n, /^([a-z][a-z0-9]{1,15})\.uc$/);
			if (m && index(out, m[1]) < 0)
				push(out, m[1]);
		}
	}
	return sort(out);
}

// Forget what this process loaded (tests, and a package upgrade in a
// long-lived process).
function reset() {
	loaded = {};
}

return { load, for_instance, invoke, locate, owned_files, installed, reset };
