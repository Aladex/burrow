// SPDX-License-Identifier: MIT
// `nft` as far as burrow.source asks it: the table is what the last batch said,
// listed as nft -j lists it, and elements of its sets can be taken out.
//
//   table   null, or { version, sets }: the elements of each set
//   calls   what was asked, without paths
//   fail    a function of the arguments: whether this call fails; for `-f` the
//           second one is the batch

'use strict';

import { readfile } from 'fs';

let N = { table: null, calls: [], text: null, fail: () => false };

function elements(line) {
	return map(split(match(line, /\{ (.*) \}/)[1], ', '), function(e) {
		let l = map(split(e, ' . '), (w) => replace(w, /"/g, ''));
		return (length(l) > 1) ? { concat: l } : l[0];
	});
}

N.nft = function(args) {
	push(N.calls, join(' ', filter(args, (a) => index(a, '/') < 0)));
	if (N.fail(args, (args[0] == '-f') ? readfile(args[1]) : null))
		return { code: 1, stdout: '' };
	if (args[0] == '-f') {
		let t = { version: null, sets: {} }, at = null;
		N.text = readfile(args[1]);
		for (let line in split(N.text, '\n')) {
			let m = match(line, /^\t(set|counter|chain) ([a-z0-9_]+) \{/);
			if (m) {
				at = (m[1] == 'set') ? m[2] : null;
				if (at)
					t.sets[at] = [];
				if (m[1] == 'counter' && index(m[2], 'v_') == 0)
					t.version = m[2];
			} else if (at && match(line, /^\t\telements = /)) {
				t.sets[at] = elements(line);
			}
		}
		// A batch that only declares and deletes.
		N.table = (t.version != null) ? t : null;
		return { code: 0, stdout: '' };
	}
	if (args[0] == '-j' && args[2] == 'tables')
		return { code: 0, stdout: sprintf('%J', { nftables: [ { metainfo: {} }, { table: { family: 'inet', name: 'fw4' } },
			...(N.table ? [ { table: { family: 'inet', name: 'burrow_source' } } ] : []) ] }) };
	if (N.table == null)
		return { code: 1, stdout: '' };
	if (args[0] == '-j')
		return { code: 0, stdout: sprintf('%J', { nftables: [ { metainfo: {} }, { counter: { name: N.table.version } }, { counter: { name: 'refused' } },
			...map(keys(N.table.sets), (n) => ({ set: { name: n, ...(length(N.table.sets[n]) ? { elem: N.table.sets[n] } : {}) } })) ] }) };
	if (args[0] == 'delete' && args[1] == 'table')
		N.table = null;
	if (args[0] == 'delete' && args[1] == 'element') {
		let out = elements(args[5]), is = N.table.sets[args[4]], addr = (e) => (type(e) == 'object') ? e.elem.val : e;
		if (length(filter(out, (a) => !length(filter(is, (e) => addr(e) == a)))))
			return { code: 1, stdout: '' };
		N.table.sets[args[4]] = filter(is, (e) => index(out, addr(e)) < 0);
	}
	return { code: 0, stdout: '' };
};
// The addresses `dev` may send from, or null when it is not guarded.
N.own = function(dev, six) {
	let f = six ? '6' : '4';
	return (N.table == null || index(N.table.sets['tun' + f], dev) < 0) ? null :
		sort(map(filter(N.table.sets['own' + f], (e) => e.concat[0] == dev), (e) => e.concat[1]));
};

return N;
