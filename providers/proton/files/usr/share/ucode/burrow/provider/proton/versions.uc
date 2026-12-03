// SPDX-License-Identifier: MIT
// The client-version picker behind the proton_app_version option.
//
// It only ever REPORTS: nothing here changes the stamped version. The user
// picks a value in LuCI and saves it like any other setting. The setting is a
// header Proton gates sign-ins on, and a router that changed it by itself
// would be a router whose sign-ins break for a reason its owner cannot see.
//
// Both sources are public files in the official Linux client's repository,
// not Proton API endpoints, so they are fetched without Proton's headers and
// only when the user asks.

'use strict';

const API = require('burrow.provider.proton.api');

const VERSIONS_YML_URL =
	'https://raw.githubusercontent.com/ProtonVPN/python-proton-vpn-api-core/master/versions.yml';
const TAGS_URL =
	'https://api.github.com/repos/ProtonVPN/python-proton-vpn-api-core/tags?per_page=50';
// The official GTK client sends type 'gui' with the version of its API
// library, so both sources are that library's and the offered values carry
// the client's prefix.
const CLIENT_PREFIX = 'linux-vpn-gui@';

// The current release out of versions.yml: a stream of YAML documents,
// newest first. Deliberately not a YAML parser: it accepts exactly one line
// 'version: X.Y.Z' in the first document and answers null for everything
// else — two version keys, a continuation line or a decorated value are
// ambiguous, and an ambiguous answer here is worse than none.
function parse_versions_yml(body) {
	let found = null;
	for (let line in split('' + body, '\n')) {
		let s = replace(line, /\r$/, '');
		if (s == '---')
			break;
		if (match(s, /^[ \t]*version[ \t]*:/)) {
			let m = match(s, /^version: ([0-9]+\.[0-9]+\.[0-9]+)$/);
			if (!m || found)
				return null;
			found = m[1];
		}
	}
	return found;
}

// The X.Y.Z releases out of the tag listing, de-duplicated; anything that is
// not a plain three-part version is dropped, since app_version() would refuse
// it anyway.
function parse_tags(data) {
	if (type(data) != 'array')
		return [];
	let out = [], seen = {};
	for (let t in data) {
		if (type(t) != 'object' || type(t.name) != 'string')
			continue;
		let m = match(t.name, /^v?([0-9]+\.[0-9]+\.[0-9]+)$/);
		if (!m || seen[m[1]])
			continue;
		seen[m[1]] = true;
		push(out, m[1]);
	}
	return out;
}

// X.Y.Z as a number, so 4.9.0 sorts below 4.17.0.
function rank(v) {
	let p = split(v, '.');
	return (+p[0] || 0) * 1000000 + (+p[1] || 0) * 1000 + (+p[2] || 0);
}

function fetch(ctx, url) {
	return ctx.http({ method: 'GET', url: url, timeout: 20,
		headers: { 'Accept': 'application/vnd.github+json' } });
}

// The released versions, newest first, the one upstream calls current, and
// the one this router sends today. A source that does not answer is
// reported in `message` while whatever was retrieved is still returned; with
// nothing retrieved at all the call fails.
function client_versions(ctx) {
	let problems = [];
	let current = null;

	let yml = fetch(ctx, VERSIONS_YML_URL);
	if (yml.status == 200)
		current = parse_versions_yml(yml.body);
	if (!current)
		push(problems, (yml.status == 200)
			? 'versions.yml did not name a current release in the shape this reader accepts'
			: 'the current release could not be fetched (versions.yml: ' +
				(yml.error || ('HTTP ' + yml.status)) + ')');

	let tags = fetch(ctx, TAGS_URL);
	let versions = (tags.status == 200) ? parse_tags(tags.json) : [];
	if (!length(versions))
		push(problems, (tags.status == 200)
			? 'the repository tags carried no usable version'
			: 'the released versions could not be fetched (tags: ' +
				(tags.error || ('HTTP ' + tags.status)) + ')');

	// A release is published before it is tagged, and that value is the one
	// most users are after, so it belongs in the list either way.
	if (current && index(versions, current) < 0)
		push(versions, current);
	sort(versions, function(a, b) { return rank(b) - rank(a); });

	if (!length(versions)) {
		let net = (yml.status == 0 || yml.status >= 500) && (tags.status == 0 || tags.status >= 500);
		return { ok: false, error: { code: net ? 'network' : 'provider',
			message: substr(join('; ', problems), 0, 512) } };
	}
	let offered = [];
	for (let v in versions)
		push(offered, CLIENT_PREFIX + v);
	return {
		ok: true,
		versions: offered,
		current: current ? CLIENT_PREFIX + current : '',
		configured: API.app_version(ctx),
		builtin: API.PM_APPVERSION,
		message: length(problems) ? substr(join('; ', problems), 0, 512) : null
	};
}

return { CLIENT_PREFIX, VERSIONS_YML_URL, TAGS_URL, parse_versions_yml, parse_tags, client_versions };
