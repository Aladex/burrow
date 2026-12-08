#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The client-version picker (rpc method client_versions): what it fetches
// from the official Linux client's repository, what it does when a source is
// unreachable, and the one thing it must never do — decide. The
// proton_app_version option is a header Proton gates sign-ins on; offering a
// list is help, changing the setting behind the user's back is not.

'use strict';

// Instances below are described by their provider: each stands for that
// provider's account <provider>1 (mocks/uci.uc, MOCK_UCI_ADOPT).
global.MOCK_UCI_ADOPT = true;

import { readfile } from 'fs';

const HERE = replace(sourcepath(), /\/[^\/]+$/, '');
const ROOT = HERE + '/../../..';
const CTXD = loadfile(ROOT + '/burrow/tests/contract/ctx.uc')();
const P = require('burrow.provider.proton');
const API = require('burrow.provider.proton.api');

let fails = 0;
function check(label, cond, detail) {
	if (cond) {
		printf('ok   %s\n', label);
	} else {
		fails++;
		printf('FAIL %s\n', label);
		if (detail != null)
			printf('       - %s\n', '' + detail);
	}
}

// The upstream shapes, as they really are: versions.yml is a stream of YAML
// documents newest first, and the tags endpoint answers with a JSON array.
const YML = 'version: 4.18.2\nstability: stable\ndescription: current\n---\nversion: 4.18.1\n';
// Deliberately NOT in version order: the tags endpoint does not promise one,
// and a fixture that happens to be sorted cannot tell a sorted list from an
// unsorted one.
const TAGS = [ { name: 'v4.9.0' }, { name: 'v4.18.2' }, { name: 'v4.17.0' }, { name: 'v4.18.2' },
	{ name: 'v4.18.0-rc1' }, { name: 'nightly' }, { name: 'v4.18.1' } ];

// A context whose API answers per source: yml/tags are { status, body } or
// null for an unreachable host.
function ask(yml, tags, options) {
	let b = CTXD.make({ provider: 'proton', options: options || { app_version: '' },
		respond: function(req) {
			if (index(req.url, 'versions.yml') >= 0)
				return yml;
			if (index(req.url, 'api.github.com') >= 0)
				return tags;
			return null;
		} });
	global.MOCK_UCI = null;
	let r = P.rpc.client_versions.call(b.account(), {});
	return { r: r, b: b };
}
let both = { status: 200, body: YML }, tagged = { status: 200, body: TAGS };

// The official client sends the version of its API library, so both sources
// must be that library's repository, not the GTK app's.
const V = require('burrow.provider.proton.versions');
check('the current release is read from the API library\'s versions.yml',
	V.VERSIONS_YML_URL == 'https://raw.githubusercontent.com/ProtonVPN/python-proton-vpn-api-core/master/versions.yml');
check('the released versions are read from the API library\'s tags',
	V.TAGS_URL == 'https://api.github.com/repos/ProtonVPN/python-proton-vpn-api-core/tags?per_page=50');
check('the offered values carry the official client\'s prefix', V.CLIENT_PREFIX == 'linux-vpn-gui@');

// ── both sources answer ──────────────────────────────────────────────────
{
	let x = ask(both, tagged);
	let r = x.r;
	check('both sources answering is not an error', r.ok === true && r.message == null, sprintf('%J', r));
	check('the current release comes from the first versions.yml document', r.current == 'linux-vpn-gui@4.18.2');
	check('the released versions come from the repository tags', index(r.versions, 'linux-vpn-gui@4.17.0') >= 0 &&
		index(r.versions, 'linux-vpn-gui@4.18.1') >= 0);
	check('the newest version is offered first', r.versions[0] == 'linux-vpn-gui@4.18.2');
	// 4.9.0 is listed first upstream and sorts LAST by number, and a string
	// comparison would put it above 4.17.0.
	check('versions are ordered by number, not by the order upstream listed them',
		index(r.versions, 'linux-vpn-gui@4.17.0') < index(r.versions, 'linux-vpn-gui@4.9.0'));
	check('the oldest version is offered last', r.versions[length(r.versions) - 1] == 'linux-vpn-gui@4.9.0');
	check('a duplicate tag is offered once',
		length(filter(r.versions, function(v) { return v == 'linux-vpn-gui@4.18.2'; })) == 1);
	check('a tag that is not a plain version is dropped', index(r.versions, 'linux-vpn-gui@4.18.0-rc1') < 0 &&
		length(filter(r.versions, function(v) { return index(v, 'nightly') >= 0; })) == 0);
	// Everything offered must be a value app_version() would accept.
	check('every offered value is one app_version() accepts', length(filter(r.versions, function(v) {
		return API.app_version({ options: { app_version: v } }) != v; })) == 0);

	// ── it offers, it never decides ──────────────────────────────────────
	let mine = ask(both, tagged, { app_version: 'linux-vpn-gui@4.17.0' });
	check('fetching the list does not change the stamped version', mine.r.configured == 'linux-vpn-gui@4.17.0' &&
		API.PM_APPVERSION == 'linux-vpn-gui@6.3.0');
	check('fetching the list writes nothing into uci, nor into the secret store',
		global.MOCK_UCI == null && length(keys(mine.b.journal.secrets)) == 0);
	check('the reply says which version is stamped today', r.builtin == API.PM_APPVERSION &&
		r.configured == API.PM_APPVERSION);
}

// ── a source that does not answer ────────────────────────────────────────
{
	let r = ask(both, null).r;
	check('an unreachable tags endpoint is reported, not hidden', r.ok === true && index(r.message, 'tags') >= 0);
	check('the current release still survives a failed tags fetch', r.current == 'linux-vpn-gui@4.18.2' &&
		sprintf('%J', r.versions) == '[ "linux-vpn-gui@4.18.2" ]');
	r = ask(null, tagged).r;
	check('an unreachable versions.yml is reported', r.ok === true && index(r.message, 'versions.yml') >= 0);
	check('the list still survives a failed versions.yml fetch', length(r.versions) == 4);
	check('no current release is invented when versions.yml did not answer', r.current === '');
	r = ask(null, null).r;
	check('both sources failing is reported as a failure', r.ok === false && r.error.code == 'network');
	check('both sources failing offers nothing rather than something made up', r.versions == null);
	r = ask({ status: 503, body: 'down' }, { status: 502, body: 'down' }).r;
	check('an HTTP error from both sources is a failure', r.ok === false);

	// An error body that happens to parse is still an error body.
	r = ask({ status: 404, body: YML }, { status: 403, body: TAGS }).r;
	check('a parseable body behind an HTTP error is not read as the version list', r.versions == null);
	check('a parseable body behind an HTTP error names no current release', r.current == null);
	check('a parseable body behind an HTTP error is still reported as a failure', r.ok === false);
}

// ── versions.yml shapes that must not be guessed at ──────────────────────
{
	let r = ask({ status: 200, body: 'version: 4.18.2\nversion: 4.18.3\n' }, tagged).r;
	check('two version keys in the first document name no current release', r.current === '');
	r = ask({ status: 200, body: 'stability: stable\n---\nversion: 4.18.2\n' }, tagged).r;
	check('only the first document is read for the current release', r.current === '');
	r = ask({ status: 200, body: 'version: 4.18\n' }, tagged).r;
	check('a version that is not X.Y.Z is not accepted', r.current === '');
	// Upstream ships a release before it tags it.
	r = ask({ status: 200, body: 'version: 4.19.0\n' }, tagged).r;
	check('the current release is offered even when no tag carries it yet', r.versions[0] == 'linux-vpn-gui@4.19.0');
}

// ── how the page reaches it ──────────────────────────────────────────────
check('the provider exposes client_versions as a read rpc method',
	type(P.rpc.client_versions) == 'object' && P.rpc.client_versions.access == 'read');
check('and the core relays read rpc methods through provider_rpc',
	index(readfile(ROOT + '/burrow/files/usr/share/rpcd/ucode/burrow.uc') || '', "relay_rpc(request, 'read')") >= 0);

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL PROTON VERSION TESTS PASSED');
exit(fails ? 1 : 0);
