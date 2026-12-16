#!/usr/bin/ucode -S
// SPDX-License-Identifier: MIT
// The production provider context (burrow.ctx), driven through tests/stubs/curl
// and the real local tools: what ctx.http sends and where, the two response
// modes and their caps, the secret files, the log redaction, the lock, the
// exec allow-list, and the provider options. Run via tests/run.sh.

'use strict';

import { readfile, writefile, unlink, stat, lsdir, popen, mkdir, open } from 'fs';
import { cursor } from 'uci';

const CTX = require('burrow.ctx');
const _common = require('burrow.common');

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

const RUN = getenv('BURROW_RUN_DIR');
const STATE = getenv('BURROW_STATE_DIR');
const RESP = RUN + '/curl-response';

// The stub prints the status straight after the body, where real curl's
// -w '\n%{http_code}' prints a newline first; a response file therefore ends
// its body with that newline. A large-mode body goes to the -o file as it
// is, so it is written without one.
function respond(status, body, headers, large) {
	let text = (type(body) == 'string') ? body : sprintf('%J', body);
	writefile(RESP, sprintf('%d\n%s%s', status, text, large ? '' : '\n'));
	if (headers != null)
		writefile(RESP + '.headers', headers);
	else
		unlink(RESP + '.headers');
}
function no_response() {
	unlink(RESP);
	unlink(RESP + '.headers');
}
function sent_argv() {
	return readfile(RUN + '/curl-argv') || '';
}
function sent_config() {
	return readfile(RUN + '/curl-config') || '';
}
function leftovers() {
	return filter(lsdir(RUN) || [], function(n) { return match(n, /^burrow_http_.*\.tmp$/); });
}

const PROVIDER = {
	id: 'testprov',
	capabilities: { options: [
		{ name: 'flavour', scope: 'account', type: 'string', default: 'plain',
		  pattern: /^[a-z]+$/ },
		{ name: 'port', scope: 'instance', type: 'int', default: 51820, min: 1, max: 65535 },
		{ name: 'fast', scope: 'account', type: 'bool', default: false },
		{ name: 'mode', scope: 'account', type: 'enum', default: 'a', values: [ 'a', 'b' ] }
	] }
};

let logged = [];
function make(extra) {
	let o = { provider: PROVIDER, instance: null, options: {},
		sink: function(line) { push(logged, line); } };
	for (let k, v in (extra || {}))
		o[k] = v;
	return CTX.make(o);
}

// ── http, normal mode ────────────────────────────────────────────────────
{
	let ctx = make();
	respond(200, { Code: 1000, Name: 'x' },
		'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nRetry-After: 30\r\nX-Mixed-Case: Yes\r\n\r\n');
	let r = ctx.http({ method: 'GET', url: 'https://api.example.invalid/thing' });
	check('a normal response carries the status', r.status == 200, r.error);
	check('and the parsed body', type(r.json) == 'object' && r.json.Name == 'x');
	check('and the raw text', type(r.body) == 'string' && index(r.body, '"Name"') >= 0);
	check('response header names are lower-case', r.headers['retry-after'] == '30' &&
		r.headers['x-mixed-case'] == 'Yes', sprintf('%J', r.headers));
	check('a normal request leaves no file behind', length(leftovers()) == 0, sprintf('%J', leftovers()));

	respond(200, 'not json at all');
	r = ctx.http({ url: 'https://api.example.invalid/text' });
	check('a body that is not JSON has json null and keeps its text',
		r.status == 200 && r.json == null && r.body == 'not json at all');

	// Secrets never travel in argv, which every user of a router can read in ps.
	const TOKEN = 'bearer-token-Vg83Lk20Qp55Zr11';
	const PROOF = 'body-secret-Mn40Tx77Jw19Ca62';
	respond(200, { ok: true });
	r = ctx.http({ method: 'POST', url: 'https://api.example.invalid/auth',
		headers: { 'Authorization': 'Bearer ' + TOKEN }, body: { Proof: PROOF } });
	let argv = sent_argv(), conf = sent_config();
	check('a POST goes through', r.status == 200);
	check('the bearer token is not in curl\'s argv', index(argv, TOKEN) < 0);
	check('the request body is not in curl\'s argv', index(argv, PROOF) < 0);
	check('the token reaches curl through its config file',
		index(conf, 'header = "Authorization: Bearer ' + TOKEN + '"') >= 0);
	check('the body is read from a second file', match(conf, /data-binary = "@[^"]*burrow_http_request[^"]*\.tmp"/) != null,
		conf);
	check('and arrives intact', (readfile(RUN + '/curl-body') || '') == sprintf('%J', { Proof: PROOF }));
	check('and the body is sent as JSON', index(conf, 'Content-Type: application/json') >= 0);
	check('curl reads its options from a file on the run directory',
		match(argv, /--config\n[^\n]*burrow_http_config[^\n]*\.tmp\n/) != null, argv);
	check('the config, body and header files are gone afterwards', length(leftovers()) == 0, sprintf('%J', leftovers()));
	check('the method is set explicitly', index(conf, 'request = "POST"') >= 0);
	check('curl stays on https and follows no redirect',
		index(argv, '--proto\n=https\n') >= 0 && index(argv, '--location') < 0 &&
		match(argv, /(^|\n)-L\n/) == null);
	check('TLS is never switched off', index(argv, '--insecure') < 0 && match(argv, /(^|\n)-k\n/) == null);
	check('a neutral User-Agent is added', index(conf, 'header = "User-Agent: burrow/') >= 0);

	// The URL is a request value like any other: a token in its query must
	// not reach argv either.
	respond(200, {});
	r = ctx.http({ url: 'https://api.example.invalid/list?access=query-token-Wq81Ze40Rt27' });
	argv = sent_argv();
	check('a URL goes through the config, not argv', r.status == 200 &&
		index(sent_config(), 'url = "https://api.example.invalid/list?access=query-token-Wq81Ze40Rt27"') >= 0 &&
		index(argv, 'api.example.invalid') < 0 && index(argv, 'query-token-Wq81Ze40Rt27') < 0, argv);

	respond(200, {});
	ctx.http({ url: 'https://api.example.invalid/ua', headers: { 'User-Agent': 'custom/1' } });
	conf = sent_config();
	check('a request\'s own User-Agent replaces the neutral one',
		index(conf, 'User-Agent: custom/1') >= 0 && index(conf, 'User-Agent: burrow/') < 0);

	ctx.http({ url: 'https://api.example.invalid/slow', timeout: 999 });
	check('a timeout is capped at 180 seconds', index(sent_argv(), '--max-time\n180\n') >= 0);
	ctx.http({ url: 'https://api.example.invalid/default' });
	check('the default timeout is 60 seconds', index(sent_argv(), '--max-time\n60\n') >= 0);

	// Refused before curl starts: the argv file is not rewritten.
	let refused = function(label, req) {
		unlink(RUN + '/curl-argv');
		let x = ctx.http(req);
		check(label, x.status == 0 && type(x.error) == 'string' && !stat(RUN + '/curl-argv'),
			sprintf('%J', x));
	};
	refused('a plain http:// URL is refused without running curl',
		{ url: 'http://api.example.invalid/' });
	refused('a URL with a quote is refused', { url: 'https://api.example.invalid/"x' });
	refused('a header value with a newline is refused',
		{ url: 'https://api.example.invalid/', headers: { 'X-A': 'one\nurl = "http://evil"' } });
	refused('a header value with a quote is refused',
		{ url: 'https://api.example.invalid/', headers: { 'X-A': 'a" -k "' } });
	refused('a header value with a backslash is refused',
		{ url: 'https://api.example.invalid/', headers: { 'X-A': 'a\\nb' } });
	refused('a malformed header name is refused',
		{ url: 'https://api.example.invalid/', headers: { 'X A': 'b' } });
	// Under REG_NEWLINE an anchored test passes when ANY line matches; the
	// second line would be read by curl as an option of its own.
	refused('a header name with a newline and another curl option is refused',
		{ url: 'https://api.example.invalid/', headers: { 'X-A\ninsecure\nX-B': 'v' } });
	refused('a URL carrying user:password@ is refused',
		{ url: 'https://owner:secret-Pw11@api.example.invalid/' });
	refused('a URL carrying a bare user@ is refused', { url: 'https://token-Qz55@api.example.invalid/' });
	refused('a URL with a newline is refused', { url: 'https://api.example.invalid/\nurl = "https://other"' });
	refused('an unknown method is refused', { method: 'TRACE', url: 'https://api.example.invalid/' });
	let big = '';
	for (let i = 0; i < 16000; i++)
		big += 'abcdefghijklmnopq';
	refused('a request body over 256 KiB is refused', { method: 'POST',
		url: 'https://api.example.invalid/', body: { blob: big } });

	// Over 1 MiB in normal mode: status 0 and the hint to ask for large.
	let mb = '';
	for (let i = 0; i < 1100; i++)
		mb += big;
	writefile(RESP, '200\n"' + substr(mb, 0, 1100 * 1024) + '"\n');
	r = ctx.http({ url: 'https://api.example.invalid/huge' });
	check('a normal response over 1 MiB is status 0', r.status == 0 && r.body == '' && r.json == null);
	check('and says to ask for it in large mode', index('' + r.error, 'large') >= 0, r.error);
	mb = null;

	// curl failing after the status line arrived: the partial body is not an
	// answer.
	respond(200, { partial: 'part-of-a-body' });
	writefile(RESP + '.exit', '28');
	r = ctx.http({ url: 'https://api.example.invalid/slow-body' });
	check('a timeout after a 200 is a failure, not a 200', r.status == 0 && r.body == '' && r.json == null,
		sprintf('%J', r));
	check('and says it timed out', index('' + r.error, 'timed out') >= 0, r.error);
	writefile(RESP + '.exit', '18');
	r = ctx.http({ url: 'https://api.example.invalid/cut-body' });
	check('a body cut short after a 200 is a failure', r.status == 0 && r.body == '', sprintf('%J', r));
	unlink(RESP + '.exit');

	no_response();
	r = ctx.http({ url: 'https://api.example.invalid/down' });
	check('no response at all is status 0', r.status == 0 && type(r.error) == 'string', sprintf('%J', r));
	check('and says what curl reported', index('' + r.error, 'connect') >= 0, r.error);
}

// ── http, large mode ─────────────────────────────────────────────────────
{
	let ctx = make();
	let text = '{"Records":[' + join(',', map([ 1, 2, 3 ], function(i) { return sprintf('{"N":%d}', i); })) + ']}';
	respond(200, text, null, true);
	let r = ctx.http({ url: 'https://api.example.invalid/list', large: true });
	check('a large response carries the status', r.status == 200, r.error);
	check('and its body, byte for byte', r.body == text);
	check('and json is null although the body is JSON', r.json == null);
	check('the download file is gone afterwards', length(leftovers()) == 0, sprintf('%J', leftovers()));
	let argv = sent_argv();
	check('curl streams it to a file under the run directory',
		match(argv, /\n-o\n[^\n]*burrow_http_body[^\n]*\.tmp\n/) != null);
	check('curl itself refuses more than the 32 MiB ceiling', index(argv, '--max-filesize\n33554432\n') >= 0);

	ctx.http({ url: 'https://api.example.invalid/list', large: true, max_size: 4096 });
	check('max_size lowers the cap', index(sent_argv(), '--max-filesize\n4096\n') >= 0);
	ctx.http({ url: 'https://api.example.invalid/list', large: true, max_size: 64 * 1024 * 1024 });
	check('max_size cannot raise it', index(sent_argv(), '--max-filesize\n33554432\n') >= 0);

	// The stub ignores --max-filesize, like a curl that was not told; what
	// landed is measured again.
	r = ctx.http({ url: 'https://api.example.invalid/list', large: true, max_size: 10 });
	check('a body larger than max_size is status 0', r.status == 0 && r.body == '',
		sprintf('%J', r));
	check('and the file is removed', length(leftovers()) == 0);

	// curl stopping at max_size after the headers: the partial download is
	// dropped, the file with it.
	respond(200, text, null, true);
	writefile(RESP + '.exit', '63');
	r = ctx.http({ url: 'https://api.example.invalid/list', large: true, max_size: 4096 });
	check('a size cap hit after a 200 is a failure', r.status == 0 && r.body == '' &&
		index('' + r.error, 'max_size') >= 0, sprintf('%J', r));
	check('and the partial download is removed', length(leftovers()) == 0, sprintf('%J', leftovers()));
	writefile(RESP + '.exit', '28');
	r = ctx.http({ url: 'https://api.example.invalid/list', large: true });
	check('a timeout after a 200 in large mode is a failure', r.status == 0 && r.body == '', sprintf('%J', r));
	unlink(RESP + '.exit');

	respond(503, '<html>down</html>', null, true);
	r = ctx.http({ url: 'https://api.example.invalid/list', large: true });
	check('an error body arrives the same way, raw', r.status == 503 && r.body == '<html>down</html>' && r.json == null);
	no_response();
}

// Peak memory: the property the large mode exists for. In a child process,
// so the number is the child's own peak. The control parses the body after
// fetching it and must blow through the same bound, or the bound proves
// nothing.
{
	let ucode = getenv('UCODE') || 'ucode';
	let lflags = getenv('PVT_UCODE_L') || '';
	let helper = getenv('PVT_HELPERS') + '/ctx-large-peak.uc';
	let run = function(mode) {
		let p = popen(sprintf('%s %s -D mode=%s -S %s 2>&1', ucode, lflags, mode, helper), 'r');
		let out = p ? p.read('all') : '';
		let code = p ? p.close() : -1;
		let b = match(out, /body_bytes (\d+)/), h = match(out, /hwm_kB (\d+)/);
		return { code: code, out: out, bytes: b ? int(b[1]) : 0, hwm: h ? int(h[1]) * 1024 : 0 };
	};
	let p = popen(sprintf('%s %s -D mode=generate -D n=100000 -S %s 2>&1', ucode, lflags, helper), 'r');
	let gen = p ? p.read('all') : '';
	p.close();
	check('the peak fixture is generated', index(gen, 'generated') >= 0, gen);
	let large = run('large');
	check('large mode fetches the body', large.code == 0 && large.bytes > 3000000 &&
		index(large.out, 'json_null yes') >= 0, large.out);
	check(sprintf('large mode peaks under 3x the body (got %.1fx)', large.hwm * 1.0 / (large.bytes || 1)),
		large.bytes > 0 && large.hwm <= 3 * large.bytes, large.out);
	let parsed = run('parse');
	check(sprintf('the control that parses the body exceeds that bound (got %.1fx)',
		parsed.hwm * 1.0 / (parsed.bytes || 1)),
		parsed.code == 0 && parsed.hwm > 3 * parsed.bytes, parsed.out);
	no_response();
}

// ── secret stores ────────────────────────────────────────────────────────
{
	let dir = RUN + '/fresh-state';
	let ctx = make({ state_dir: dir });
	check('the store starts empty', ctx.secrets.get('session') == null);
	check('set() succeeds', ctx.secrets.set('session', { token: 'tok-Rf55Lm20Xc81Pw33', n: 2 }) === true);
	let path = dir + '/testprov.json';
	let st = stat(path), dst = stat(dir);
	check('the store is one file per provider under the state directory', st != null && st.type == 'file');
	check('the store file is 0600', st != null && (st.mode & 0o777) == 0o600, st ? sprintf('%o', st.mode) : null);
	check('a state directory it creates is 0700', dst != null && (dst.mode & 0o777) == 0o700,
		dst ? sprintf('%o', dst.mode) : null);
	check('no temp file is left beside it', length(filter(lsdir(dir), function(n) { return n != 'testprov.json'; })) == 0,
		sprintf('%J', lsdir(dir)));

	let again = make({ state_dir: dir });
	check('a fresh context reads what an earlier one stored',
		(again.secrets.get('session') || {}).token == 'tok-Rf55Lm20Xc81Pw33');
	check('values come back as copies', (function() {
		let v = again.secrets.get('session');
		v.token = 'changed';
		return again.secrets.get('session').token == 'tok-Rf55Lm20Xc81Pw33';
	})());

	let inst = make({ state_dir: dir, instance: 'main', settings: { name: 'main' } });
	let other = make({ state_dir: dir, instance: 'second', settings: { name: 'second' } });
	check('an account-wide context has no instance store', ctx.instance_secrets == null);
	check('an instance context has one', inst.instance_secrets != null);
	inst.instance_secrets.set('key_seed', 'seed-main-Qa21Ws43Ed65Rf87');
	other.instance_secrets.set('key_seed', 'seed-second-Tg09Yh87Uj65');
	check('instance scopes are separate',
		inst.instance_secrets.get('key_seed') == 'seed-main-Qa21Ws43Ed65Rf87' &&
		make({ state_dir: dir, instance: 'second' }).instance_secrets.get('key_seed') == 'seed-second-Tg09Yh87Uj65');
	check('and separate from the provider scope', ctx.secrets.get('key_seed') == null);
	check('writes from different contexts do not lose each other',
		ctx.secrets.get('session') != null && inst.instance_secrets.get('key_seed') != null);
	check('a rewrite keeps the file 0600', (stat(path).mode & 0o777) == 0o600);

	ctx.secrets.delete('session');
	check('delete() forgets a key', make({ state_dir: dir }).secrets.get('session') == null);
	check('without touching the instance scopes', inst.instance_secrets.get('key_seed') != null);
	CTX.drop_instance_secrets('testprov', 'main', { state_dir: dir });
	check('drop_instance_secrets() forgets one instance',
		make({ state_dir: dir, instance: 'main' }).instance_secrets.get('key_seed') == null &&
		make({ state_dir: dir, instance: 'second' }).instance_secrets.get('key_seed') != null);
	check('the default store lives under BURROW_STATE_DIR', CTX.store_path('testprov') == STATE + '/testprov.json');
	check('an invalid key is refused', ctx.secrets.set('', 1) === false && ctx.secrets.get(null) == null);
}

// ── log ──────────────────────────────────────────────────────────────────
{
	let dir = RUN + '/log-state';
	let ctx = make({ state_dir: dir, payload: { step: 'proof', username: 'owner@example.invalid',
		code: '123456' } });
	ctx.secrets.set('session', { access: 'access-Pk20Lm93Qz11Wn45' });
	let inst = make({ state_dir: dir, instance: 'main' });
	inst.instance_secrets.set('key_seed', 'seed-for-log-Bv66Nm22Xc90');
	logged = [];
	ctx.log('token access-Pk20Lm93Qz11Wn45 for owner@example.invalid code 123456 seed seed-for-log-Bv66Nm22Xc90');
	let line = logged[0] || '';
	check('a log line is written', length(logged) == 1);
	check('it is tagged burrow and the provider id', index(line, 'burrow: testprov: ') == 0, line);
	check('a value from the provider store is redacted', index(line, 'access-Pk20Lm93Qz11Wn45') < 0, line);
	check('a value from an instance store is redacted', index(line, 'seed-for-log-Bv66Nm22Xc90') < 0, line);
	check('login payload values are redacted', index(line, 'owner@example.invalid') < 0 && index(line, '123456') < 0, line);
	check('the rest of the line survives', index(line, 'token') >= 0 && index(line, '<redacted>') >= 0, line);
	logged = [];
	ctx.log('one\nburrow: forged second line\r');
	check('control characters cannot forge a second line', length(logged) == 1 && index(logged[0], '\n') < 0 &&
		index(logged[0], '\r') < 0);
	logged = [];
	let long = '';
	for (let i = 0; i < 300; i++)
		long += 'abcdefgh';
	ctx.log(long);
	check('a long line is cut', length(logged[0]) < 1100);
}

// ── lock ─────────────────────────────────────────────────────────────────
{
	let ctx = make({ lock_wait_ms: 300 });
	let lockfile = RUN + '/burrow_testprov.session.lock';
	let inside = null;
	let r = ctx.lock('session', 60, function() { inside = _common.lock_busy(lockfile); return { ok: true, v: 7 }; });
	check('lock() runs the function and returns its value', r && r.v == 7);
	check('the lock is held while it runs', inside === true);
	check('and released afterwards', _common.lock_busy(lockfile) === false);

	// Held elsewhere: a flock through an open file of its own.
	let other = open(_common.lock_file(lockfile), 'a');
	other.lock('xn');
	let ran = false;
	r = ctx.lock('session', 60, function() { ran = true; return { ok: true }; });
	check('a lock held elsewhere answers busy', r && r.ok === false && r.error && r.error.code == 'busy',
		sprintf('%J', r));
	check('without calling the function', ran === false);
	other.lock('u');
	other.close();
	// A plain lock file of 0.1.x (a time in it) holds the lock until it is
	// older than the lock's max_age, as 0.1.x judged it; then nothing.
	writefile(lockfile, sprintf('%d\n', time()));
	r = ctx.lock('session', 60, function() { return { ok: true }; });
	check('a fresh 0.1.x lock file holds the lock', r && r.ok === false && r.error && r.error.code == 'busy',
		sprintf('%J', r));
	system([ 'touch', '-d', sprintf('@%d', time() - 61), lockfile ]);
	r = ctx.lock('session', 60, function() { return { ok: true }; });
	check('one older than max_age holds nothing, and is left as it was', r && r.ok === true &&
		readfile(lockfile) != null);
	unlink(lockfile);

	let threw = false;
	try {
		ctx.lock('session', 60, function() { die('boom'); });
	} catch (e) {
		threw = true;
	}
	check('a throw inside still releases the lock', threw && _common.lock_busy(lockfile) === false);
	r = ctx.lock('../etc', 60, function() { return { ok: true }; });
	check('a lock name cannot leave the run directory', r && r.ok === false && r.error.code == 'invalid_input');
}

// ── exec ─────────────────────────────────────────────────────────────────
{
	let ctx = make();
	let has = function(tool) {
		let p = popen('command -v ' + tool + ' >/dev/null 2>&1 && echo yes', 'r');
		let y = p ? trim(p.read('all') || '') == 'yes' : false;
		if (p)
			p.close();
		return y;
	};
	// seed = bytes 0x00..0x1f; its SHA-512 starts with the WireGuard key
	// a provider derives for it (the vector in test_keys.uc).
	const SEED = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=';
	if (has('openssl')) {
		let r = ctx.exec([ 'openssl', 'dgst', '-sha512', '-binary' ], b64dec(SEED));
		check('an allowed command runs with stdin', r.code === 0 && length(r.stdout) == 64, sprintf('%J', r.code));
		check('stdin and stdout are binary-safe',
			b64enc(substr(r.stdout, 0, 32)) == 'PZTupJxYCu+BaTV2K+BJVZ1tFEDe3hLmoSXxhB//jm8=');
	} else {
		printf('skip openssl exec checks (no openssl)\n');
	}

	let marker = RUN + '/exec-marker';
	unlink(marker);
	let refusals = [
		[ 'openssl', 'enc', '-none', '-out', marker ],
		[ 'openssl', 'genpkey', '-algorithm', 'ED25519', '-out', marker ],
		[ 'sh', '-c', 'touch ' + marker ],
		[ '/usr/bin/openssl', 'genpkey', '-algorithm', 'ED25519' ],
		[ 'touch', marker ]
	];
	for (let argv in refusals) {
		let r = ctx.exec(argv, null);
		check(sprintf('exec refuses %J', argv), r.code == 126 && type(r.error) == 'string', sprintf('%J', r));
	}
	check('a refused command does not run', stat(marker) == null);

	// A secret can only reach argv by being put there, and no allowed form
	// takes a free argument, so such a call is refused and never runs.
	const SECRET = 'seed-in-argv-Hu45Ji67Ko89';
	let r = ctx.exec([ 'openssl', 'dgst', '-sha512', '-binary', SECRET ], null);
	check('a secret as an argument is refused', r.code == 126);
	r = ctx.exec([ 'wg', 'pubkey', SECRET ], null);
	check('also after a form that takes none', r.code == 126);
	let huge = '';
	for (let i = 0; i < 17000; i++)
		huge += 'abcdefghijklmnop';
	r = ctx.exec([ 'openssl', 'pkey', '-pubout' ], huge);
	check('stdin over 256 KiB is refused', r.code == 126, sprintf('%J', r.error));
	check('no stdin file is left behind', length(filter(lsdir(RUN) || [], function(n) {
		return match(n, /^burrow_exec_stdin/); })) == 0);
}

// ── inputs larger than a pipe buffer ─────────────────────────────────────
// 128 KiB is twice Linux's default pipe capacity: written into a pipe before
// its reader starts, it blocks the writer for good. In a child under
// `timeout`, so such a regression fails here instead of hanging the suite.
{
	let ucode = getenv('UCODE') || 'ucode';
	let lflags = getenv('PVT_UCODE_L') || '';
	let helper = getenv('PVT_HELPERS') + '/ctx-big-input.uc';
	let have = function(tool) {
		let p = popen('command -v ' + tool + ' >/dev/null 2>&1 && echo yes', 'r');
		let y = p ? trim(p.read('all') || '') == 'yes' : false;
		if (p)
			p.close();
		return y;
	};
	if (have('timeout') && have('openssl')) {
		let child = function(mode) {
			let p = popen(sprintf('timeout 30 %s %s -D mode=%s -D bytes=131072 -S %s 2>&1; echo "rc $?"',
				ucode, lflags, mode, helper), 'r');
			let out = p ? p.read('all') : '';
			if (p)
				p.close();
			return out;
		};
		let input = '';
		for (let i = 0; length(input) < 131072; i++)
			input += sprintf('%08d', i);
		writefile(RUN + '/big-input', substr(input, 0, 131072));
		let p = popen('openssl dgst -sha512 -binary < ' + RUN + '/big-input', 'r');
		let want = b64enc(p.read('all') || '');
		p.close();
		unlink(RUN + '/big-input');

		let out = child('exec');
		check('a 128 KiB exec input does not block the caller', index(out, 'rc 0') >= 0, out);
		check('and reaches the tool whole', index(out, 'exec_code 0') >= 0 &&
			index(out, 'exec_digest ' + want) >= 0, out);
		respond(200, { ok: true });
		out = child('http');
		check('a 128 KiB request body does not block the caller', index(out, 'rc 0') >= 0, out);
		check('and reaches curl whole', index(out, 'http_status 200') >= 0 &&
			match(out, /body_bytes 1310[0-9][0-9]/) != null, out);
		no_response();
	} else {
		printf('skip large-input checks (no timeout or openssl)\n');
	}
}

// ── the curl stub itself ─────────────────────────────────────────────────
// A scripted curl failure must reach every caller, including the ones that
// do not ask for -w (the external-IP probe): a stub that exits 0 there would
// hide exactly the failure a test scripted.
{
	respond(200, 'body text');
	writefile(RESP + '.exit', '28');
	let p = popen('curl -s https://api.example.invalid/plain; echo "rc $?"', 'r');
	let out = p ? p.read('all') : '';
	p.close();
	check('the stub reports a scripted failure without -w', index(out, 'rc 28') >= 0, out);
	p = popen("curl -s -w '%{http_code}' https://api.example.invalid/plain; echo \" rc $?\"", 'r');
	out = p ? p.read('all') : '';
	p.close();
	check('and with -w', index(out, 'rc 28') >= 0, out);
	unlink(RESP + '.exit');
	p = popen('curl -s https://api.example.invalid/plain; echo "rc $?"', 'r');
	out = p ? p.read('all') : '';
	p.close();
	check('and succeeds when nothing is scripted', index(out, 'rc 0') >= 0 && index(out, 'body text') >= 0, out);
	no_response();
}

// ── names taken by a concurrent call ─────────────────────────────────────
// Two calls in the same second count from the same number. Taking the first
// candidate names in advance is exactly what the losing call sees: the
// exclusive create fails, and it must move on to the next name, leaving the
// other call's file alone.
{
	let ctx = make();
	let taken = [];
	let take = function(fmt_dir, stem, upto) {
		let t = time();
		for (let dt = 0; dt <= 1; dt++)
			for (let n = 0; n < upto; n++) {
				let p = sprintf('%s/%s.%d.%d.tmp', fmt_dir, stem, t + dt, n);
				writefile(p, 'held by another call ' + n);
				push(taken, p);
			}
	};
	let untouched = function() {
		return length(filter(taken, function(p) {
			return index(readfile(p) || '', 'held by another call') != 0; })) == 0;
	};
	let release = function() {
		for (let p in taken)
			unlink(p);
		taken = [];
	};
	for (let stem in [ 'burrow_http_headers', 'burrow_http_config', 'burrow_http_request' ])
		take(RUN, stem, 3);
	respond(200, { ok: true });
	let r = ctx.http({ method: 'POST', url: 'https://api.example.invalid/race', body: { a: 1 } });
	check('a request whose first file names are taken still goes through', r.status == 200, sprintf('%J', r));
	check('and leaves the other call\'s files as they were', untouched());
	release();
	check('and cleans up only its own files', length(leftovers()) == 0, sprintf('%J', leftovers()));

	let dir = RUN + '/race-state';
	let sctx = make({ state_dir: dir });
	sctx.secrets.set('first', 'value-one-Ab12');
	let t = time();
	for (let dt = 0; dt <= 1; dt++)
		for (let n = 0; n < 3; n++) {
			let p = sprintf('%s/testprov.json.tmp.%d.%d', dir, t + dt, n);
			writefile(p, 'held by another call ' + n);
			push(taken, p);
		}
	check('a store write whose first temp names are taken still succeeds',
		sctx.secrets.set('second', 'value-two-Cd34') === true &&
		make({ state_dir: dir }).secrets.get('first') == 'value-one-Ab12' &&
		make({ state_dir: dir }).secrets.get('second') == 'value-two-Cd34');
	check('and leaves the other call\'s temp files as they were', untouched());
	release();

	// The other call created the name and removed it again before anyone
	// looked: our exclusive create failed, but the name is free by the time
	// the failure could be examined. Replayed by an opener in front of the
	// real one; the allocation must move on rather than stop.
	let real_open = CTX.files.open;
	let tried = [], replayed = 0;
	let replay = function(stem) {
		CTX.files.open = function(path, mode, perm) {
			push(tried, path);
			if (!replayed && index(path, stem) >= 0) {
				replayed++;
				let other = real_open(path, 'wx', 0o600);
				other.close();
				let mine = real_open(path, mode, perm);
				unlink(path);
				return mine;
			}
			return real_open(path, mode, perm);
		};
	};
	replay('burrow_http_config');
	respond(200, { ok: true });
	r = ctx.http({ method: 'POST', url: 'https://api.example.invalid/vanished', body: { a: 2 } });
	CTX.files.open = real_open;
	let config_names = filter(tried, function(p) { return index(p, 'burrow_http_config') >= 0; });
	check('a name created and removed again by another call does not end the allocation',
		replayed == 1 && r.status == 200, sprintf('%J', r));
	check('the next candidate name is used instead', length(config_names) == 2 &&
		match(config_names[0], /\.0\.tmp$/) && match(config_names[1], /\.1\.tmp$/), sprintf('%J', config_names));
	check('and nothing is left behind', length(leftovers()) == 0, sprintf('%J', leftovers()));

	tried = [];
	replayed = 0;
	replay('testprov.json.tmp.');
	let ok3 = sctx.secrets.set('third', 'value-three-Ef56');
	CTX.files.open = real_open;
	check('a store write survives the same interleaving', replayed == 1 && ok3 === true &&
		make({ state_dir: dir }).secrets.get('third') == 'value-three-Ef56');

	// A directory that refuses every name: bounded attempts, then a clean
	// failure.
	tried = [];
	CTX.files.open = function(path, mode, perm) { push(tried, path); return real_open(path, mode, perm); };
	let nodir = make({ run_dir: RUN + '/no-such-run-dir' });
	r = nodir.http({ url: 'https://api.example.invalid/nowhere' });
	CTX.files.open = real_open;
	check('a run directory that refuses every name fails cleanly', r.status == 0 &&
		index('' + r.error, 'could not stage') >= 0, sprintf('%J', r));
	check(sprintf('after at most %d attempts', CTX.NAME_TRIES), length(tried) == CTX.NAME_TRIES, length(tried));

	// Bounded: with every name taken the call fails instead of spinning.
	take(RUN + '/burrow', 'burrow_http_headers', 64);
	r = ctx.http({ url: 'https://api.example.invalid/full' });
	check('when every candidate name is taken the request fails cleanly', r.status == 0 &&
		index('' + r.error, 'could not stage') >= 0, sprintf('%J', r));
	check('without touching any of them', untouched());
	release();
	no_response();
}

// ── a store that cannot be read is never overwritten ─────────────────────
{
	let dir = RUN + '/corrupt-state';
	mkdir(dir, 0o700);
	let path = dir + '/testprov.json';
	let garbage = '{"provider": {"session": {"token": "tok-Ab12Cd34Ef56"}}, "instances": {"main": {"key_se';
	writefile(path, garbage);
	logged = [];
	let ctx = make({ state_dir: dir, instance: 'second' });
	check('a corrupt store refuses a write', ctx.instance_secrets.set('key_seed', 'new-seed-Gh78Ij90') === false);
	check('and is left exactly as it was', readfile(path) == garbage);
	check('a read answers null rather than an empty store', ctx.secrets.get('session') == null);
	check('delete() refuses as well', ctx.secrets.delete('session') === false && readfile(path) == garbage);
	check('and the log says why', length(filter(logged, function(l) {
		return index(l, 'is not valid JSON') >= 0 && index(l, 'left as it is') >= 0; })) > 0, sprintf('%J', logged));
	writefile(path, '[ 1, 2 ]');
	check('valid JSON that is not a store is refused too', ctx.secrets.set('x', 'y') === false &&
		readfile(path) == '[ 1, 2 ]');

	let dir2 = RUN + '/odd-state';
	mkdir(dir2, 0o700);
	mkdir(dir2 + '/testprov.json', 0o700);
	let odd = make({ state_dir: dir2 });
	check('a store path that is not a file is refused', odd.secrets.set('x', 'y') === false &&
		stat(dir2 + '/testprov.json').type == 'directory');
	check('a missing store is simply empty', make({ state_dir: RUN + '/no-such-state' }).secrets.get('x') == null &&
		make({ state_dir: RUN + '/no-such-state' }).secrets.set('x', 'y') === true);

	// A write that cannot complete: a file-size limit in a child, with
	// SIGXFSZ ignored so the write fails instead of killing it.
	let dir3 = RUN + '/limited-state';
	mkdir(dir3, 0o700);
	let before = '{ "provider": { "kept": "previous-value-Kl12Mn34" }, "instances": { } }';
	writefile(dir3 + '/limited.json', before);
	let ucode = getenv('UCODE') || 'ucode';
	// PVT_UCODE_L carries single-quoted patterns, so the inner script is in
	// double quotes.
	let p = popen(sprintf("sh -c \"trap '' XFSZ; ulimit -f 2; exec %s %s -D dir=%s -S %s\" 2>&1",
		ucode, getenv('PVT_UCODE_L') || '', dir3, getenv('PVT_HELPERS') + '/ctx-store-limit.uc'), 'r');
	let out = p ? p.read('all') : '';
	p.close();
	check('a write that cannot complete reports failure', index(out, 'set_result false') >= 0, out);
	check('and the previous store survives it', readfile(dir3 + '/limited.json') == before);
	check('without a partial file beside it', length(lsdir(dir3)) == 1, sprintf('%J', lsdir(dir3)));
}

// ── redaction remembers ──────────────────────────────────────────────────
{
	let dir = RUN + '/memory-state';
	let ctx = make({ state_dir: dir });
	ctx.secrets.set('session', { access: 'rotating-token-Op56Qr78', short: 'k9x2', tiny: 'abc' });
	logged = [];
	ctx.log('before: rotating-token-Op56Qr78');
	check('a stored token is redacted', index(logged[0], 'rotating-token-Op56Qr78') < 0, logged[0]);
	ctx.secrets.delete('session');
	ctx.log('after: rotating-token-Op56Qr78');
	check('and stays redacted after it was deleted', index(logged[1], 'rotating-token-Op56Qr78') < 0, logged[1]);
	let fresh = make({ state_dir: dir });
	fresh.log('later: rotating-token-Op56Qr78');
	check('also in a later context of the same process', index(logged[2], 'rotating-token-Op56Qr78') < 0, logged[2]);
	fresh.log('short k9x2 tiny abc');
	check('a short stored value is redacted too', index(logged[3], 'k9x2') < 0, logged[3]);
	check('below four characters nothing is cut', index(logged[3], 'abc') >= 0, logged[3]);

	let replaced = make({ state_dir: dir });
	replaced.secrets.set('refresh', 'first-refresh-St90Uv12');
	replaced.secrets.set('refresh', 'second-refresh-Wx34Yz56');
	replaced.log('old first-refresh-St90Uv12 new second-refresh-Wx34Yz56');
	check('a value that was replaced stays redacted with its successor',
		index(logged[4], 'first-refresh-St90Uv12') < 0 && index(logged[4], 'second-refresh-Wx34Yz56') < 0, logged[4]);

	make({ state_dir: dir, payload: { step: 'totp', code: '602214' } });
	make({ state_dir: dir }).log('code 602214');
	check('a login payload value stays redacted in later calls', index(logged[5], '602214') < 0, logged[5]);
}

// ── options ──────────────────────────────────────────────────────────────
{
	let lines = [];
	let o = CTX.resolve_options(PROVIDER, { flavour: 'mint', port: '1194', fast: 'yes', mode: 'b' },
		function(m) { push(lines, m); });
	check('declared options are typed', o.flavour == 'mint' && o.port === 1194 && o.fast === true && o.mode == 'b',
		sprintf('%J', o));
	check('valid values log nothing', length(lines) == 0);
	lines = [];
	o = CTX.resolve_options(PROVIDER, { flavour: 'Mint-42', port: '70000', fast: 'maybe', mode: 'c' },
		function(m) { push(lines, m); });
	check('invalid values fall back to the defaults',
		o.flavour == 'plain' && o.port === 51820 && o.fast === false && o.mode == 'a', sprintf('%J', o));
	check('with one line each, naming the option', length(lines) == 4 && index(lines[0], 'testprov_flavour') >= 0,
		sprintf('%J', lines));
	check('and not the value', index(join(' ', lines), 'Mint-42') < 0);
	o = CTX.resolve_options(PROVIDER, { flavour: 'ok\nmint' });
	check('a multi-line value is refused before the pattern', o.flavour == 'plain');
	o = CTX.resolve_options(PROVIDER, {});
	check('unset options take their defaults', o.flavour == 'plain' && o.port === 51820);
	o = CTX.resolve_options(PROVIDER, { flavour: '' });
	check('an empty string is a value of its own', o.flavour === '');

	let picky = { id: 'testprov', capabilities: PROVIDER.capabilities,
		validate_options: function(opts) { return (opts.port == 1194) ? [ 'port: 1194 is reserved' ] : []; } };
	o = CTX.resolve_options(picky, { port: '1194', flavour: 'mint' });
	check('an option validate_options() names falls back', o.port === 51820 && o.flavour == 'mint', sprintf('%J', o));
	let vague = { id: 'testprov', capabilities: PROVIDER.capabilities,
		validate_options: function(opts) { return [ 'these do not go together' ]; } };
	o = CTX.resolve_options(vague, { port: '1194', flavour: 'mint' });
	check('a problem that names no option sends every option back', o.port === 51820 && o.flavour == 'plain');

	global.MOCK_UCI = { burrow: {
		globals: { '.type': 'globals', testprov_flavour: 'unused' },
		testprov1: { '.type': 'account', provider: 'testprov', label: 'One', testprov_flavour: 'mint', flavour: 'unprefixed' },
		testprov2: { '.type': 'account', provider: 'testprov', label: 'Two', testprov_flavour: 'sage' },
		main: { '.type': 'instance', account: 'testprov1', testprov_port: '1194' }
	} };
	let uci = cursor();
	let raw = CTX.read_options(uci, PROVIDER, 'main', 'testprov1');
	check('account options come from the account\'s section, with the provider prefix', raw.flavour == 'mint');
	check('instance options from the instance section', raw.port == '1194');
	check('each account has its own', CTX.read_options(uci, PROVIDER, null, 'testprov2').flavour == 'sage');
	check('no account, no account option: the globals section is not read any more',
		CTX.read_options(uci, PROVIDER, 'main', null).flavour == null);
	raw = CTX.read_options(uci, PROVIDER, null, 'testprov1');
	check('an account-wide context reads no instance option', raw.port == null);
	let ctx = CTX.make({ provider: PROVIDER, instance: 'main', uci: uci, scope: { kind: 'account', id: 'testprov1' },
		sink: function() {} });
	check('make() resolves the options from UCI when none are given',
		ctx.options.flavour == 'mint' && ctx.options.port === 1194, sprintf('%J', ctx.options));
	check('and names its account', ctx.account == 'testprov1');
	check('a context of the provider names none', CTX.make({ provider: PROVIDER, uci: uci, sink: function() {} }).account === null);
	global.MOCK_UCI = null;
}

// ── the rest of the context ──────────────────────────────────────────────
{
	let recs = [];
	let ctx = make({ instance: 'main', settings: { name: 'main', hop_mode: 'standard' },
		now: function() { return 1234; }, progress: function(r) { push(recs, r); } });
	check('contract_version and provider id are set', ctx.contract_version == 2 && ctx.provider == 'testprov');
	check('settings are a copy', (function() { ctx.settings.hop_mode = 'x';
		return make({ instance: 'main', settings: { hop_mode: 'standard' } }).settings.hop_mode == 'standard'; })());
	check('now() reads the given clock', ctx.now() == 1234);
	check('an account-wide context has null settings', make().settings == null);
	ctx.progress({ stage: 'download', loaded: 5, total: 9, junk: { a: 1 }, bad: 'two\nlines' });
	check('progress keeps scalar fields', length(recs) == 1 && recs[0].stage == 'download' &&
		recs[0].loaded == 5 && recs[0].state == 'running');
	check('and drops the rest', recs[0].junk == null && recs[0].bad == null);
	let plain = make();
	plain.progress({ stage: 'normalize' });
	let fs_rec = json(readfile(RUN + '/burrow/burrow_testprov_fetch_status.json') || 'null');
	check('without a writer, progress goes to the provider\'s fetch-status file',
		type(fs_rec) == 'object' && fs_rec.stage == 'normalize' && fs_rec.updated_at != null);
	unlink(RUN + '/burrow/burrow_testprov_fetch_status.json');
	let bad = false;
	try {
		CTX.make({ provider: { id: 'Bad Id' } });
	} catch (e) {
		bad = true;
	}
	check('a context needs a valid provider id', bad);
}

unlink(RUN + '/curl-argv');
unlink(RUN + '/curl-config');
no_response();
// ── Whose files: a provider's, or one account's ──────────────────────────
// A context's secret store, its locks and its progress file go by its scope.
// A provider and an account never share any of them, not even when their
// ids are the same text: provider `wireguard1` and account `wireguard1`.
{
	let dir = RUN + '/scopes';
	let wg = { id: 'wireguard1', capabilities: { options: [] } };
	let progress = [];
	let as_provider = CTX.make({ provider: wg, state_dir: dir, run_dir: RUN, options: {},
		sink: function() {} });
	let as_account = CTX.make({ provider: wg, scope: { kind: 'account', id: 'wireguard1' }, state_dir: dir,
		run_dir: RUN, options: {}, sink: function(line) { push(progress, line); } });
	check('the provider keeps its store where it always did', CTX.store_path('wireguard1', { state_dir: dir }) ==
		dir + '/wireguard1.json');
	check('an account keeps its own, apart', CTX.store_path({ kind: 'account', id: 'wireguard1' }, { state_dir: dir }) ==
		dir + '/accounts/wireguard1.json');
	as_provider.secrets.set('token', 'provider-token-Qw81');
	as_account.secrets.set('token', 'account-token-Zx27');
	check('each reads its own secret', as_provider.secrets.get('token') == 'provider-token-Qw81' &&
		as_account.secrets.get('token') == 'account-token-Zx27');
	check('in two files', stat(dir + '/wireguard1.json') != null && stat(dir + '/accounts/wireguard1.json') != null);
	check('the account\'s directory and file are private',
		(stat(dir + '/accounts').mode & 0o777) == 0o700 && (stat(dir + '/accounts/wireguard1.json').mode & 0o777) == 0o600);
	let held = [];
	as_provider.lock('session', 30, function() {
		held = filter(lsdir(RUN + '/burrow') || [], (n) => match(n, /^burrow_.*wireguard1\.session\.lock\.flk$/));
		// The account's lock of the same name is another lock: free here.
		let r = as_account.lock('session', 30, function() { return 'inner'; });
		check('the account takes its own lock of the same name while the provider holds its', r == 'inner');
	});
	check('the provider\'s lock keeps its old name', length(held) == 1 && held[0] == 'burrow_wireguard1.session.lock.flk');
	as_provider.progress({ stage: 'p' });
	as_account.progress({ stage: 'a' });
	let pp = json(readfile(RUN + '/burrow/burrow_wireguard1_fetch_status.json') || 'null');
	let ap = json(readfile(RUN + '/burrow/burrow_acct_wireguard1_fetch_status.json') || 'null');
	check('and their progress files are two', pp && ap && pp.stage == 'p' && ap.stage == 'a');
	check('the progress file of an account is the one its list reports', _common.fetch_status_path(
		{ kind: 'account', id: 'wireguard1' }) == RUN + '/burrow/burrow_acct_wireguard1_fetch_status.json');
	as_account.log('hello');
	check('an account\'s log lines name the account', length(progress) == 1 &&
		index(progress[0], 'burrow: wireguard1: hello') == 0, progress[0]);
	as_account.log('the token is account-token-Zx27');
	check('and redact its secrets', index(progress[1], 'account-token-Zx27') < 0, progress[1]);
	check('an instance scope inside the account\'s file is dropped there',
		CTX.drop_instance_secrets({ kind: 'account', id: 'wireguard1' }, 'main', { state_dir: dir }) === true);
	let bad = false;
	try {
		CTX.make({ provider: wg, scope: { kind: 'account', id: '../x1' }, state_dir: dir, options: {} });
	} catch (e) {
		bad = true;
	}
	check('a scope that is no account id is refused', bad);
	unlink(RUN + '/burrow/burrow_wireguard1_fetch_status.json');
	unlink(RUN + '/burrow/burrow_acct_wireguard1_fetch_status.json');
	system([ 'rm', '-rf', dir ]);
}

// ── http: a request that never reached the server is tried again ────────
// curl 6, 7 and 35 fail before anything is sent, so any method is tried
// again; 28, 52 and 56 may come after the request went out, so only a GET
// is. At most three attempts, paused 1 s and then 3 s, all inside the
// request's own timeout. On a simulated clock the sleep stub advances.
{
	let real_now = _common.clock.now, real_mono = _common.clock.mono;
	let clock = function() { return int(trim(readfile(STATE + '/clock') || '0')); };
	let set_clock = function(t) { writefile(STATE + '/clock', sprintf('%d\n', t)); };
	_common.clock.now = clock;
	_common.clock.mono = clock;
	writefile(STATE + '/sleep-advances-clock', '');
	let infos = [];
	let rctx = make({ info_sink: function(line) { push(infos, line); } });
	let calls = function() { return length(filter(split(readfile(RUN + '/curl-calls') || '', '\n'), (l) => l != '')); };
	let attempt = function(seq, req) {
		set_clock(1000);
		writefile(RUN + '/curl-fail-sequence', seq);
		unlink(RUN + '/curl-calls');
		infos = [];
		logged = [];
		let r = rctx.http(req);
		return { r: r, calls: calls(), paused: clock() - 1000, infos: infos };
	};
	respond(200, { ok: true });

	let a = attempt('35\n', { method: 'POST', url: 'https://api.example.invalid/register', body: { key: 'k' } });
	check('a POST whose TLS handshake failed is tried again and succeeds', a.r.status == 200 && a.calls == 2,
		sprintf('%J', a));
	check('after one pause of a second', a.paused == 1, a.paused);
	check('the retry is logged once, as information, with the reason and the attempt',
		length(a.infos) == 1 && index(a.infos[0], 'the TLS handshake failed') >= 0 &&
		index(a.infos[0], 'attempt 1 of 3') >= 0 && length(logged) == 0, sprintf('%J', a.infos));

	a = attempt('35\n', { url: 'https://api.example.invalid/list' });
	check('so is a GET of a list', a.r.status == 200 && a.calls == 2, sprintf('%J', a));
	for (let code in [ 6, 7 ]) {
		a = attempt(code + '\n', { method: 'POST', url: 'https://api.example.invalid/register', body: {} });
		check(sprintf('a POST that failed with curl %d before sending is tried again', code),
			a.r.status == 200 && a.calls == 2, sprintf('%J', a));
	}

	for (let code in [ 28, 52, 56 ]) {
		a = attempt(code + '\n', { method: 'POST', url: 'https://api.example.invalid/register', body: {} });
		check(sprintf('a POST that failed with curl %d, maybe after sending, is not tried again', code),
			a.r.status == 0 && a.calls == 1 && a.paused == 0 && length(a.infos) == 0 &&
			index(a.r.error, 'after') < 0, sprintf('%J', a));
		a = attempt(code + '\n', { url: 'https://api.example.invalid/list' });
		check(sprintf('a GET that failed with curl %d is tried again', code), a.r.status == 200 && a.calls == 2,
			sprintf('%J', a));
	}

	// A transfer that failed after a status arrived is never tried again.
	respond(200, { partial: true });
	writefile(RESP + '.exit', '56');
	a = attempt('', { url: 'https://api.example.invalid/list' });
	check('a GET broken off after a status arrived is not tried again', a.r.status == 0 && a.calls == 1,
		sprintf('%J', a));
	unlink(RESP + '.exit');
	respond(200, { ok: true });

	a = attempt('35\n35\n35\n35\n', { method: 'POST', url: 'https://api.example.invalid/register', body: {} });
	check('three attempts at most', a.r.status == 0 && a.calls == 3, sprintf('%J', a));
	check('paused 1 s and then 3 s', a.paused == 4, a.paused);
	check('the error says how many attempts it took', a.r.error == 'the TLS handshake failed after 3 attempts',
		a.r.error);
	check('each retry logged once', length(a.infos) == 2 && index(a.infos[1], 'attempt 2 of 3') >= 0,
		sprintf('%J', a.infos));
	unlink(RUN + '/curl-fail-sequence');

	// The whole call stays inside the request's timeout: a retry needs time
	// enough left for an attempt, and is given only what is left.
	a = attempt('35\n35\n35\n', { url: 'https://api.example.invalid/list', timeout: 6 });
	check('within a 6 s timeout there is time for one retry only', a.r.status == 0 && a.calls == 2 &&
		a.r.error == 'the TLS handshake failed after 2 attempts', sprintf('%J', a));
	check('and the retry is given what is left of it', index(sent_argv(), '--max-time\n5\n') >= 0, sent_argv());
	a = attempt('35\n', { url: 'https://api.example.invalid/list', timeout: 5 });
	check('within 5 s there is none', a.r.status == 0 && a.calls == 1 && a.paused == 0, sprintf('%J', a));
	// Nor past the deadline of the operation it is part of.
	a = _common.with_deadline(1000 + 3, function() {
		return attempt('35\n', { url: 'https://api.example.invalid/list' });
	});
	check('nor past the deadline of the operation', a.r.status == 0 && a.calls == 1 && a.paused == 0,
		sprintf('%J', a));
	unlink(RUN + '/curl-fail-sequence');

	// Never a pause while the accounts lock is held: that would hold every
	// change of an account up behind it.
	a = _common.with_accounts_lock(function() {
		return attempt('35\n', { method: 'POST', url: 'https://api.example.invalid/register', body: {} });
	});
	check('under the accounts lock a request is not paused for, nor tried again',
		a.r.status == 0 && a.calls == 1 && a.paused == 0 && a.r.error == 'the TLS handshake failed',
		sprintf('%J', a));
	unlink(RUN + '/curl-fail-sequence');

	// A stop of the process (burrow-service on SIGTERM): nothing is tried
	// again, nor started.
	_common.request_stop();
	a = attempt('35\n', { url: 'https://api.example.invalid/list' });
	_common.clear_stop();
	check('once a stop is asked for, no request starts', a.r.status == 0 && a.calls == 0 &&
		index(a.r.error, 'stopping') >= 0, sprintf('%J', a));
	// Nor does a pause: a stop ends the one under way (burrow-service ends
	// its sleep) and starts no other.
	_common.request_stop();
	set_clock(1000);
	_common.pause(3);
	let paused = clock() - 1000;
	_common.clear_stop();
	check('once a stop is asked for, no pause starts', paused == 0, paused);
	unlink(RUN + '/curl-fail-sequence');

	// Every method is tried again after a failure that never reached the
	// server: PUT, PATCH and DELETE as well (a device key's PUT, say).
	for (let m in [ 'PUT', 'PATCH', 'DELETE' ]) {
		a = attempt('35\n', { method: m, url: 'https://api.example.invalid/device', body: {} });
		check(sprintf('a %s whose TLS handshake failed is tried again and succeeds', m),
			a.r.status == 200 && a.calls == 2, sprintf('%J', a));
		a = attempt('56\n', { method: m, url: 'https://api.example.invalid/device', body: {} });
		check(sprintf('a %s broken off after it may have been sent is not', m), a.r.status == 0 && a.calls == 1,
			sprintf('%J', a));
	}
	unlink(RUN + '/curl-fail-sequence');

	// The caller's deadline bounds the first attempt too, and once it has
	// passed nothing starts.
	a = _common.with_deadline(1000 + 3, function() {
		return attempt('', { url: 'https://api.example.invalid/list' });
	});
	check('a caller with 3 s left gives curl 3 s, not the request\'s 60',
		a.r.status == 200 && index(sent_argv(), '--max-time\n3\n') >= 0, sent_argv());
	a = _common.with_deadline(1000 - 1, function() {
		return attempt('', { method: 'POST', url: 'https://api.example.invalid/register', body: {} });
	});
	check('a caller whose deadline has passed starts no request, and says it timed out',
		a.r.status == 0 && a.calls == 0 && index(a.r.error, 'timed out') >= 0, sprintf('%J', a));

	// A pause that took longer than it should (a loaded router) is taken
	// into account: what is left is measured again before the attempt.
	let real_pause = _common.pause;
	_common.pause = function(secs) { set_clock(clock() + 10); };
	a = attempt('35\n', { url: 'https://api.example.invalid/list', timeout: 6 });
	_common.pause = real_pause;
	check('a pause that ran over the budget leaves no attempt after it', a.r.status == 0 && a.calls == 1,
		sprintf('%J', a));
	unlink(RUN + '/curl-fail-sequence');

	// The wall clock set back an hour between attempts refunds nothing: the
	// budget is kept on the monotonic clock.
	let wall = 1000;
	_common.clock.now = function() { return wall; };
	real_pause = _common.pause;
	_common.pause = function(secs) { real_pause(secs); wall -= 3600; };
	a = attempt('35\n35\n', { url: 'https://api.example.invalid/list' });
	_common.pause = real_pause;
	_common.clock.now = clock;
	check('a wall clock set back does not refund time to the last attempt',
		a.r.status == 200 && a.calls == 3 && index(sent_argv(), '--max-time\n56\n') >= 0, sent_argv());
	unlink(RUN + '/curl-fail-sequence');

	// Every method against every failure curl reports: a request that never
	// reached the server (6, 7, 35) is tried again whatever its method; one
	// that may have (28, 52, 56) only when it is a GET.
	for (let m in [ 'GET', 'POST', 'PUT', 'PATCH', 'DELETE' ])
		for (let code in [ 6, 7, 35, 28, 52, 56 ]) {
			a = attempt(code + '\n', { method: m, url: 'https://api.example.invalid/x', body: (m == 'GET') ? null : {} });
			let again = code == 6 || code == 7 || code == 35 || m == 'GET';
			check(sprintf('%s failed with curl %d is %stried again', m, code, again ? '' : 'not '),
				again ? (a.r.status == 200 && a.calls == 2) : (a.r.status == 0 && a.calls == 1), sprintf('%J', a));
		}
	unlink(RUN + '/curl-fail-sequence');

	unlink(STATE + '/sleep-advances-clock');
	unlink(STATE + '/clock');
	unlink(RUN + '/curl-calls');
	_common.clock.now = real_now;
	_common.clock.mono = real_mono;

	// On the real clock: a one-second request is made, with its second.
	unlink(RUN + '/curl-calls');
	let one = rctx.http({ url: 'https://api.example.invalid/list', timeout: 1 });
	check('a one-second request is made, given a second', one.status == 200 && calls() == 1 &&
		index(sent_argv(), '--max-time\n1\n') >= 0, sprintf('%J', one));

	// The monotonic source: clock(true), else the kernel's uptime for the
	// whole process, never the wall clock; with neither, one attempt and no
	// retries.
	let real_read = _common.clock.read_monotonic, real_up = _common.clock.read_uptime;
	_common.clock.reset_mono();
	_common.clock.read_monotonic = function() { return null; };
	_common.clock.read_uptime = function() { return 500.25; };
	let first = _common.clock.mono();
	_common.clock.read_monotonic = real_read;
	check('without clock(true) the uptime is the source, and stays it once chosen',
		first == 500.25 && _common.clock.mono() == 500.25);
	_common.clock.reset_mono();
	_common.clock.read_monotonic = function() { return null; };
	_common.clock.read_uptime = function() { return null; };
	check('with neither there is no reading, not the wall clock', _common.clock.mono() == null);
	writefile(RUN + '/curl-fail-sequence', '35\n');
	unlink(RUN + '/curl-calls');
	let blind = rctx.http({ url: 'https://api.example.invalid/list' });
	check('and a request is made once, not tried again: nothing could bound a retry',
		blind.status == 0 && calls() == 1 && blind.error == 'the TLS handshake failed', sprintf('%J', blind));
	unlink(RUN + '/curl-calls');
	_common.request_stop();
	blind = rctx.http({ url: 'https://api.example.invalid/list' });
	_common.clear_stop();
	check('and not at all once a stop is asked for', blind.status == 0 && calls() == 0 &&
		index(blind.error, 'stopping') >= 0, sprintf('%J', blind));
	_common.clock.read_monotonic = real_read;
	_common.clock.read_uptime = real_up;
	_common.clock.reset_mono();
	unlink(RUN + '/curl-fail-sequence');
	unlink(RUN + '/curl-calls');
	no_response();
}

// ── http, form-encoded body ──────────────────────────────────────────────
// An OAuth token endpoint takes application/x-www-form-urlencoded, not JSON.
// The request names the fields in `form`; the core encodes them, every byte
// outside the unreserved set as %XX, and sends them from the same 0600 body
// file a JSON body travels in.
{
	let dir = RUN + '/form-state';
	let ctx = make({ state_dir: dir });
	const CODE = 'device-code-Rk41Tz88Nw03';
	respond(200, { access_token: 'x' });
	unlink(RUN + '/curl-body');
	let r = ctx.http({ method: 'POST', url: 'https://auth.example.invalid/oauth/token',
		headers: { 'Authorization': 'Basic Y2xpOg==' },
		form: { grant_type: 'device_code', device_code: CODE, odd: 'a b+c&d%e=f' } });
	let conf = sent_config(), argv = sent_argv();
	check('a form request goes through', r.status == 200, sprintf('%J', r));
	check('the form arrives as exactly these bytes',
		(readfile(RUN + '/curl-body') || '') == 'grant_type=device_code&device_code=' + CODE +
			'&odd=a%20b%2Bc%26d%25e%3Df', readfile(RUN + '/curl-body'));
	check('and is declared as a form', index(conf, 'header = "Content-Type: application/x-www-form-urlencoded"') >= 0, conf);
	check('and never as JSON', index(conf, 'application/json') < 0, conf);
	check('the form is read from a second file, like a JSON body',
		match(conf, /data-binary = "@[^"]*burrow_http_request[^"]*\.tmp"/) != null, conf);
	check('no form value is in curl\'s argv', index(argv, CODE) < 0 && index(argv, 'device_code') < 0, argv);
	check('the Basic header travels in the config file',
		index(conf, 'header = "Authorization: Basic Y2xpOg=="') >= 0 && index(argv, 'Y2xpOg==') < 0, conf);
	check('the staged files are gone afterwards', length(leftovers()) == 0, sprintf('%J', leftovers()));

	logged = [];
	ctx.log('poll with ' + CODE);
	check('a form value is redacted from the log, like a login payload', index(logged[0] || '', CODE) < 0,
		logged[0]);

	let refused = function(label, req) {
		unlink(RUN + '/curl-argv');
		let x = ctx.http(req);
		check(label, x.status == 0 && type(x.error) == 'string' && !stat(RUN + '/curl-argv'), sprintf('%J', x));
	};
	refused('a request carrying both a JSON body and a form is refused without running curl',
		{ method: 'POST', url: 'https://auth.example.invalid/', body: { a: 1 }, form: { b: '2' } });
	refused('a form value that is not a string is refused',
		{ method: 'POST', url: 'https://auth.example.invalid/', form: { interval: 10 } });
	refused('a form that is not an object is refused',
		{ method: 'POST', url: 'https://auth.example.invalid/', form: 'a=b' });
	let big = '';
	for (let i = 0; i < 16000; i++)
		big += 'abcdefghijklmnopq';
	refused('a form over 256 KiB once encoded is refused',
		{ method: 'POST', url: 'https://auth.example.invalid/', form: { blob: big } });
	// Under 256 KiB as text, over it once every byte became %XX.
	let wide = '';
	for (let i = 0; i < 30000; i++)
		wide += '&&&';
	refused('the limit applies to the encoded form, not to the raw text',
		{ method: 'POST', url: 'https://auth.example.invalid/', form: { w: wide } });

	// A JSON body is unchanged by all this.
	respond(200, {});
	ctx.http({ method: 'POST', url: 'https://api.example.invalid/json', body: { k: 'v w' } });
	check('a JSON body is still sent as JSON', (readfile(RUN + '/curl-body') || '') == '{ "k": "v w" }' &&
		index(sent_config(), 'Content-Type: application/json') >= 0, readfile(RUN + '/curl-body'));
	no_response();
}

// ── the calling process, and whether a recorded one still runs ──────────
// A provider that records who sent a request (its own reservation of a
// request slot) asks the context who it is and whether a recorded owner is
// still alive: the same rule the core's address allocator keeps for its
// reservations (burrow.alloc owner_alive), not a second one.
{
	const AL = require('burrow.alloc');
	let ctx = make();
	let me = ctx.owner();
	let stat_self = readfile('/proc/self/stat') || '';
	let pid = int(split(stat_self, ' ')[0]);
	let rest = substr(stat_self, rindex(stat_self, ')') + 2);
	let start = int(split(rest, ' ')[19]);
	let boot = trim(readfile('/proc/sys/kernel/random/boot_id') || '');
	check('owner() names this process: boot id, pid and start time', type(me) == 'object' &&
		me.boot_id === boot && me.pid === pid && me.starttime === start, sprintf('%J', me));
	check('owner() hands out a copy: changing it changes nothing', (function() {
		me.pid = 1;
		return ctx.owner().pid === pid;
	})());
	me = ctx.owner();
	check('a fresh context names the same process', make().owner().pid === pid);
	check('this process is alive', ctx.owner_alive(me) === true);

	// A process that has exited: its pid is gone.
	let p = popen('echo $$', 'r');
	let gone = int(trim(p.read('all') || '0'));
	p.close();
	let owners = {
		'another boot': { boot_id: 'b0a1f9c2-0000-4000-8000-0000000000ff', pid: pid, starttime: start },
		'the same pid started at another time': { boot_id: boot, pid: pid, starttime: start + 1 },
		'a process that has exited': { boot_id: boot, pid: gone, starttime: start },
		'no pid': { boot_id: boot, starttime: start },
		'a pid that is not a number': { boot_id: boot, pid: '' + pid, starttime: start }
	};
	for (let what, o in owners)
		check('an owner is dead: ' + what, gone > 0 && ctx.owner_alive(o) === false, sprintf('%J', o));
	check('an owner that is not an object is dead', ctx.owner_alive(null) === false &&
		ctx.owner_alive('x') === false);

	// The allocator's verdicts, owner by owner.
	let differ = [];
	owners['this process'] = me;
	for (let what, o in owners)
		if (AL.owner_alive(o) !== ctx.owner_alive(o))
			push(differ, what);
	check('the allocator and the context agree on every owner', length(differ) == 0, join(', ', differ));

	// Without a boot id nothing can be told apart: an owner counts as alive,
	// as for the allocator, and whoever asks falls back on its own deadline.
	let saved = _common.proc_io.boot_id;
	_common.proc_io.boot_id = function() { return null; };
	check('without a boot id an owner of another boot counts as alive',
		ctx.owner_alive(owners['another boot']) === true);
	_common.proc_io.boot_id = saved;
	check('and with it back, it is dead again', ctx.owner_alive(owners['another boot']) === false);
}

// ── randomness from the kernel ───────────────────────────────────────────
// For identities that must not repeat across callers (a provider's session
// identity, a request's id): math's generator is seeded from the clock
// alone, so two processes started in the same millisecond draw alike. The
// context hands out the kernel's bytes, through the same reader the core's
// own fenced session generation uses.
{
	let ctx = make();
	let a = ctx.random(6), b = ctx.random(16), c = ctx.random(16);
	check('random(n) gives n bytes', type(a) == 'string' && length(a) == 6 && type(b) == 'string' &&
		length(b) == 16, sprintf('%J', [ length(a), length(b) ]));
	check('two draws differ', b != c);
	check('a fresh context draws too', type(make().random(8)) == 'string');
	let bad = [];
	for (let n in [ 0, -1, 257, '6', null, 1.5 ])
		if (ctx.random(n) !== null)
			push(bad, n);
	check('a count outside 1..256, or not a whole number, gives null', length(bad) == 0, sprintf('%J', bad));
	check('256 bytes can be had', length(ctx.random(256) || '') == 256);

	// No randomness to be had (the device unreadable, a short read): null,
	// never a weaker stand-in.
	let saved = _common.entropy.read;
	_common.entropy.read = function(n) { return null; };
	let none = ctx.random(6);
	_common.entropy.read = function(n) { return substr('xxxxxxxx', 0, n - 1); };
	let short = ctx.random(6);
	_common.entropy.read = saved;
	check('without the kernel\'s generator random() gives null', none === null);
	check('a short read gives null', short === null);
	check('with the generator back it draws again', length(ctx.random(6) || '') == 6);
}

// ── the registrations of the context's account ───────────────────────────
// ctx.account_registrations(): which device ids the instances of this
// account and provider hold registrations for, from the core's registration
// store, read only; null when the store cannot be read, so a provider can
// refuse what depends on it.
{
	const R = require('burrow.registration');
	let reg = function(id, extra) {
		let r = { addresses: [ '10.64.1.2/32' ], name: 'router', expires_at: time() + 86400 };
		if (id != null)
			r.id = id;
		for (let k, v in (extra || {}))
			r[k] = v;
		return r;
	};
	let rec = function(provider, account, registration, extra) {
		let r = { provider: provider, registration: registration, registered_at: time() - 60 };
		if (account != null)
			r.account = account;
		for (let k, v in (extra || {}))
			r[k] = v;
		return r;
	};
	let store = {
		a1: rec('testprov', 'testprov1', reg('D1', { secret_hint: 'S3CRET-A1' }), { public_key: 'PUB-A1', gen: 3 }),
		a2: rec('testprov', 'testprov1', reg('D2'), { pending: { tag: '0011223344556677', stage: 'register',
			previous: rec('testprov', 'testprov1', reg('D9')) } }),
		// A mark whose earlier registration is of the same device: one entry.
		a3: rec('testprov', 'testprov1', reg('D3'), { pending: { tag: '1122334455667788', stage: 'renew',
			previous: rec('testprov', 'testprov1', reg('D3')) } }),
		// Its earlier registration made under another account (the
		// instance's account changed): that account's.
		a4: rec('testprov', 'testprov1', reg('D6'), { pending: { tag: '2233445566778899', stage: 'register',
			previous: rec('testprov', 'testprov2', reg('D7')) } }),
		b1: rec('testprov', 'testprov2', reg('D1')),
		o1: rec('otherprov', 'testprov1', reg('D3')),
		// From before accounts: a record of another provider without one.
		q1: rec('otherprov', null, reg('D4')),
		r1: { registration: null, alloc: { v4: '10.1.1.1', state: 'active' } },
		n1: rec('testprov', 'testprov1', reg(null))
	};
	let put = function(doc) { writefile(R.STORE, (type(doc) == 'string') ? doc : sprintf('%J', doc)); };
	let acct = function(id, instance) {
		return make({ scope: { kind: 'account', id: id }, instance: instance, settings: {} });
	};
	// A repair mark may still put an earlier device back: that one is held
	// too, listed after the instance's current one.
	let want_a = [ { instance: 'a1', id: 'D1' }, { instance: 'a2', id: 'D2' }, { instance: 'a2', id: 'D9' },
		{ instance: 'a3', id: 'D3' }, { instance: 'a4', id: 'D6' }, { instance: 'n1', id: null } ];
	let js = (v) => sprintf('%J', v);
	let is_empty = (v) => type(v) == 'array' && length(v) == 0;

	unlink(R.STORE);
	check('no store: no registrations, an empty list', is_empty(acct('testprov1').account_registrations()));
	put(store);
	let before = readfile(R.STORE);
	let got = acct('testprov1').account_registrations();
	check('an account context sees its account\'s registrations of its provider', js(got) == js(want_a), js(got));
	got = acct('testprov1', 'a1').account_registrations();
	check('an instance context of that account sees the same', js(got) == js(want_a), js(got));
	got = acct('testprov2').account_registrations();
	check('another account sees only its own, an earlier registration made under it included', js(got) ==
		js([ { instance: 'a4', id: 'D7' }, { instance: 'b1', id: 'D1' } ]), js(got));
	// A record of this provider from before accounts (no account field):
	// the provider's own scope sees it; an account cannot tell whether it
	// was its own, so it answers null.
	put({ ...store, p1: rec('testprov', null, reg('D4')) });
	got = make().account_registrations();
	check('a provider-scope context sees the records made without an account', js(got) ==
		js([ { instance: 'p1', id: 'D4' } ]), js(got));
	check('an account context beside such a record answers null: whose account it was cannot be told',
		acct('testprov1').account_registrations() === null);
	put(store);
	got = acct('testprov3').account_registrations();
	check('an account with no registrations: an empty list', is_empty(got), js(got));
	let keys_ok = true, text = js(acct('testprov1').account_registrations());
	for (let e in acct('testprov1').account_registrations())
		if (js(sort(keys(e))) != js([ 'id', 'instance' ]))
			keys_ok = false;
	check('only the instance and the device id are given', keys_ok, text);
	check('nothing else of a registration appears', index(text, 'S3CRET') < 0 && index(text, 'PUB-A1') < 0 &&
		index(text, '10.64.1.2') < 0, text);
	check('a repair mark\'s earlier device is listed as held, and nothing else of it', index(text, 'D9') >= 0 &&
		index(text, 'tag') < 0 && index(text, 'stage') < 0, text);
	check('a mark of the same device lists it once', length(filter(acct('testprov1').account_registrations(),
		(e) => e.instance == 'a3')) == 1);
	let mine = acct('testprov1').account_registrations();
	mine[0].id = 'changed';
	push(mine, { instance: 'x', id: 'D7' });
	check('the answer is a copy: changing it changes nothing', js(acct('testprov1').account_registrations()) == js(want_a));
	check('reading them writes nothing', readfile(R.STORE) == before);

	// A store that cannot be read is never an empty one: the provider must
	// refuse what depends on it.
	for (let bad in [ '{"a1": ', '[]', '"text"' ]) {
		put(bad);
		check(sprintf('a store holding %J answers null', bad), acct('testprov1').account_registrations() === null);
	}
	for (let entry in [ 'a string', [ 1 ], { provider: 'testprov', account: 'testprov1', registration: 'D1' } ]) {
		put({ ...store, x1: entry });
		check(sprintf('an entry of another shape (%J) answers null: whose it is cannot be told', entry),
			acct('testprov1').account_registrations() === null);
	}
	// A registration whose owner fields are missing or not what the core
	// writes: its owner is unknown, never another one.
	let unknown = [
		[ 'no provider', { account: 'testprov1', registration: reg('D5') } ],
		[ 'no provider and no account', { registration: reg('D5') } ],
		[ 'a provider that is a number', { provider: 42, account: 'testprov1', registration: reg('D5') } ],
		[ 'a provider that is no provider id', { provider: 'Test Prov', account: 'testprov1', registration: reg('D5') } ],
		[ 'an account that is a number', { provider: 'testprov', account: 7, registration: reg('D5') } ],
		[ 'an account that is no account id', { provider: 'testprov', account: '../x1', registration: reg('D5') } ],
		[ 'an account that is null', { provider: 'testprov', account: null, registration: reg('D5') } ],
		[ 'a repair mark whose earlier registration has no provider', { provider: 'testprov', account: 'testprov1',
			registration: reg('D5'), pending: { tag: '3344556677889900', stage: 'renew',
				previous: { account: 'testprov1', registration: reg('D8') } } } ]
	];
	for (let u in unknown) {
		put({ ...store, x1: u[1] });
		check(sprintf('a registration with %s answers null in an account context', u[0]),
			acct('testprov1').account_registrations() === null);
		check(sprintf('and in the provider\'s own scope (%s)', u[0]), make().account_registrations() === null);
	}
	// What is no registration stays out of it: an address reservation only.
	put({ ...store, x1: { registration: null, alloc: { v4: '10.1.1.2', state: 'reserved', token: 'x' } } });
	got = acct('testprov1').account_registrations();
	check('an address reservation without a provider is no registration: the list is as before', js(got) == js(want_a),
		js(got));
	unlink(R.STORE);
	mkdir(R.STORE);
	check('a store that is no regular file answers null', acct('testprov1').account_registrations() === null);
	system([ 'rmdir', R.STORE ]);
	check('and once it is gone again: an empty list', is_empty(acct('testprov1').account_registrations()));
}

printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL CTX TESTS PASSED');
exit(fails ? 1 : 0);
