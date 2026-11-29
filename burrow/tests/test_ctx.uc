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
		{ name: 'flavour', scope: 'globals', type: 'string', default: 'plain',
		  pattern: /^[a-z]+$/ },
		{ name: 'port', scope: 'instance', type: 'int', default: 51820, min: 1, max: 65535 },
		{ name: 'fast', scope: 'globals', type: 'bool', default: false },
		{ name: 'mode', scope: 'globals', type: 'enum', default: 'a', values: [ 'a', 'b' ] }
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
	check('the token reaches curl through its config pipe',
		index(conf, 'header = "Authorization: Bearer ' + TOKEN + '"') >= 0);
	check('the body is read from a second pipe', match(conf, /data-binary = "@\/proc\/self\/fd\/[0-9]+"/) != null);
	check('and the body is sent as JSON', index(conf, 'Content-Type: application/json') >= 0);
	check('curl reads its options from a pipe', match(argv, /--config\n\/proc\/self\/fd\/[0-9]+\n/) != null);
	check('the method is set explicitly', index(conf, 'request = "POST"') >= 0);
	check('curl stays on https and follows no redirect',
		index(argv, '--proto\n=https\n') >= 0 && index(argv, '--location') < 0 &&
		match(argv, /(^|\n)-L\n/) == null);
	check('TLS is never switched off', index(argv, '--insecure') < 0 && match(argv, /(^|\n)-k\n/) == null);
	check('a neutral User-Agent is added', index(conf, 'header = "User-Agent: burrow/') >= 0);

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
	refused('an unknown method is refused', { method: 'TRACE', url: 'https://api.example.invalid/' });
	let big = '';
	for (let i = 0; i < 4000; i++)
		big += 'abcdefghijklmnopq';
	refused('an oversized request body is refused', { method: 'POST',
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
	let r = ctx.lock('session', 60, function() { inside = stat(lockfile) != null; return { ok: true, v: 7 }; });
	check('lock() runs the function and returns its value', r && r.v == 7);
	check('the lock is held while it runs', inside === true);
	check('and released afterwards', stat(lockfile) == null);

	writefile(lockfile, sprintf('%d\n', time()));
	let ran = false;
	r = ctx.lock('session', 60, function() { ran = true; return { ok: true }; });
	check('a lock held elsewhere answers busy', r && r.ok === false && r.error && r.error.code == 'busy',
		sprintf('%J', r));
	check('without calling the function', ran === false);
	unlink(lockfile);

	let threw = false;
	try {
		ctx.lock('session', 60, function() { die('boom'); });
	} catch (e) {
		threw = true;
	}
	check('a throw inside still releases the lock', threw && stat(lockfile) == null);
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
	for (let i = 0; i < 3000; i++)
		huge += 'abcdefghijklmnop';
	r = ctx.exec([ 'openssl', 'pkey', '-pubout' ], huge);
	check('stdin over the cap is refused', r.code == 126, sprintf('%J', r.error));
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
		globals: { '.type': 'globals', testprov_flavour: 'mint', flavour: 'unprefixed' },
		main: { '.type': 'instance', testprov_port: '1194' }
	} };
	let uci = cursor();
	let raw = CTX.read_options(uci, PROVIDER, 'main');
	check('globals options come from the globals section, with the provider prefix', raw.flavour == 'mint');
	check('instance options from the instance section', raw.port == '1194');
	raw = CTX.read_options(uci, PROVIDER, null);
	check('an account-wide context reads no instance option', raw.port == null);
	let ctx = CTX.make({ provider: PROVIDER, instance: 'main', uci: uci, sink: function() {} });
	check('make() resolves the options from UCI when none are given',
		ctx.options.flavour == 'mint' && ctx.options.port === 1194, sprintf('%J', ctx.options));
	global.MOCK_UCI = null;
}

// ── the rest of the context ──────────────────────────────────────────────
{
	let recs = [];
	let ctx = make({ instance: 'main', settings: { name: 'main', hop_mode: 'standard' },
		now: function() { return 1234; }, progress: function(r) { push(recs, r); } });
	check('contract_version and provider id are set', ctx.contract_version == 1 && ctx.provider == 'testprov');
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
	let fs_rec = json(readfile(RUN + '/burrow_testprov_fetch_status.json') || 'null');
	check('without a writer, progress goes to the provider\'s fetch-status file',
		type(fs_rec) == 'object' && fs_rec.stage == 'normalize' && fs_rec.updated_at != null);
	unlink(RUN + '/burrow_testprov_fetch_status.json');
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
printf('\n%s\n', fails ? ('FAILURES: ' + fails) : 'ALL CTX TESTS PASSED');
exit(fails ? 1 : 0);
