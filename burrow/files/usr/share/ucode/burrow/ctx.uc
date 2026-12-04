// SPDX-License-Identifier: MIT
// The context object the core hands to a provider: its only channel to the
// outside (docs/provider-contract.md, "The context object"). A provider
// module never touches files, curl, UCI or syslog itself; it asks this object.
//
// A context is built fresh for every provider call (make()). What has to
// outlive a call lives in the secret store files, never on the object.
//
// What is enforced here, not merely documented:
//   * http: https only, TLS verified, no redirects; curl reads its options,
//     the URL included, and the request body from 0600 files on tmpfs, never
//     from argv (which every user of the router can read in `ps`); names and
//     values that would steer curl's config parser are refused; a transfer
//     curl reports as failed is a failure whatever status arrived; a normal
//     response is capped at 1 MiB and parsed, a large one is streamed to
//     tmpfs, capped by curl itself, read back once and handed over raw —
//     never parsed here.
//   * secrets: one root-only file per provider, written atomically and
//     created 0600 so no reader ever sees it with wider permissions; a store
//     that cannot be read is never overwritten.
//   * log: every string that was ever in the provider's secret store, and
//     every login payload value, is redacted before a line is written.
//   * exec: only the exact argument lists of burrow.contract EXEC_ALLOW run,
//     checked by validate_exec() on every call; stdin comes from a 0600 file.
//
// CommonJS return, like the other modules: the CI compile check compiles
// each file as a program.

'use strict';

import { open, stat, unlink, rename, mkdir, readfile, popen } from 'fs';
const C = require('burrow.contract');
const _common = require('burrow.common');

// ── Limits ───────────────────────────────────────────────────────────────

const MAX_RESPONSE = 1024 * 1024;           // normal mode, read through a pipe
const MAX_LARGE = 32 * 1024 * 1024;         // large mode ceiling, on tmpfs
// Request bodies and tool input go through files on tmpfs (see below), so
// these bound what may be put there, not what a pipe can hold.
const MAX_REQUEST_BODY = 256 * 1024;
const MAX_EXEC_STDIN = 256 * 1024;
const MAX_HEADERS = 64 * 1024;              // response headers read back
const MAX_URL = 2048;
const CONNECT_TIMEOUT = 15;
const DEFAULT_TIMEOUT = 60;
const MAX_TIMEOUT = 180;
const LOCK_WAIT_MS = 30000;
const LOG_MAX = 1024;
// The shortest string that is redacted: one to three characters cannot
// carry a credential, and cutting every "on" or "a" out of a line would make
// the log unreadable without protecting anything.
const MIN_REDACT = 4;
const METHODS = [ 'GET', 'POST', 'PUT', 'PATCH', 'DELETE' ];

// A request whose connection failed is tried again, at most ATTEMPTS times
// in all, pausing RETRY_PAUSES seconds between them: when curl failed before
// the request was sent (NOT_SENT), whatever the method; when it failed in a
// way that may come after the request went out (MAYBE_SENT), only for a GET,
// which can be asked twice. Never once a status arrived. The attempts share
// the request's timeout, so a call never takes longer than one attempt could
// before; a retry needs MIN_ATTEMPT seconds of it left.
const ATTEMPTS = 3;
const RETRY_PAUSES = [ 1, 3 ];
const MIN_ATTEMPT = 5;
const NOT_SENT = { '6': true, '7': true, '35': true };
const MAYBE_SENT = { '28': true, '52': true, '56': true };
const MAX_CURL_STDERR = 512;

// What curl's exit status means, for the `error` of a failed transfer.
const CURL_ERRORS = {
	'6': 'could not resolve the host',
	'7': 'could not connect',
	'18': 'the transfer ended before the whole body arrived',
	'28': 'the request timed out',
	'35': 'the TLS handshake failed',
	'47': 'the server tried to redirect',
	'52': 'the server sent nothing',
	'56': 'the connection broke off',
	'60': 'the server certificate did not verify',
	'63': 'the response exceeds max_size'
};

function state_dir(opts) {
	return (opts && opts.state_dir) || getenv('BURROW_STATE_DIR') || '/etc/burrow';
}

function run_dir(opts) {
	return (opts && opts.run_dir) || _common.RUN_DIR;
}

// The directory of the files a context writes in the run directory and reads
// back (a command's input, an HTTP request's headers, body and errors, the
// provider's progress): the private directory of the run directory in force
// (burrow.common PRIVATE_DIR, where no other user can make a name), or null
// while it cannot be used; then nothing is staged and the call fails.
function files_dir(opts) {
	let d = run_dir(opts) + '/burrow';
	return (d != _common.PRIVATE_DIR || _common.dir_usable(d + '/x')) ? d : null;
}

// JSON round trip: what crosses the boundary is JSON-shaped, and a copy keeps
// a provider from holding a live reference into the core's data.
function clone(v) {
	return (v == null) ? v : json(sprintf('%J', v));
}

// The one call that creates files, in an object of its own so a test can put
// an opener in front of it and replay an interleaving with another process.
const files = { open: open };

// Write `data` into a freshly created file, 0600 from the first byte:
// writing it with the default umask and tightening it afterwards would leave
// a window in which another local user can open it. The write is buffered,
// so it is only known to have landed once the file is closed and holds every
// byte (burrow.common write_landed); a short write (a full tmpfs, a
// file-size limit) is a failure, never a truncated file.
//
// Returns 'ok', 'retry' when the exclusive create failed, or 'failed' when
// the file was created but could not be written.
//
// Why a failed create is always 'retry': the usual cause is that another
// call holds the name, but the cause cannot be told reliably. fs.open()
// records no error when open(2) itself fails, so fs.error() has nothing to
// say, and looking at the name afterwards is a race of its own — the other
// call may have created the file and removed it again in between, which
// would read as "no such file" and wrongly end the allocation. Retrying a
// create that failed for some other reason only costs a few bounded cheap
// attempts. A failure after the file exists is known not to be a taken
// name, so that one stops at once.
function write_new(path, data) {
	let fh = files.open(path, 'wx', 0o600);
	if (!fh)
		return 'retry';
	let n = fh.write(data);
	if (!_common.write_landed(fh, path, length(data)) || n !== length(data)) {
		unlink(path);
		return 'failed';
	}
	return 'ok';
}

// Candidate names are tried in turn. The exclusive create is the only check
// that counts: a name that was free a moment ago can be taken by a
// concurrent call (two calls in the same second count from the same
// number), and the one that loses simply moves on to the next name. The
// number of tries is bounded, so a directory that refuses every name
// (missing, read-only) fails rather than spins.
const NAME_TRIES = 64;

// A fresh 0600 file named by `name(n)` holding `data`. Returns its path, or
// null.
function create_unique(name, data) {
	for (let n = 0; n < NAME_TRIES; n++) {
		let p = name(n);
		let r = write_new(p, data);
		if (r == 'ok')
			return p;
		if (r == 'failed')
			return null;
	}
	return null;
}

// Atomic replacement: a complete new file, then a rename over the old one.
// The old file stays untouched unless the new one was written in full.
function write_private(path, data) {
	let t = time();
	let tmp = create_unique(function(n) { return sprintf('%s.tmp.%d.%d', path, t, n); }, data);
	if (!tmp)
		return false;
	if (!rename(tmp, path)) {
		unlink(tmp);
		return false;
	}
	return true;
}

// A fresh 0600 file in `dir` holding `data` ('' for one curl writes into).
// Returns its path, or null.
function private_file(dir, stem, data) {
	let t = time();
	return create_unique(function(n) { return sprintf('%s/%s.%d.%d.tmp', dir, stem, t, n); }, data);
}

// Waits for a lock file for up to `wait_ms`, polling.
function wait_lock(path, max_age, wait_ms) {
	let waited = 0;
	for (;;) {
		let l = _common.acquire_lock(path, max_age);
		if (l || waited >= wait_ms || _common.stop_requested())
			return l;
		sleep(100);
		waited += 100;
	}
}

// Every string in a JSON-shaped value.
function strings_of(v, out) {
	let t = type(v);
	if (t == 'string')
		push(out, v);
	else if (t == 'array')
		for (let x in v)
			strings_of(x, out);
	else if (t == 'object')
		for (let k, x in v)
			strings_of(x, out);
	return out;
}

// ── What must never be logged ────────────────────────────────────────────
//
// Redaction is decided by where a string came from, not by what it looks
// like: every string that was ever in a provider's secret store as seen by
// this process, and every value of a login payload, is a secret from then
// on. The list only grows, for the lifetime of the process, so a token that
// is deleted or rotated during a call — a logout, a refresh — is still cut
// out of whatever is logged after it.

let remembered = {};

function remember(id, v) {
	if (!remembered[id])
		remembered[id] = {};
	for (let s in strings_of(v, []))
		if (length(s) >= MIN_REDACT)
			remembered[id][s] = true;
}

// ── Secret stores ────────────────────────────────────────────────────────
//
// One file per scope: a provider's, /etc/burrow/<id>.json, or an account's,
// /etc/burrow/accounts/<id>.json (burrow.common list_stem names them):
//   { "provider": { key: value }, "instances": { "<instance>": { key: value } } }
// The provider scope holds the account, the instance scopes what belongs to
// one instance's key. Each set/delete re-reads the file under the store lock
// and writes it back atomically, so two processes never lose each other's
// writes.
//
// A missing file is an empty store. A file that exists but cannot be read
// or parsed is NOT: reading it as empty and writing back would replace every
// other scope's secrets with the one value being set. Such a store is left
// exactly as it is, reads answer null and writes fail, and the log says why,
// so the owner can repair or remove it.

// The stem a scope's files go by: a provider id, an account key, or a stem
// itself ('acct_<id>' for an account), as burrow.common list_stem gives it.
function scope_key(scope) {
	if (type(scope) == 'string' && substr(scope, 0, 5) == 'acct_')
		return _common.validate_account_id(substr(scope, 5)) ? scope : null;
	return _common.list_stem(scope);
}

function store_path(id, opts) {
	let k = scope_key(id);
	if (k != null && substr(k, 0, 5) == 'acct_')
		return state_dir(opts) + '/accounts/' + substr(k, 5) + '.json';
	return state_dir(opts) + '/' + k + '.json';
}

// { doc } or { error }.
function store_load(id, opts) {
	let path = store_path(id, opts);
	let st = stat(path);
	if (!st)
		return { doc: { provider: {}, instances: {} } };
	if (st.type != 'file')
		return { error: path + ' is not a regular file' };
	let raw = readfile(path);
	if (raw == null)
		return { error: path + ' cannot be read' };
	let doc = null;
	try {
		doc = json(raw);
	} catch (e) {
		return { error: path + ' is not valid JSON' };
	}
	if (type(doc) != 'object' ||
	    (doc.provider != null && type(doc.provider) != 'object') ||
	    (doc.instances != null && type(doc.instances) != 'object'))
		return { error: path + ' does not hold a secret store' };
	if (doc.provider == null)
		doc.provider = {};
	if (doc.instances == null)
		doc.instances = {};
	return { doc: doc };
}

function store_update(id, opts, say, fn) {
	let dir = state_dir(opts);
	if (!stat(dir))
		mkdir(dir, 0o700);
	let sub = replace(store_path(id, opts), /\/[^\/]+$/, '');
	if (sub != dir && !stat(sub))
		mkdir(sub, 0o700);
	let lock = wait_lock(run_dir(opts) + '/burrow_secrets_' + id + '.lock', 30, 5000);
	if (!lock) {
		say('the secret store is locked by another process; nothing was written');
		return false;
	}
	// Let go on every way out, an exception of fn or the writer included.
	return _common.holding(lock, function() {
		// An account that is being removed, or was, gets nothing written, by
		// any process, whenever its context was made — except the removal's
		// own sign-out, while it runs (opts.removal_pass: the token the hold
		// carries then; never for an id already recorded as removed). Checked
		// under the store lock, which the removal takes before it deletes
		// the store.
		if (substr(id, 0, 5) == 'acct_' &&
		    !_common.account_write_allowed(substr(id, 5), (opts || {}).removal_pass)) {
			say('the account is being removed or was removed; nothing was written');
			return false;
		}
		let l = store_load(id, opts);
		if (l.error) {
			say('secret store refused: ' + l.error + '; it was left as it is and nothing was written');
			return false;
		}
		fn(l.doc);
		let ok = write_private(store_path(id, opts), sprintf('%J', l.doc));
		if (!ok)
			say('the secret store could not be written; the previous one is unchanged');
		return ok;
	});
}

// The store interface over one scope: `instance` null is the provider scope.
function make_store(id, instance, opts, say) {
	let scope = function(doc) {
		if (instance == null)
			return doc.provider;
		if (type(doc.instances[instance]) != 'object')
			doc.instances[instance] = {};
		return doc.instances[instance];
	};
	let key_ok = function(key) {
		return type(key) == 'string' && length(key) > 0 && length(key) <= 64;
	};
	return {
		get: function(key) {
			if (!key_ok(key))
				return null;
			let l = store_load(id, opts);
			if (l.error) {
				say('secret store refused: ' + l.error);
				return null;
			}
			let v = scope(l.doc)[key];
			remember(id, v);
			return clone(v);
		},
		set: function(key, value) {
			if (!key_ok(key))
				return false;
			let v = clone(value);
			remember(id, v);
			return store_update(id, opts, say, function(doc) { scope(doc)[key] = v; });
		},
		delete: function(key) {
			if (!key_ok(key))
				return false;
			return store_update(id, opts, say, function(doc) {
				remember(id, scope(doc)[key]);
				delete scope(doc)[key];
				if (instance != null && !length(keys(doc.instances[instance])))
					delete doc.instances[instance];
			});
		}
	};
}

// Forget one instance's scope, after unregister_key when the core discards
// that instance's key. `id` is a provider id or a scope (scope_key).
function drop_instance_secrets(id, instance, opts) {
	id = scope_key(id);
	if (id == null)
		return false;
	return store_update(id, opts, function() {}, function(doc) {
		remember(id, doc.instances[instance]);
		delete doc.instances[instance];
	});
}

// ── Log ──────────────────────────────────────────────────────────────────

function clean_line(id, opts, msg) {
	// What another process stored since this one last looked is a secret too.
	let l = store_load(id, opts);
	if (l.doc)
		remember(id, l.doc);
	let list = sort(keys(remembered[id] || {}), function(a, b) { return length(b) - length(a); });
	let s = '' + msg;
	// Longest first, so a secret that contains another is cut out whole.
	for (let secret in list)
		s = join('<redacted>', split(s, secret));
	s = _common.redact(s);
	s = replace(s, /[[:cntrl:]]/g, ' ');
	if (length(s) > LOG_MAX)
		s = substr(s, 0, LOG_MAX) + '…';
	return s;
}

// ── exec ─────────────────────────────────────────────────────────────────

// Runs one allowed command; stdout comes back byte for byte.
//
// stdin is a file, not a pipe. popen() gives one direction only, so a pipe
// would have to be filled before the tool starts, and a pipe holds as little
// as one page: input beyond that blocks the writer forever, with nothing
// running to drain it and no timeout that applies yet. A file has no such
// capacity. It is created 0600 in the private directory of the run
// directory (files_dir: tmpfs on a router, so never flash), holds what the
// provider's own 0600 secret file holds anyway, and is deleted as soon as
// the tool has exited.
//
// popen() goes through /bin/sh, but the shell only ever sees the fixed,
// quoted argument list validate_exec() allowed plus the quoted path of that
// file: nothing a provider passes is interpreted by it.
function run_tool(argv, stdin, dir) {
	let input = (stdin == null) ? '' : '' + stdin;
	if (length(input) > MAX_EXEC_STDIN)
		return { code: 126, stdout: '', error: 'exec: stdin is larger than ' + MAX_EXEC_STDIN + ' bytes' };
	let d = dir || files_dir(null);
	let inpath = d ? private_file(d, 'burrow_exec_stdin', input) : null;
	if (!inpath)
		return { code: 126, stdout: '', error: 'exec: could not stage stdin' };
	let cmd = join(' ', map(argv, _common.sh_quote)) +
		' <' + _common.sh_quote(inpath) + ' 2>/dev/null';
	let proc = popen(cmd, 'r');
	if (!proc) {
		unlink(inpath);
		return { code: 126, stdout: '', error: 'exec: could not start ' + argv[0] };
	}
	let out = proc.read('all') || '';
	let code = proc.close();
	unlink(inpath);
	return { code: code, stdout: out };
}

function exec_checked(opts, argv, stdin) {
	let problems = C.validate_exec(argv);
	if (length(problems))
		return { code: 126, stdout: '', error: problems[0] };
	return run_tool(argv, stdin, files_dir(opts));
}

// ── http ─────────────────────────────────────────────────────────────────

function fail(error) {
	return { status: 0, headers: {}, body: '', json: null, error: error };
}

// The request's problems, or null. Refused requests never start curl.
//
// Everything a request carries ends up in a quoted field of curl's
// line-oriented config: the URL, each header name and value. A newline
// there ends the field and starts another curl option (one that switches
// off certificate checks, say), a quote closes the field, and a backslash
// is unescaped by curl's parser. Such values are refused, not escaped: an
// encoder would be a second implementation of curl's rules.
function check_request(req) {
	if (type(req) != 'object')
		return 'http: the request must be an object';
	let url = req.url;
	if (type(url) != 'string' || !_common.one_line(url) || length(url) > MAX_URL ||
	    index(url, chr(0)) >= 0 || !match(url, /^https:\/\/[^ \t"\\]+$/))
		return 'http: the url must be a single https:// URL';
	// user:password@host would put a credential into the URL; credentials
	// travel in headers.
	let authority = match(url, /^https:\/\/([^\/?#]*)/);
	if (!authority || !length(authority[1]) || index(authority[1], '@') >= 0)
		return 'http: the url must name a host and carry no credentials';
	if (req.method != null && index(METHODS, uc('' + req.method)) < 0)
		return 'http: the method must be one of ' + join(', ', METHODS);
	if (req.headers != null) {
		if (type(req.headers) != 'object')
			return 'http: headers must be an object';
		for (let k, v in req.headers) {
			// one_line() first: under REG_NEWLINE (ucode since upstream
			// 8a8b4d1) the anchored test alone only says that SOME line of
			// the name is a token.
			if (!_common.one_line(k) || !match(k, /^[A-Za-z0-9-]{1,64}$/))
				return 'http: a header name must be letters, digits and dashes';
			if (!_common.safe_header_value('' + v))
				return 'http: the value of header "' + k + '" holds a character curl\'s config would interpret';
		}
	}
	if (req.body != null && type(req.body) != 'object' && type(req.body) != 'array')
		return 'http: the body must be an object or an array (sent as JSON)';
	// A form is the other kind of body: application/x-www-form-urlencoded,
	// as an OAuth token endpoint takes it. Every value is a string, and the
	// core encodes them, so nothing a provider passes reaches curl unescaped.
	if (req.form != null) {
		if (req.body != null)
			return 'http: a request carries a JSON body or a form, not both';
		let fp = C.validate_form(req.form);
		if (length(fp))
			return 'http: ' + fp[0];
	}
	return null;
}

// The bytes a request sends and how they are declared: a JSON body, a form,
// or nothing.
function request_body(req) {
	if (req.form != null)
		return { text: C.encode_form(req.form), type: 'application/x-www-form-urlencoded' };
	if (req.body != null)
		return { text: sprintf('%J', req.body), type: 'application/json' };
	return null;
}

// Response headers from curl's -D dump: the last block (a 100 Continue comes
// first), names lower-cased.
function parse_headers(text) {
	let out = {};
	let blocks = split(replace('' + text, /\r/g, ''), /\n\n/);
	let last = '';
	for (let b in blocks)
		if (match(b, /^HTTP\//))
			last = b;
	for (let line in split(last, '\n')) {
		let m = match(line, /^([A-Za-z0-9-]+):[ \t]*(.*)$/);
		if (m)
			out[lc(m[1])] = m[2];
	}
	return out;
}

// One attempt of a request, given `timeout` seconds. curl gets its options,
// the URL included, from a config file and the body from a second file, so
// nothing of the request but fixed flags and file names is in argv (which
// every user of the router can read in `ps`). Both are files for the reason
// given at run_tool(): a pipe would have to be filled before curl starts,
// and a full one blocks forever. They are 0600 on tmpfs and deleted once
// curl has exited, on every path. curl's own complaint goes to a file too,
// handed back as `stderr`. Returns { res, code, answered }: the result as
// the provider sees it, curl's exit status (null when curl never ran), and
// whether a status line had arrived.
function http_attempt(opts, req, method, timeout) {
	let large = req.large ? true : false;
	let cap = MAX_LARGE;
	if (type(req.max_size) == 'int' && req.max_size > 0 && req.max_size < MAX_LARGE)
		cap = req.max_size;

	let payload = request_body(req);
	let body = payload ? payload.text : null;
	let done = function(res) { return { res: res, code: null, answered: false }; };

	let rd = files_dir(opts);
	let temps = [];
	let cleanup = function() {
		for (let t in temps)
			unlink(t);
	};
	let staged = function(stem, data) {
		let p = rd ? private_file(rd, stem, data) : null;
		if (p)
			push(temps, p);
		return p;
	};

	let hfile = staged('burrow_http_headers', '');
	let efile = hfile ? staged('burrow_http_stderr', '') : null;
	let ofile = large ? staged('burrow_http_body', '') : null;
	let bfile = (body != null) ? staged('burrow_http_request', body) : null;
	body = null;
	if (!hfile || !efile || (large && !ofile) || (payload && !bfile)) {
		cleanup();
		return done(fail('http: could not stage the request on the run directory'));
	}

	let conf = 'url = "' + req.url + '"\n';
	let has_ua = false;
	for (let k, v in (req.headers || {})) {
		if (lc(k) == 'user-agent')
			has_ua = true;
		conf += 'header = "' + k + ': ' + v + '"\n';
	}
	if (!has_ua)
		conf += 'header = "User-Agent: burrow/' + _common.VERSION + '"\n';
	if (bfile) {
		conf += 'header = "Content-Type: ' + payload.type + '"\n';
		conf += 'data-binary = "@' + bfile + '"\n';
	}
	conf += 'request = "' + method + '"\n';
	let cfile = staged('burrow_http_config', conf);
	conf = null;
	if (!cfile) {
		cleanup();
		return done(fail('http: could not stage the request on the run directory'));
	}

	// No --location: redirects are not followed. No --insecure: TLS is
	// verified. --proto keeps curl on https even if something upstream tried
	// to talk it into another scheme. -w puts the status where it can be
	// split off: alone on stdout in large mode, after a newline otherwise.
	let argv = [
		'curl', '-g', '-s', '-S', '--proto', '=https',
		'--connect-timeout', '' + ((timeout < CONNECT_TIMEOUT) ? timeout : CONNECT_TIMEOUT),
		'--max-time', '' + timeout,
		'-D', hfile,
		'--stderr', efile,
		'-w', large ? '%{http_code}' : '\n%{http_code}',
		'--config', cfile
	];
	if (large)
		push(argv, '--max-filesize', '' + cap, '-o', ofile);

	let proc = _common.open_cmd(argv, 'r');
	if (!proc) {
		cleanup();
		return done(fail('http: could not start curl'));
	}
	// Chunks joined once: repeated concatenation is quadratic. Bounded, so a
	// body that keeps coming cannot exhaust the router's memory.
	let limit = large ? 64 : MAX_RESPONSE + 16;
	let chunks = [], total = 0;
	while (total <= limit) {
		let chunk = proc.read(65536);
		if (chunk == null || chunk == '')
			break;
		push(chunks, chunk);
		total += length(chunk);
	}
	let out = (total > limit) ? null : join('', chunks);
	chunks = null;
	let code = proc.close();

	let htext = readfile(hfile, MAX_HEADERS) || '';
	let headers = parse_headers(htext);
	let answered = match(htext, /(^|\n)HTTP\//) != null;
	let stderr = trim(readfile(efile, MAX_CURL_STDERR) || '');

	if (out == null) {
		cleanup();
		return done(fail('the response exceeds 1 MiB; ask for it with large: true'));
	}
	// A transfer curl reports as failed is a failure even when a status line
	// had already arrived: a timeout or a broken connection mid-body, or a
	// size cap hit after the headers, leaves a partial body that must never
	// be handed over as if it were the answer.
	if (code != 0) {
		cleanup();
		return { res: fail(CURL_ERRORS['' + code] || sprintf('the transfer failed (curl exit %d)', code)),
			code: code, answered: answered, stderr: stderr };
	}

	let status = 0, text = '';
	if (large) {
		status = +trim(out) || 0;
	} else {
		let nl = -1;
		for (let i = length(out) - 1; i >= 0; i--)
			if (substr(out, i, 1) == '\n') {
				nl = i;
				break;
			}
		text = (nl >= 0) ? substr(out, 0, nl) : '';
		status = +trim((nl >= 0) ? substr(out, nl + 1) : out) || 0;
	}
	out = null;
	if (!status) {
		cleanup();
		return done(fail('no response'));
	}

	if (large) {
		// curl refuses an oversized body itself; this is the same rule
		// applied once more to what actually landed.
		let st = stat(ofile);
		if (st && st.size > cap) {
			cleanup();
			return done(fail('the response exceeds max_size'));
		}
		// One read, one allocation, and the file is gone before the
		// provider sees the text. Never parsed here: the provider walks it.
		text = readfile(ofile) || '';
		cleanup();
		return done({ status: status, headers: headers, body: text, json: null });
	}
	cleanup();

	if (length(text) > MAX_RESPONSE)
		return done(fail('the response exceeds 1 MiB; ask for it with large: true'));
	let parsed = null;
	if (length(text)) {
		try {
			parsed = json(text);
		} catch (e) {
			parsed = null;
		}
	}
	return done({ status: status, headers: headers, body: text, json: parsed });
}

// One request (http_attempt), tried again while its connection failed in a
// way that allows it (see ATTEMPTS). A retry is logged once through `say`,
// as information; a request that still fails says after how many attempts.
// No pause while the accounts lock is held, and once a stop is asked for no
// attempt starts at all.
function http_request(opts, req, say) {
	let problem = check_request(req);
	if (problem)
		return fail(problem);
	let payload = request_body(req);
	if (payload && length(payload.text) > MAX_REQUEST_BODY)
		return fail('http: the request body is larger than ' + MAX_REQUEST_BODY + ' bytes');
	payload = null;
	let method = uc('' + (req.method || 'GET'));
	let timeout = DEFAULT_TIMEOUT;
	if (type(req.timeout) == 'int' && req.timeout > 0)
		timeout = (req.timeout > MAX_TIMEOUT) ? MAX_TIMEOUT : req.timeout;

	// The whole call ends by `end`, on the monotonic clock: the request's
	// timeout, or the deadline of the operation it is part of when that
	// comes first. What is left is taken again before every attempt, the
	// first included, and is all curl gets.
	let mono = function() { return _common.clock.mono(); };
	let start = mono();
	let caller = _common.time_left();
	// No clock to measure by: one attempt, as long as the timeout and the
	// caller's deadline allow, and no retries (nothing could bound them).
	if (start == null) {
		if (_common.stop_requested())
			return fail('burrow is stopping; the request was not made');
		if (caller != null && caller <= 0)
			return fail('the request timed out before it was made');
		let once = timeout;
		if (caller != null && caller < once)
			once = (caller < 1) ? 1 : int(caller + 0.999);
		let a = http_attempt(opts, req, method, once);
		if (a.code != null && a.code != 0 && a.stderr)
			_common.log_write(a.stderr + '\n');
		return a.res;
	}
	let end = start + timeout;
	if (caller != null && start + caller < end)
		end = start + caller;
	// The last failed attempt, and the failure as the caller gets it.
	let last = null;
	let failed = function(a, n) {
		if (a.stderr)
			_common.log_write(a.stderr + '\n');
		if (n > 1)
			a.res.error = sprintf('%s after %d attempts', a.res.error, n);
		return a.res;
	};
	for (let n = 1; ; n++) {
		if (_common.stop_requested())
			return last ? failed(last, n - 1) : fail('burrow is stopping; the request was not made');
		let now = mono();
		let left = (now == null) ? 0 : end - now;
		// The first attempt is made while any time is left; another one needs
		// MIN_ATTEMPT, or it is no retry worth its pause.
		if ((n == 1) ? left <= 0 : left < MIN_ATTEMPT)
			return last ? failed(last, n - 1) : fail('the request timed out before it was made');
		// What is left in whole seconds, rounded up (curl takes whole
		// seconds here), one at least: a one-second request gets its second.
		let secs = int(left);
		if (secs < left)
			secs++;
		let a = http_attempt(opts, req, method, (secs < 1) ? 1 : secs);
		if (a.code == null || a.code == 0)
			return a.res;
		let key = '' + a.code;
		let again = !a.answered && (NOT_SENT[key] || (method == 'GET' && MAYBE_SENT[key]));
		let wait = RETRY_PAUSES[n - 1];
		let after = mono();
		if (!again || n >= ATTEMPTS || after == null || end - after - wait < MIN_ATTEMPT || _common.accounts_lock_held() ||
		    _common.stop_requested())
			return failed(a, n);
		if (say) {
			let host = match(req.url, /^https:\/\/([^\/:?#]+)/);
			say(sprintf('%s: %s (attempt %d of %d); trying again in %d s', host ? host[1] : 'request',
				a.res.error, n, ATTEMPTS, wait));
		}
		last = a;
		_common.pause(wait);
	}
}



// ── Options ──────────────────────────────────────────────────────────────

const TRUE_WORDS = [ '1', 'true', 'yes', 'on' ];
const FALSE_WORDS = [ '0', 'false', 'no', 'off' ];

// One declared option from its raw UCI value: the typed value, or null when
// the value is invalid (the caller falls back to the default).
function typed_option(decl, raw) {
	if (type(raw) != 'string' || !_common.one_line(raw))
		return null;
	if (decl.type == 'bool') {
		if (index(TRUE_WORDS, raw) >= 0)
			return true;
		if (index(FALSE_WORDS, raw) >= 0)
			return false;
		return null;
	}
	if (decl.type == 'int') {
		if (!match(raw, /^-?[0-9]{1,10}$/))
			return null;
		let n = int(raw);
		if ((decl.min != null && n < decl.min) || (decl.max != null && n > decl.max))
			return null;
		return n;
	}
	if (decl.type == 'enum')
		return (index(decl.values || [], raw) >= 0) ? raw : null;
	// string: the empty string is a value of its own (it usually means "use
	// the built-in"); anything else must match the declared pattern.
	if (length(raw) > 256)
		return null;
	if (raw != '' && decl.pattern != null && !match(raw, decl.pattern))
		return null;
	return raw;
}

// The validated options of one provider, names without the <id>_ prefix.
// `raw` maps a declared name to its raw UCI value (absent: not set). An
// invalid value falls back to the declared default with one log line naming
// the option, not the value. Then the provider's own validate_options() may
// name further problems; an option a problem names (the problem text starts
// with its name) falls back too, and a problem that names no declared option
// sends every option back to its default, because nothing says which one is
// wrong.
function resolve_options(provider, raw, logf) {
	let caps = (type(provider) == 'object') ? provider.capabilities : null;
	let decls = (type(caps) == 'object' && type(caps.options) == 'array') ? caps.options : [];
	let out = {};
	raw = raw || {};
	let say = function(m) {
		if (logf)
			logf(m);
	};
	for (let d in decls) {
		let v = (raw[d.name] == null) ? null : typed_option(d, raw[d.name]);
		if (raw[d.name] != null && v == null)
			say(sprintf('option %s_%s is invalid; using its default', provider.id, d.name));
		out[d.name] = (v == null) ? d.default : v;
	}
	if (type(provider.validate_options) == 'function') {
		let problems = null;
		try {
			problems = provider.validate_options(clone(out));
		} catch (e) {
			problems = [ 'validate_options() failed: ' + e ];
		}
		for (let p in (type(problems) == 'array' ? problems : [])) {
			say(sprintf('options of %s: %s', provider.id, '' + p));
			let named = false;
			for (let d in decls)
				if (index('' + p, d.name) == 0 && !match(substr('' + p, length(d.name), 1), /^[A-Za-z0-9_]$/)) {
					out[d.name] = d.default;
					named = true;
				}
			if (!named)
				for (let d in decls)
					out[d.name] = d.default;
		}
	}
	return out;
}

// The raw values of a provider's declared options from UCI: account-scope
// options from the account's section, instance-scope ones from the instance
// section (each absent where there is no such section, so they take their
// default).
function read_options(uci, provider, instance, account) {
	let raw = {};
	let caps = (type(provider) == 'object') ? provider.capabilities : null;
	if (!uci || type(caps) != 'object' || type(caps.options) != 'array')
		return raw;
	for (let d in caps.options) {
		let sect = (d.scope == 'instance') ? instance : account;
		if (sect == null)
			continue;
		let v = uci.get('burrow', sect, provider.id + '_' + d.name);
		if (v != null)
			raw[d.name] = v;
	}
	return raw;
}

// ── The context ──────────────────────────────────────────────────────────

// opts: {
//   provider:  the loaded provider module
//   scope:     whose files the context uses (burrow.common list_stem): the
//              provider's (the default), or an account key { kind:
//              'account', id }. Its stem names every file and lock.
//   instance:  instance name, or null for an account-wide call
//   settings:  the core settings of that instance (copied in)
//   options:   resolved provider options; when absent they are read from
//              `uci` (a cursor) and resolved here
//   payload:   the login payload of this call, for redaction
//   now:       optional clock function (seconds)
//   sink:      optional log writer, for tests; default burrow.common log_write
//              (syslog through stderr)
//   progress:  optional progress writer, for tests; default the fetch-status file
//   state_dir, run_dir, lock_wait_ms: relocations for tests
// }
function make(opts) {
	opts = opts || {};
	let provider = opts.provider;
	let id = (type(provider) == 'object') ? provider.id : provider;
	if (!match('' + id, /^[a-z][a-z0-9]{1,15}$/))
		die('ctx: a context needs a provider id');
	let instance = opts.instance;
	if (instance != null && !_common.validate_instance(instance))
		die('ctx: invalid instance name');
	let key = scope_key(opts.scope || id);
	if (key == null)
		die('ctx: invalid scope');
	// The log names whose context it is: the provider, or the account.
	let tag = (type(opts.scope) == 'object' && opts.scope.kind == 'account') ? opts.scope.id : id;

	// What the store holds when the call starts and what the login payload
	// carries are secrets for the rest of this process, whatever the call
	// does to them (see remember()).
	let start = store_load(key, opts);
	remember(key, start.doc || {});
	if (type(opts.payload) == 'object')
		for (let k, v in opts.payload)
			if (k != 'step')
				remember(key, v);

	let sink = opts.sink || function(line) { _common.log_write(line + '\n'); };
	let log = function(msg) {
		sink('burrow: ' + tag + ': ' + clean_line(key, opts, msg));
	};
	let info_sink = opts.info_sink || function(line) { _common.info_write(line + '\n'); };
	let info = function(msg) {
		info_sink('burrow: ' + tag + ': ' + clean_line(key, opts, msg));
	};
	let account = (type(opts.scope) == 'object' && opts.scope.kind == 'account') ? opts.scope.id : null;
	let options = opts.options;
	if (options == null)
		options = resolve_options(provider, read_options(opts.uci, provider, instance, account), log);

	let lock_wait = (type(opts.lock_wait_ms) == 'int') ? opts.lock_wait_ms : LOCK_WAIT_MS;

	return {
		contract_version: C.CONTRACT_VERSION,
		provider: id,
		account: account,
		instance: instance,
		settings: (instance != null) ? clone(opts.settings || {}) : null,
		options: clone(options),
		http: function(req) {
			// A form carries what a login payload carries (a device code, a
			// grant): its values are secrets for the rest of the process.
			if (type(req) == 'object' && type(req.form) == 'object')
				remember(key, req.form);
			return http_request(opts, req, info);
		},
		secrets: make_store(key, null, opts, log),
		instance_secrets: (instance != null) ? make_store(key, instance, opts, log) : null,
		lock: function(name, max_age, fn) {
			if (type(name) != 'string' || !match(name, /^[a-z0-9_]{1,32}$/) || type(fn) != 'function')
				return { ok: false, error: { code: 'invalid_input', message: 'lock: a name and a function are required' } };
			let age = (type(max_age) == 'int' && max_age > 0) ? max_age : 60;
			let l = wait_lock(run_dir(opts) + '/burrow_' + key + '.' + name + '.lock', age, lock_wait);
			if (!l)
				return { ok: false, error: { code: 'busy',
					message: 'another process holds the ' + name + ' lock; try again shortly' } };
			let res = null;
			try {
				res = fn();
			} catch (e) {
				_common.release_lock(l);
				die((type(e) == 'object') ? e.message : e);
			}
			_common.release_lock(l);
			return res;
		},
		log: log,
		progress: function(info) {
			let rec = { state: 'running' };
			if (type(info) == 'object')
				for (let k, v in info) {
					let t = type(v);
					if (match(k, /^[a-z_]{1,32}$/) &&
					    (t == 'int' || t == 'double' || t == 'bool' ||
					     (t == 'string' && _common.one_line(v) && length(v) <= 128)))
						rec[k] = v;
				}
			if (opts.progress) {
				opts.progress(rec);
				return;
			}
			if (substr(key, 0, 5) == 'acct_' && _common.account_dead(substr(key, 5)))
				return;
			rec.updated_at = _common.iso_ts();
			let fd = files_dir(opts);
			if (fd)
				write_private(fd + '/burrow_' + key + '_fetch_status.json', sprintf('%J', rec));
		},
		now: function() {
			return opts.now ? opts.now() : time();
		},
		// The process making this call, { boot_id, pid, starttime }, and
		// whether one recorded so is still running: for a provider that
		// records who holds a request of its own in flight. The rule is the
		// core's (burrow.common owner_alive).
		owner: function() {
			return _common.owner_self();
		},
		owner_alive: function(owner) {
			return _common.owner_alive(owner);
		},
		// `nbytes` (1..256) bytes of the kernel's randomness, or null: for
		// identities that must not repeat across callers.
		random: function(nbytes) {
			return _common.random_bytes(nbytes);
		},
		exec: function(argv, stdin) {
			return exec_checked(opts, argv, stdin);
		}
	};
}

return {
	MAX_RESPONSE, MAX_LARGE, MAX_REQUEST_BODY, MAX_EXEC_STDIN, NAME_TRIES, files,
	make, store_path, scope_key, drop_instance_secrets, resolve_options, read_options,
	typed_option, run_tool, http_request, parse_headers
};
