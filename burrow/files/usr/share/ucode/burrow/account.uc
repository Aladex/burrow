// SPDX-License-Identifier: MIT
// Accounts: user-added accounts of a provider, several of one provider if
// the user wants (`config account '<id>'` with `option provider`, `option
// label`, `option n`), and what moves an instance from one account to
// another.
//
// Ids. An account's id is its provider's id and a number (`proton3`). The
// number comes from a counter that only grows, `option seq` of the section
// `config accounts 'accounts'` (its own section, so that resetting `main`
// never touches it), and is never below the highest number given out
// before: of a live account (its `option n`) or of a removed one (the
// deleted-ids record, burrow.common ACCOUNTS_DELETED). The number is always
// read from where it was recorded, never parsed out of an id. An id is
// never given out twice.
//
// Lifetime. A removal holds the account first (burrow.common
// account_hold_path): from then on no store write, list publication or
// status write is made for it (burrow.ctx, burrow.cache), and no instance
// may take it. It then waits for what was already running, deletes the
// files and the section, and records the id as deleted, for good. The steps
// and what each failure leaves are in remove().
//
// Locks, outermost first: the rpc write lock (rpcd), an instance's rotation
// lock, its instance lock, the config lock below, a list's cache lock, the
// refresh slot, a provider's own ctx.lock, the secrets lock. Nothing that
// holds a later one takes an earlier one, and the config lock is never held
// while a provider is called or a list is waited for.
//
// Nothing calls this module yet but its tests and, later, rpcd.

'use strict';

import { stat, lstat, unlink, readfile, mkdir } from 'fs';
const _common = require('burrow.common');
const _instance = require('burrow.instance');
const _registration = require('burrow.registration');
const _routing = require('burrow.routing');
const _apply = require('burrow.apply');
const _file = require('burrow.cachefile');
const CTX = require('burrow.ctx');
const _tunnel = require('burrow.tunnel');
const C = require('burrow.contract');

const MAX_ACCOUNTS = 8;
const SEQ_MAX = 99999;
const LABEL_MAX = 32;
const CONFIG_LOCK = _common.ACCOUNTS_LOCK;
// How long a removal waits for a running refresh of the account's own list.
const DRAIN_WAIT_S = 120;

function fail(code, message, extra) {
	let r = { ok: false, code: code, error: message };
	for (let k, v in (extra || {}))
		r[k] = v;
	return r;
}

function monotonic() {
	let c = clock(true);
	return c ? c[0] + c[1] / 1e9 : time();
}

// How many characters a UTF-8 text has: its bytes less the continuation
// bytes (10xxxxxx). A label is counted as a person reads it.
function characters(text) {
	let n = 0;
	for (let i = 0; i < length(text); i++)
		if ((ord(text, i) & 0xc0) != 0x80)
			n++;
	return n;
}

// A label: 1 to LABEL_MAX characters, one line, no control characters.
// Two accounts never have the same label, compared exactly after trimming:
// case is not folded, since that cannot be done right for every alphabet.
function validate_label(label) {
	if (type(label) != 'string')
		return null;
	let l = trim(label);
	if (!length(l) || characters(l) > LABEL_MAX || !_common.one_line(l))
		return null;
	for (let i = 0; i < length(l); i++) {
		let o = ord(l, i);
		if (o < 32 || o == 127)
			return null;
	}
	return l;
}

// Run fn() under the config lock (burrow.common with_accounts_lock).
function with_config(fn, wait_ms) {
	let r = _common.with_accounts_lock(fn, wait_ms);
	if (type(r) == 'object' && r.ok === false && r.code == 'busy' && r.error != null && r.stage == null &&
	    index(r.error, 'accounts are being changed') >= 0)
		return fail('busy', r.error);
	return r;
}

// The accounts in the configuration: [ { id, provider, label, n } ].
function accounts(uci) {
	let out = [];
	uci.foreach('burrow', 'account', function(s) {
		let id = _common.validate_account_id(s['.name']);
		if (!id)
			return;
		let n = match('' + (s.n || ''), /^[0-9]{1,5}$/) ? int(s.n) : null;
		push(out, { id: id, provider: _common.validate_provider_id(s.provider), label: s.label, n: n });
	});
	return out;
}

function account(uci, id) {
	if (!_common.validate_account_id(id) || uci.get('burrow', id) != 'account')
		return null;
	for (let a in accounts(uci))
		if (a.id == id)
			return a;
	return null;
}

// The next number to give out, from the counter and every number given out
// before; null when none is left. `deleted` is the deleted-ids record.
function next_number(uci, provider, deleted) {
	let floor = 0;
	let seq = uci.get('burrow', 'accounts', 'seq');
	if (seq != null) {
		if (match('' + seq, /^[0-9]{1,5}$/))
			floor = int(seq);
		else
			_common.log('accounts: the counter (' + seq + ') is not a number; it is rebuilt from the numbers in use');
	}
	for (let a in accounts(uci))
		if (a.n != null && a.n > floor)
			floor = a.n;
	for (let id, n in deleted)
		if (n > floor)
			floor = n;
	let settings = _common.load_shared(uci);
	for (let n = floor + 1; n <= SEQ_MAX; n++) {
		let id = provider + n;
		if (!_common.validate_account_id(id))
			return null;
		let list = _common.cache_file_path(settings, { kind: 'account', id: id });
		let taken = uci.get('burrow', id) != null || deleted[id] != null ||
			stat(CTX.store_path({ kind: 'account', id: id })) != null ||
			stat(_common.account_hold_path(id)) != null ||
			(list != null && stat(list) != null);
		if (taken)
			continue;
		return n;
	}
	return null;
}

// Add an account of `provider` named `label`. The provider must be installed
// and load. { ok, account: { id, provider, label } } or a failure.
function create(uci, provider, label) {
	let pid = _common.validate_provider_id(provider);
	let l = validate_label(label);
	if (!l)
		return fail('invalid_input', sprintf('a name is 1 to %d characters on one line', LABEL_MAX));
	if (!pid || !_instance.provider(pid).ok)
		return fail('invalid_input', 'no such provider is installed');
	return with_config(function() {
		_apply.reread(uci);
		let all = accounts(uci);
		if (length(all) >= MAX_ACCOUNTS)
			return fail('limit', sprintf('at most %d accounts can be added', MAX_ACCOUNTS));
		for (let a in all)
			if ('' + a.label == l)
				return fail('label_taken', 'another account already has exactly this name');
		let d = _common.deleted_accounts();
		if (!d.ok)
			return fail('state', 'the record of removed accounts cannot be read; nothing was added');
		let n = next_number(uci, pid, d.ids);
		if (n == null)
			return fail('limit', 'no account number is left');
		let kind = uci.get('burrow', 'accounts');
		if (kind != null && kind != 'accounts')
			return fail('state', 'the section "accounts" is something else; nothing was added');
		let id = pid + n;
		if (kind == null)
			uci.set('burrow', 'accounts', 'accounts');
		uci.set('burrow', 'accounts', 'seq', '' + n);
		uci.set('burrow', id, 'account');
		uci.set('burrow', id, 'provider', pid);
		uci.set('burrow', id, 'label', l);
		uci.set('burrow', id, 'n', '' + n);
		if (!uci.commit('burrow')) {
			uci.revert('burrow');
			return fail('state', 'the configuration could not be written; nothing was added');
		}
		return { ok: true, account: { id: id, provider: pid, label: l } };
	});
}

// Rename an account; nothing but its label changes.
function rename(uci, id, label) {
	let l = validate_label(label);
	if (!l)
		return fail('invalid_input', sprintf('a name is 1 to %d characters on one line', LABEL_MAX));
	return with_config(function() {
		_apply.reread(uci);
		let a = account(uci, id);
		if (!a)
			return fail('invalid_input', 'no such account');
		if (_common.account_dead(id))
			return fail('account_removed', 'the account is being removed');
		for (let o in accounts(uci))
			if (o.id != id && '' + o.label == l)
				return fail('label_taken', 'another account already has exactly this name');
		uci.set('burrow', id, 'label', l);
		if (!uci.commit('burrow')) {
			uci.revert('burrow');
			return fail('state', 'the configuration could not be written');
		}
		return { ok: true, account: { id: id, provider: a.provider, label: l } };
	});
}

// Set account `id`'s provider options (burrow.instance set_provider_options:
// its account-scope options, each checked against its declaration and the
// provider's own validate_options(), written on the account's section).
function set_options(uci, id, values, wait_ms) {
	let a = account(uci, id);
	if (!a)
		return fail('invalid_input', 'no such account');
	if (_common.account_dead(id))
		return fail('account_removed', 'the account is being removed');
	let pr = a.provider ? _instance.provider(a.provider) : { ok: false, problems: [ 'no provider' ] };
	if (!pr.ok)
		return fail('account_unavailable', join('; ', pr.problems));
	let r = _instance.set_provider_options(uci, pr.provider, values, id, wait_ms);
	if (r.ok)
		return r;
	return fail(r.error.code, r.error.message, (r.error.option != null) ? { option: r.error.option } : null);
}

// Read and record account `id`'s plan tier (contract: account_info's
// `account.tier`, an integer 0..99) when its provider is tiered. The answer
// is the tier recorded, or null when nothing new was learned: a failed call
// or an answer without a valid tier leaves the last one as it is, so a known
// plan is never widened by an error.
function read_tier(uci, id) {
	let a = account(uci, id);
	let pr = (a && a.provider) ? _instance.provider(a.provider) : { ok: false };
	return pr.ok ? _instance.read_account_tier(uci, pr.provider, id) : null;
}

// ── Completion of a device-code sign-in ──────────────────────────────────
//
// A sign-in whose provider session has an epoch of its own (a device-code
// sign-in: `session_status` session_epoch) is completed by the core in
// stages, each recorded in the account's login journal,
// ACCOUNTS_DIR/<id>.login.json { provider_epoch, stage }, a file of its own
// that nothing else writes (the tier file is replaced whole by its writer):
//   1. reserve (under the accounts lock, nothing asked of the provider): a
//      session the journal does not name yet starts it at `session`;
//   2. session (under the accounts lock): a new session generation, by
//      compare and set on the provider's epoch (burrow.common
//      new_account_session), so a rerun never begins a second one; then
//      `tier`;
//   3. the plan's tier, then the server list (outside the lock, asking the
//      provider): each one's answer is recorded only under the generation
//      it was asked in, and each moves the journal on (`cache`, `done`) only
//      while that generation still stands for the same session. A tiered
//      provider's tier that cannot be read keeps the journal at `tier`.
// A restart resumes at the stage recorded: the page's call and the daemon
// both run it, and whichever comes second finds the work done. A sign-out
// or another sign-in changes the provider's epoch, so a run of the old one
// stops at its next step and the new one starts at `session`.
//
// A run is bound to the session generation and the journal it observed
// before it asked the provider: reserve and session change nothing once
// another generation began since (a newer sign-in completed, or a
// sign-out), unless that one stands for the same provider session (another
// run of the same sign-in); nor does reserve once the journal changed since
// (a newer sign-in reserved it, at whatever stage it stopped), unless it
// names this run's session. Such a run answers { ok: true, superseded:
// true } and does nothing more.

const LOGIN_STAGES = [ 'session', 'tier', 'cache', 'done' ];

// What the completion asks of the outside: replaceable by a test.
const login_io = {
	session_status: function(uci, prov, id) {
		return _instance.call(prov, 'session_status', { uci: uci, scope: { kind: 'account', id: id } }, []);
	},
	read_tier: function(uci, id) { return read_tier(uci, id); },
	refresh_list: function(uci, key) { return require('burrow.cache').refresh(uci, key); }
};

function login_journal_path(id) {
	return _common.ACCOUNTS_DIR + '/' + id + '.login.json';
}

// Account `id`'s login journal, read and checked: { state: 'absent' }, {
// state: 'valid', j: { provider_epoch, stage } }, or { state: 'unknown' }
// (there, but unreadable, unparsable or of another shape: which stage it
// recorded is not known, and it is never read as none).
function read_login_journal(id) {
	if (!_common.validate_account_id(id) || lstat(login_journal_path(id)) == null)
		return { state: 'absent' };
	let raw = _common.read_own(login_journal_path(id));
	let j = null;
	try {
		j = (raw != null) ? json(raw) : null;
	} catch (e) {
		j = null;
	}
	if (type(j) != 'object' || type(j.provider_epoch) != 'int' || index(LOGIN_STAGES, j.stage) < 0)
		return { state: 'unknown' };
	return { state: 'valid', j: { provider_epoch: j.provider_epoch, stage: j.stage } };
}

// The journal, for a look at it: null when there is none or it is unknown.
function login_journal(id) {
	let r = read_login_journal(id);
	return (r.state == 'valid') ? r.j : null;
}

function write_login_journal(id, epoch, stage) {
	if (!_common.account_write_allowed(id, null))
		return false;
	if (!stat(_common.ACCOUNTS_DIR))
		mkdir(_common.ACCOUNTS_DIR, 0o700);
	return _common.atomic_write(login_journal_path(id), sprintf('%J', { provider_epoch: epoch, stage: stage }), 0o600);
}

// Whether journal reads `a` and `b` (read_login_journal) are the same
// record: as far as can be told, for two that are unknown.
function same_journal(a, b) {
	if (a.state != b.state)
		return false;
	return a.state != 'valid' || (a.j.provider_epoch === b.j.provider_epoch && a.j.stage == b.j.stage);
}

// The journal of `id` moved from stage `from` to `to` for session `epoch`,
// only while it is still there and session generation `gen` still stands
// for that session. Bool.
function advance_login(id, epoch, from, to, gen) {
	let r = with_config(function() {
		// One that is unknown is not at stage `from`.
		let rj = read_login_journal(id);
		let j = rj.j;
		if (rj.state != 'valid' || j.provider_epoch !== epoch || j.stage != from)
			return false;
		if (_common.account_session(id) != gen || _common.account_session_epoch(id) !== epoch)
			return false;
		return write_login_journal(id, epoch, to);
	});
	return r === true;
}

// Whether account `id`'s sign-in (session_status `st`) is not completed:
// signed in under a session the journal does not name as done.
function login_unfinished(id, st) {
	if (type(st) != 'object' || st.logged_in !== true || type(st.session_epoch) != 'int')
		return false;
	// One that is unknown does not name it as done.
	let rj = read_login_journal(id);
	return !(rj.state == 'valid' && rj.j.provider_epoch === st.session_epoch && rj.j.stage == 'done');
}

// Complete the device-code sign-in of account `id`, from the stage its
// journal records. opts: { defer_list } (the page's call: the server list,
// the slow part, is left to the daemon, which completes it at its next
// tick). { ok, stage } or { ok: false, reason, stage? }.
function finish_login(uci, id, opts) {
	opts = opts || {};
	let a = account(uci, id);
	if (!a || _common.account_dead(id))
		return { ok: false, reason: 'no such account' };
	let pr = a.provider ? _instance.provider(a.provider) : { ok: false };
	if (!pr.ok)
		return { ok: false, reason: 'the account\'s provider is not installed' };
	let caps = pr.provider.capabilities;
	// The generation and the journal this run observed, before the provider
	// is asked.
	let seen = _common.account_session(id);
	let seen_journal = read_login_journal(id);
	let st = login_io.session_status(uci, pr.provider, id);
	if (type(st) != 'object' || st.logged_in !== true || type(st.session_epoch) != 'int')
		return { ok: false, reason: 'not signed in' };
	let epoch = st.session_epoch;
	const SUPERSEDED = { ok: true, superseded: true };
	// 1. Reserve.
	let j = with_config(function() {
		return _common.with_account_session(id, seen, epoch, function() {
			let rk = read_login_journal(id);
			if (rk.state == 'valid' && rk.j.provider_epoch === epoch)
				return rk.j;
			// Another completion reserved the journal (at any stage) or a
			// sign-out changed it since this run read it: this run's
			// session is not the provider's any more.
			if (!same_journal(rk, seen_journal))
				return 'superseded';
			// Absent, of another session, or unknown (as it was when this
			// run read it): replaced by this session's reservation. Every
			// stage an unknown one may have recorded is done again, and each
			// is idempotent (the session's on its epoch).
			return write_login_journal(id, epoch, 'session') ? { provider_epoch: epoch, stage: 'session' } : null;
		});
	});
	if (j === 'superseded')
		return SUPERSEDED;
	if (type(j) != 'object' || j.stage == null)
		return { ok: false, reason: 'the sign-in could not be recorded' };
	// 2. Session.
	if (j.stage == 'session') {
		let k = with_config(function() {
			// Unknown since the reservation: nothing is decided on it.
			let rc = read_login_journal(id);
			if (rc.state != 'valid')
				return null;
			let cur = rc.j;
			// Another sign-in reserved the journal since.
			if (cur.provider_epoch !== epoch)
				return 'superseded';
			if (cur.stage != 'session')
				return cur;
			if (!_common.new_account_session(id, epoch, seen))
				return (_common.account_session(id) != seen && _common.account_session_epoch(id) !== epoch)
					? 'superseded' : null;
			return write_login_journal(id, epoch, 'tier') ? { provider_epoch: epoch, stage: 'tier' } : null;
		});
		if (k === 'superseded')
			return SUPERSEDED;
		if (type(k) != 'object' || k.stage == null)
			return { ok: false, reason: 'the new session could not be recorded', stage: 'session' };
		j = k;
	}
	let gen = _common.account_session(id);
	if (_common.account_session_epoch(id) !== epoch)
		return { ok: false, reason: 'another session began', stage: j.stage };
	// 3. The tier, then the list.
	if (j.stage == 'tier') {
		// A tiered provider's plan is needed (the servers it offers): a read
		// that fails leaves the journal here, for the daemon's retry. An
		// untiered provider has no plan to read.
		let t = login_io.read_tier(uci, id);
		if (caps.tiered === true && t == null)
			return { ok: false, reason: 'the plan of the account could not be read', stage: 'tier' };
		if (!advance_login(id, epoch, 'tier', 'cache', gen))
			return { ok: false, reason: 'another session began', stage: 'tier' };
		j = { provider_epoch: epoch, stage: 'cache' };
	}
	if (j.stage == 'cache') {
		if (opts.defer_list)
			return { ok: true, stage: 'cache' };
		if (caps.servers_need_login) {
			let key = _instance.list_key_of(uci, id);
			if (key != null) {
				let r = login_io.refresh_list(uci, key);
				if (type(r) == 'object' && r.error != null)
					return { ok: false, reason: 'the server list could not be refreshed: ' + r.error, stage: 'cache' };
			}
		}
		if (!advance_login(id, epoch, 'cache', 'done', gen))
			return { ok: false, reason: 'another session began', stage: 'cache' };
		j = { provider_epoch: epoch, stage: 'done' };
	}
	return { ok: true, stage: j.stage };
}

// The accounts as the page shows them: [ { id, label, provider,
// provider_name, available, reason?, held, login, servers_scope, tiered,
// tier?, instances } ]. Read locally: nothing here asks a provider.
function describe(uci) {
	let out = [];
	for (let a in accounts(uci)) {
		let pr = a.provider ? _instance.provider(a.provider) : { ok: false, problems: [ 'no provider' ] };
		let users = [];
		for (let n in _common.list_instances(uci))
			if (uci.get('burrow', n, 'account') == a.id || uci.get('burrow', n, 'account_pending') == a.id)
				push(users, n);
		let caps = pr.ok ? pr.provider.capabilities : null;
		let t = _common.account_tier(a.id);
		let row = { id: a.id, label: a.label, provider: a.provider, provider_name: pr.ok ? pr.provider.name : null,
			available: pr.ok, held: _common.account_dead(a.id), instances: users,
			login: caps ? caps.login : null, servers_scope: caps ? (caps.servers_scope || 'provider') : null,
			tiered: caps ? (caps.tiered === true) : null, tier: t ? t.tier : null };
		if (!pr.ok)
			row.reason = join('; ', pr.problems);
		push(out, row);
	}
	return out;
}

// The instances that name account `id`, as theirs or as the target of an
// unfinished change.
function references(uci, id) {
	let out = [];
	for (let n in _common.list_instances(uci))
		if (uci.get('burrow', n, 'account') == id || uci.get('burrow', n, 'account_pending') == id)
			push(out, n);
	return out;
}

// Wait for an owner-aware lock until `deadline` (monotonic seconds).
function take_until(path, deadline) {
	for (;;) {
		let t = _common.acquire_owned_lock(path);
		if (t || monotonic() >= deadline)
			return t;
		sleep(200);
	}
}

// A token no one can guess, for a removal's own sign-out.
function new_token() {
	let raw = readfile('/dev/urandom', 8);
	if (raw != null && length(raw) == 8)
		return hexenc(raw);
	let c = clock(true) || [ time(), 0 ];
	return substr(sprintf('%08x%08x', c[0], c[1]), 0, 16);
}

// The account's own list and its status, gone: its refresh lock taken first
// (a refresh still running finishes, or drops its list at the publish
// check), waiting up to opts.drain_wait_s; both checked gone after. Stage 4.
function drop_list(uci, scope, opts) {
	let wait = (type(opts.drain_wait_s) == 'int') ? opts.drain_wait_s : DRAIN_WAIT_S;
	let lock = take_until(_common.cache_lock_path(scope), monotonic() + wait);
	if (!lock)
		return fail('busy', 'the account\'s server list is still being refreshed; the removal is retried', { stage: 4 });
	let left = _common.holding(lock, function() {
		let list = _common.cache_file_path(_common.load_shared(uci), scope);
		let status = _common.fetch_status_path(scope);
		for (let p in [ list, status ])
			if (p && stat(p))
				unlink(p);
		return (list && stat(list) != null) || (status && stat(status) != null);
	});
	if (left)
		return fail('state', 'the account\'s server list could not be deleted; the removal is retried', { stage: 4 });
	return { ok: true };
}

// Append `id n` to the deleted-ids record: the whole record again with the
// line added, written atomically and synced. True when it is there.
function record_deleted(id, n) {
	let d = _common.deleted_accounts();
	if (!d.ok)
		return false;
	if (d.ids[id] != null)
		return true;
	let text = readfile(_common.ACCOUNTS_DELETED) || '';
	if (length(text) && substr(text, -1) != '\n')
		text += '\n';
	if (!_common.atomic_write(_common.ACCOUNTS_DELETED, text + sprintf('%s %d\n', id, n || 0), 0o600))
		return false;
	system([ 'sync' ]);
	return _common.deleted_accounts().ids[id] != null;
}

// Remove account `id`. opts: { drain_wait_s }.
//
// 1. The hold is written (and synced): from here nothing is written for the
//    account by anyone but this removal. Failure: refused, nothing changed.
// 2. Under the config lock, the instances that name it are looked for. Any:
//    the hold goes again, refused `in_use` with their names. None: none can
//    appear any more (taking an account checks the hold under this lock).
// 3. The provider's logout, in the account's context, best effort for the
//    service side; skipped, with a note, when the provider is not installed.
// 4. The account's own list is drained: its refresh lock is taken (a running
//    refresh finishes, or drops its list at the publish check), waiting up to
//    drain_wait_s; then the list and its status are deleted. Timeout: `busy`.
// 5. The secret store is deleted, under its lock.
// 6. Under the config lock the id is added to the deleted-ids record, the
//    section is deleted and the configuration committed.
// 7. The hold goes; the record carries the identity from now on.
//
// A failure after 1 leaves the account held, and the call can be repeated:
// it continues where it stopped. { ok, notes } or { ok: false, stage, code,
// error }.
function remove(uci, id, opts) {
	opts = opts || {};
	let a = account(uci, id);
	let hold = _common.account_hold_path(id);
	let scope = { kind: 'account', id: id };
	if (!a) {
		// Recorded and its section gone: what is left is its list, its
		// status and the hold.
		if (_common.validate_account_id(id) && (_common.deleted_accounts().ids || {})[id] != null) {
			let gone = drop_list(uci, scope, opts);
			if (!gone.ok)
				return gone;
			if (!_common.forget_account_tier(id))
				return fail('state', 'the account\'s plan record could not be deleted; the removal is retried',
					{ stage: 5 });
			unlink(hold);
			return { ok: true, notes: [] };
		}
		return fail('invalid_input', 'no such account');
	}
	let notes = [];
	if (!stat(hold)) {
		if (!stat(_common.ACCOUNTS_DIR))
			system([ 'mkdir', '-p', '-m', '0700', _common.ACCOUNTS_DIR ]);
		if (!_common.atomic_write(hold, sprintf('%d\n', time()), 0o600))
			return fail('state', 'the removal could not be marked; nothing was changed', { stage: 1 });
		system([ 'sync' ]);
	}

	let refs = with_config(function() {
		_apply.reread(uci);
		return { ok: true, refs: references(uci, id) };
	});
	if (!refs.ok)
		return fail(refs.code, refs.error, { stage: 2 });
	if (length(refs.refs)) {
		// A removal cut short earlier (its id already recorded) keeps its hold.
		if ((_common.deleted_accounts().ids || {})[id] == null)
			unlink(hold);
		return fail('in_use', sprintf('%s is used by %s; give them another account or delete them first',
			a.label || id, join(', ', refs.refs)), { stage: 2, instances: refs.refs });
	}

	let pr = a.provider ? _instance.provider(a.provider) : { ok: false };
	if (pr.ok) {
		// The sign-out may still write the account's store (it empties it): it
		// gets a pass, open only while it runs — closed in this process as
		// soon as it returns, whatever happens next — and carried by the hold
		// meanwhile. A context it left behind is refused afterwards like any
		// other, even if the hold cannot be rewritten without the token.
		let token = new_token();
		if (!_common.atomic_write(hold, sprintf('%d %s\n', time(), token), 0o600))
			return fail('state', 'the removal could not be marked; it is retried', { stage: 3 });
		_common.open_removal_pass(id, token);
		let r = null, raised = null;
		try {
			r = _instance.call(pr.provider, 'logout', { uci: uci, scope: scope, removal_pass: token }, []);
		} catch (e) {
			raised = e;
		}
		_common.close_removal_pass(token);
		if (raised)
			die(raised);
		if (!_common.atomic_write(hold, sprintf('%d\n', time()), 0o600))
			return fail('state', 'the removal could not be marked; it is retried', { stage: 3 });
		if (!r.ok)
			push(notes, 'signing out at the service failed: ' + r.error.message);
	} else {
		push(notes, 'the session was not ended at ' + (a.provider || 'the service') +
			': its package is not installed');
	}

	let gone = drop_list(uci, scope, opts);
	if (!gone.ok)
		return gone;

	let store = CTX.store_path(scope);
	let sl = null;
	for (let i = 0; i < 50 && !sl; i++) {
		sl = _common.acquire_lock(_common.RUN_DIR + '/burrow_secrets_acct_' + id + '.lock', 30);
		if (!sl)
			sleep(100);
	}
	if (!sl)
		return fail('busy', 'the account\'s secrets are in use; the removal is retried', { stage: 5 });
	let left = _common.holding(sl, function() {
		if (stat(store))
			unlink(store);
		return stat(store) != null;
	});
	if (left)
		return fail('state', 'the account\'s secrets could not be deleted; the removal is retried', { stage: 5 });
	if (!_common.forget_account_tier(id))
		return fail('state', 'the account\'s plan record could not be deleted; the removal is retried', { stage: 5 });

	let fin = with_config(function() {
		_apply.reread(uci);
		if (!record_deleted(id, a.n))
			return fail('state', 'the removal could not be recorded; the removal is retried', { stage: 6 });
		if (uci.get('burrow', id) != null) {
			uci.delete('burrow', id);
			if (!uci.commit('burrow')) {
				uci.revert('burrow');
				return fail('state', 'the account is removed, but the configuration could not be written; ' +
					'the removal is retried', { stage: 6 });
			}
		}
		return { ok: true };
	});
	if (!fin.ok)
		return fin;
	unlink(hold);
	return { ok: true, notes: notes };
}

// ── Moving an instance to another account ────────────────────────────────

// The locations a list offers: { <country code>: true, <city code>: true },
// or null when there is no list to look at.
function location_codes(src, tier) {
	if (!src)
		return null;
	let codes = {};
	let walked = _file.each_country(src, function(c) {
		for (let city in c.cities)
			for (let r in city.relays)
				if (tier == null || (type(r.tier) == 'int' && r.tier <= tier)) {
					codes[lc('' + c.code)] = true;
					codes[lc('' + city.code)] = true;
					break;
				}
	});
	return walked ? codes : null;
}

function as_list(v) {
	if (v == null || v == '')
		return [];
	return (type(v) == 'array') ? v : [ v ];
}

// Whether instance `n` holds a device on account `target`: its key is
// registered there.
function holds_device(n, target) {
	let rec = _registration.read(n);
	return rec != null && rec.account == target && rec.registration != null;
}

// The instances here other than `name` that will take one of account
// `target`'s slots without holding one yet: on that account, or being moved
// to it, with no device there. A count.
function waiting_for(uci, target, name) {
	let n_waiting = 0;
	for (let n in _common.list_instances(uci))
		if (n != name && (uci.get('burrow', n, 'account') == target ||
		    uci.get('burrow', n, 'account_pending') == target) && !holds_device(n, target))
			n_waiting++;
	return n_waiting;
}

// What this router has on account `target`, apart from instance `name`, as
// one string: each instance that holds a device there or waits for one, and
// which. Read afresh (configuration and registrations): equal strings mean
// nothing here took, gave up or reserved a slot in between.
function ownership(uci, target, name) {
	_apply.reread(uci);
	let parts = [];
	for (let n in _common.list_instances(uci)) {
		if (n == name)
			continue;
		let held = holds_device(n, target);
		if (held || uci.get('burrow', n, 'account') == target || uci.get('burrow', n, 'account_pending') == target)
			push(parts, n + (held ? ' holds' : ' waits'));
	}
	return join(', ', sort(parts));
}

// How many times a count is asked for at most, for one create or move.
const COUNT_ATTEMPTS = 3;

// The provider's own count of account `target`'s devices, asked now (its
// account_info: devices_used and devices_max), as { used, max, ownership };
// null when the provider has no device limit or cannot say (no account_info,
// signed out, offline, rate limited, or an answer without a count). `max` is
// null when the provider says 0: it sets no maximum of its own; one it does
// not give, or gives as anything but a positive integer, is its declared
// device_limit.
//
// The count belongs to what this router had on the account while it was
// asked (`ownership`): taken before and after the request, and asked again
// when the two differ (an instance registered, was deleted or moved
// meanwhile), so the provider's number and the router's instances describe
// one moment. `tries` ({ left }) bounds the requests across a whole create or
// move (COUNT_ATTEMPTS); when it runs out, null: the instances here decide.
// Online: never under a lock.
function devices_now(uci, target, prov, name, tries) {
	let limit = prov.capabilities.device_limit;
	if (type(limit) != 'int' || limit <= 0 || type(prov.account_info) != 'function')
		return null;
	while (tries.left > 0) {
		tries.left--;
		let before = ownership(uci, target, name);
		let r = _instance.call(prov, 'account_info', { uci: uci, scope: { kind: 'account', id: target } }, []);
		let a = (type(r) == 'object' && r.ok === true && type(r.account) == 'object') ? r.account : null;
		if (!a || type(a.devices_used) != 'int' || a.devices_used < 0)
			return null;
		if (ownership(uci, target, name) != before)
			continue;
		let max = a.devices_max;
		return { used: a.devices_used, ownership: before,
			max: (max === 0) ? null : ((type(max) == 'int' && max > 0) ? max : limit) };
	}
	return null;
}

// Whether instance `name` (null: a new one) would take account `target` past
// its provider's device limit. { full, devices } or { stale: true }: `full`
// the refusal, or null when it has a slot; `devices` { used, max, source } as
// the page shows it ("3 of 5 devices in use"; max null: no maximum), or null
// without a limit.
//
// `fresh` is devices_now()'s answer. With it, what is in use is the
// provider's count plus the instances here waiting for a slot, provided what
// this router has on the account is still what it had when the count was
// asked; if not, the answer is { stale: true } and the caller, out of its
// lock, asks again (devices_now) or, once it may not, decides without a
// count. A count that changes here made stale is never refused on: the
// check is advisory, the provider refuses a registration past its limit
// itself. Without `fresh`, as before: the instances here on that account
// ('local'). An instance that already holds a device on the account (a
// reconnect, a key renewal, a move back) is never refused for it.
function device_room(uci, name, target, prov, fresh) {
	let limit = prov.capabilities.device_limit;
	if (type(limit) != 'int' || limit <= 0)
		return { full: null, devices: null };
	let devices;
	if (fresh) {
		if (ownership(uci, target, name) != fresh.ownership)
			return { stale: true };
		devices = { used: fresh.used + waiting_for(uci, target, name), max: fresh.max, source: 'provider' };
	} else {
		devices = { used: _common.account_slots_used(uci, target, name), max: limit, source: 'local' };
	}
	if ((name != null && holds_device(name, target)) || devices.max == null || devices.used < devices.max)
		return { full: null, devices: devices };
	return { full: fail('device_limit', sprintf('%d of %d devices are in use on this %s account; ' +
		'remove a device or an instance first', devices.used, devices.max, prov.name),
		{ stage: 0, devices: devices }), devices: devices };
}

// device_room() on a count asked now: asked again while it comes stale, as
// long as `tries` allows, then decided without one. { room, fresh }.
function room_now(uci, name, target, prov, tries) {
	for (;;) {
		let fresh = devices_now(uci, target, prov, name, tries);
		let room = device_room(uci, name, target, prov, fresh);
		if (!room.stale)
			return { room: room, fresh: fresh };
	}
}

// What an instance's settings become on another account (pure). `raw` is the
// instance section as uci holds it; `from_caps` the old provider's
// capabilities, or null when it is not installed; `to_caps` the new one's;
// `to_codes` the locations the new account's list offers (location_codes),
// or null when it has no list yet; `old_provider` the old provider's id.
// `confirm` answers what needs one. Returns { set: { option: value },
// unset: [ option ], notes: [ text ], needs: [ { what, proposed } ] }; a
// non-empty `needs` is a refusal until confirmed.
function switch_plan(raw, from_caps, to_caps, to_codes, old_provider, new_provider, confirm) {
	confirm = confirm || {};
	let out = { set: {}, unset: [], notes: [], needs: [] };
	let offered = {};
	for (let m in to_caps.hop_modes)
		offered[m.id] = m;
	let hop = raw.hop_mode || '';
	let mode = null;
	if (hop == '' || offered[hop]) {
		mode = (hop == '') ? to_caps.hop_modes[0] : offered[hop];
	} else if (from_caps && length(from_caps.hop_modes) && from_caps.hop_modes[0].id == hop) {
		mode = to_caps.hop_modes[0];
		out.set.hop_mode = mode.id;
		push(out.notes, sprintf('the connection type is now "%s", the new provider\'s usual one', mode.id));
	} else if (confirm.hop_mode != null && offered[confirm.hop_mode]) {
		mode = offered[confirm.hop_mode];
		out.set.hop_mode = mode.id;
		push(out.notes, sprintf('the connection type "%s" is not offered there; it is now "%s"', hop, mode.id));
	} else {
		mode = to_caps.hop_modes[0];
		push(out.needs, { what: 'hop_mode', current: hop, proposed: mode.id });
	}

	// The transport was the user's way out of plain UDP: it is not dropped
	// without asking when the new account has none of that name, or one that
	// does not carry the hop mode the instance has there.
	let transport = raw.transport || 'udp';
	let there = (transport != 'udp') ? C.transport(to_caps, transport) : null;
	if (transport != 'udp' && !(there && C.carries(there, mode.id))) {
		if (confirm.transport === 'udp') {
			push(out.unset, 'transport');
			push(out.notes, there
				? sprintf('the transport "%s" does not carry the connection type "%s" there; the tunnel now uses plain UDP', transport, mode.id)
				: sprintf('the transport "%s" is not offered there; the tunnel now uses plain UDP', transport));
		} else {
			push(out.needs, { what: 'transport', current: transport, proposed: 'udp' });
		}
	}

	if (raw.fixed_server != null && raw.fixed_server != '') {
		push(out.unset, 'fixed_server');
		push(out.notes, 'the pinned server was dropped: a server id belongs to one account\'s list');
		// A specific server with its pin gone has nothing to connect to: the
		// exit goes back to its locations (burrow.common load_settings).
		if (raw.exit_mode == null || raw.exit_mode == 'server') {
			out.set.exit_mode = 'locations';
			push(out.notes, 'the exit goes back to chosen locations');
		}
	}
	// The entry's mode as the settings reader takes it (burrow.common
	// load_settings): explicit, or what the stored values meant before it.
	let entry_pin = (raw.entry_fixed_server != null && raw.entry_fixed_server != '');
	let entry_mode = (index([ 'auto', 'locations', 'server' ], raw.entry_mode) >= 0) ? raw.entry_mode
		: (entry_pin ? 'server' : (length(as_list(raw.entry_locations)) ? 'locations' : 'auto'));
	if (entry_pin) {
		push(out.unset, 'entry_fixed_server');
		push(out.notes, 'the pinned entry server was dropped: a server id belongs to one account\'s list');
	}

	let locs = as_list(raw.locations), entry = as_list(raw.entry_locations);
	let keep = function(list, name, what) {
		if (!length(list))
			return [];
		if (to_codes == null) {
			push(out.unset, name);
			push(out.notes, sprintf('the %s were cleared: the new account has no server list yet', what));
			return [];
		}
		let kept = filter(list, (c) => to_codes[lc('' + c)]);
		if (length(kept) != length(list)) {
			if (length(kept))
				out.set[name] = kept;
			else
				push(out.unset, name);
			push(out.notes, sprintf('the %s not offered by the new account were dropped: %s', what,
				join(', ', filter(list, (c) => !to_codes[lc('' + c)]))));
		}
		return kept;
	};
	let kept = keep(locs, 'locations', 'locations');
	let kept_entry = keep(entry, 'entry_locations', 'entry locations');
	// A move that drops what the active entry mode stands on leaves it with
	// nothing to enter by: the entry goes back to Automatic, said so.
	if ((entry_mode == 'server' && entry_pin) || (entry_mode == 'locations' && length(entry) && !length(kept_entry))) {
		out.set.entry_mode = 'auto';
		push(out.notes, 'the entry goes back to Automatic');
	}

	let cc = raw.country_code || '', city = raw.city_code || '';
	if (cc != '' || city != '') {
		if (length(kept) || to_codes == null || (cc != '' && !to_codes[lc(cc)]) || (city != '' && !to_codes[lc(city)])) {
			if (cc != '')
				push(out.unset, 'country_code');
			if (city != '')
				push(out.unset, 'city_code');
			if (!length(kept))
				push(out.notes, 'the country and city chosen before were cleared: the new account does not offer them');
		}
	}

	if (raw.require_ipv6 == '1') {
		let can = to_caps.ipv6 != 'none' && mode && mode.ipv6 === true;
		if (!can) {
			if (confirm.require_ipv6 === false) {
				out.set.require_ipv6 = '0';
				push(out.notes, 'IPv6 is no longer required: the new account cannot carry it');
			} else {
				push(out.needs, { what: 'require_ipv6', current: true, proposed: false });
			}
		}
	}

	// Off means the same on a process tunnel as on WireGuard (burrow does
	// not touch DNS) and stays off; another provider's variant becomes this
	// one's first.
	let dns = raw.vpn_dns || 'off';
	if (dns != 'off') {
		let ids = map(to_caps.dns || [], (d) => d.id);
		if (index(ids, dns) < 0) {
			if (length(ids)) {
				out.set.vpn_dns = ids[0];
				push(out.notes, sprintf('the VPN DNS is now "%s"', ids[0]));
			} else if (confirm.vpn_dns === 'off') {
				out.set.vpn_dns = 'off';
				push(out.notes, 'the VPN DNS is off: the new account offers none');
			} else {
				push(out.needs, { what: 'vpn_dns', current: dns, proposed: 'off' });
			}
		}
	} else if (C.tunnel_kind(to_caps) == 'process' && C.tunnel_kind(from_caps) != 'process') {
		// Said, as one might expect a process tunnel to resolve through its
		// provider: it does not unless a variant is chosen.
		push(out.notes, 'the VPN DNS stays off: burrow does not touch the DNS of the instance\'s networks');
	}

	if (old_provider && old_provider != new_provider)
		for (let k in keys(raw))
			if (substr(k, 0, length(old_provider) + 1) == old_provider + '_')
				push(out.unset, k);
	return out;
}

// Move instance `instance` to account `target`. opts: { confirm, preview,
// wait_ms }.
//
// Under the instance lock, taken once:
//   - the same account, with no change pending: nothing to do, success. A
//     retry of a call whose answer was lost changes nothing.
//   0. The settings plan (switch_plan); missing confirmations refuse with
//      `confirm` and the plan. `preview` stops here. Every firewall or
//      network reload owed is paid, so the protection in the configuration
//      is the protection in force; then, under the config lock,
//      `account_pending` names the target (refused if it is held or gone).
//      From here the instance runs nothing (burrow.instance resolve).
//   1. The tunnel stops without touching the protection
//      (apply.stop_tunnel_keep_guards).
//   2. The old registration is given up at the service, best effort, in the
//      OLD account's context; skipped with a note when that provider is not
//      installed or the account is gone.
//   3. It is retired here: the registration record, then the old account's
//      instance scope, each checked.
//   4. Under the config lock: `account` becomes the target, `account_pending`
//      goes, the plan's settings are written, one commit.
// A process tunnel's instance (burrow.process account_stop): at stage 1 its
// engine is stopped by the publisher, its guards kept; moving to another
// process account keeps its tunnel address, moving to a WireGuard one
// releases it at stage 3 with the registration (and the TUN at stage 1,
// whose name the WireGuard device takes). Moving
// to a process account is refused at stage 0 when the instance's profile
// cannot run one (burrow.tunnel validate_profile), every problem listed;
// what the plan can set itself (the kill switch, IPv6 blocked, a DNS
// variant, a routing table named after the interface) it sets and says.
// The instance is marked a process tunnel's in the commit of stage 4.
// `enabled` is never touched. A failure answers its stage; the instance stays
// pending (not runnable, its protection in force), and the same call — or one
// with another target — continues from stage 1.
function set_instance_account(uci, instance, target, opts) {
	opts = opts || {};
	let name = _common.validate_instance(instance);
	if (!name || name != instance)
		return fail('invalid_input', 'no such instance');
	let out = _registration.with_instance(name, function() {
		_apply.reread(uci);
		if (uci.get('burrow', name) != 'instance')
			return fail('invalid_input', 'no such instance');
		let cur = uci.get('burrow', name, 'account');
		let pending = uci.get('burrow', name, 'account_pending');
		if (pending == null && cur == target)
			return { ok: true, unchanged: true };
		let to = account(uci, target);
		if (!to || _common.account_dead(target))
			return fail('account_removed', 'no such account', { stage: 0 });
		let tp = to.provider ? _instance.provider(to.provider) : { ok: false };
		if (!tp.ok)
			return fail('invalid_input', 'the account\'s provider is not installed', { stage: 0 });
		// The provider's count, asked now: a slot another router or a phone
		// took since the page loaded counts too.
		let tries = { left: COUNT_ATTEMPTS };
		let now = room_now(uci, name, target, tp.provider, tries);
		let room = now.room, fresh = now.fresh;
		if (room.full)
			return room.full;
		let from = cur ? account(uci, cur) : null;
		let old_provider = from ? from.provider : _common.validate_provider_id(uci.get('burrow', name, 'provider'));
		let fp = old_provider ? _instance.provider(old_provider) : { ok: false };
		let raw = uci.get_all('burrow', name) || {};
		let settings = _common.load_settings(uci, name);
		// The target's list as the target sees it: its own list key, and only
		// what its plan includes.
		let to_tier = null;
		if (tp.provider.capabilities.tiered === true) {
			let t = _common.account_tier(target);
			to_tier = t ? t.tier : 0;
		}
		let plan = switch_plan(raw, fp.ok ? fp.provider.capabilities : null, tp.provider.capabilities,
			location_codes({ path: _common.cache_file_path(settings, _instance.list_key_of(uci, target)) }, to_tier),
			old_provider, to.provider, opts.confirm);
		// What the page shows beside the account: "3 of 5 devices in use".
		plan.devices = room.devices;
		let from_process = _tunnel.is_process(uci, name);
		let to_process = C.tunnel_kind(tp.provider.capabilities) == 'process';
		// What a process tunnel runs with whatever is stored is stored, and
		// said: the kill switch on, IPv6 blocked. Moved to one, the settings
		// then read as they run; moved from one, the protection it ran with
		// stays. Decided from what the section stores (load_settings's
		// defaults): `settings` of a tunnel that ran already read as forced.
		if (to_process || from_process) {
			if ((raw.killswitch || '0') != '1') {
				plan.set.killswitch = '1';
				push(plan.notes, from_process ? 'the kill switch stays on, as the tunnel ran with it'
					: 'the kill switch is now on: this provider\'s tunnel runs only with it');
			}
			if ((_common.validate_ipv6_mode(raw.ipv6_mode || 'block') || 'block') != 'block') {
				plan.set.ipv6_mode = 'block';
				push(plan.notes, from_process ? 'IPv6 stays blocked, as the tunnel ran with it'
					: 'IPv6 is now blocked: this provider\'s tunnel does not carry it');
			}
		}
		if (to_process) {
			// A routing table of its own, when none is set, is the
			// interface's name, as the page proposes it.
			if (!settings.routing_table && settings.interface) {
				plan.set.routing_table = settings.interface;
				push(plan.notes, sprintf('the routing table is now "%s", the interface\'s name: this provider\'s ' +
					'tunnel needs one of its own', settings.interface));
			}
			// Checked as the change leaves it: with what the plan sets.
			let after = _tunnel.force({ ...settings });
			for (let k in [ 'vpn_dns', 'routing_table' ])
				if (plan.set[k] != null)
					after[k] = plan.set[k];
			let problems = _tunnel.validate_profile(uci, after, tp.provider.capabilities);
			if (length(problems))
				return fail('invalid_input', 'this account\'s tunnel cannot run on the instance as it is set up: ' +
					problems[0] + '; nothing was changed', { stage: 0, problems: problems });
		}
		// Asked only now: a refusal comes before any confirmation, and the
		// plan the confirmation is asked on says all the change sets.
		if (length(plan.needs))
			return fail('confirm', 'the change needs a confirmation', { stage: 0, needs: plan.needs, plan: plan });
		if (opts.preview)
			return { ok: true, preview: true, plan: plan };

		if (!_routing.activate_firewall() || !_routing.activate_network())
			return fail('state', 'a firewall or network reload owed from earlier did not go through; ' +
				'nothing was changed', { stage: 0 });
		if (!from_process && !_apply.hold_on_disk(uci, settings))
			return fail('state', _apply.HOLD_FAILED + '; nothing was changed', { stage: 0 });
		// The count is checked again where the slot is taken. One that the
		// router's own changes made stale since is asked again, out of the
		// lock, within the same bound.
		let marked;
		for (;;) {
			marked = with_config(function() {
				_apply.reread(uci);
				if (account(uci, target) == null || _common.account_dead(target))
					return fail('account_removed', 'no such account', { stage: 0 });
				// Checked again where the slot is taken: under the accounts lock,
				// as create_instance takes one.
				let r = device_room(uci, name, target, tp.provider, fresh);
				if (r.stale)
					return r;
				if (r.full)
					return r.full;
				uci.set('burrow', name, 'account_pending', target);
				if (!uci.commit('burrow')) {
					uci.revert('burrow');
					return fail('state', 'the configuration could not be written; nothing was changed', { stage: 0 });
				}
				return { ok: true };
			});
			if (!(type(marked) == 'object' && marked.stale))
				break;
			fresh = devices_now(uci, target, tp.provider, name, tries);
		}
		if (!marked.ok)
			return marked;

		let stop = from_process ? require('burrow.process').account_stop(uci, name, to_process)
			: _apply.stop_tunnel_keep_guards(uci, settings.interface);
		if (!stop.ok)
			return fail('state', stop.error, { stage: 1 });

		let notes = plan.notes;
		// What the store holds must be known: one that cannot be read is
		// not one without a registration (the change is retried).
		let rr = _registration.read_record(name);
		if (rr.state == 'unknown')
			return fail('state', 'the registration store cannot be read (' + rr.why + '); the change is retried',
				{ stage: 3 });
		let rec = rr.rec;
		let from_scope = cur ? { kind: 'account', id: cur } : old_provider;
		if (rec) {
			if (fp.ok && !(cur && _common.account_dead(cur))) {
				let r = _instance.call(fp.provider, 'unregister_key', { instance: name, settings: settings, uci: uci,
					scope: (type(from_scope) == 'object') ? from_scope : null }, [ rec.registration ]);
				if (!r.ok)
					push(notes, 'the device could not be removed from the old account: ' + r.error.message);
			} else {
				push(notes, 'the device stays on the old account: its provider is not installed or the account is gone');
			}
		}
		// A process tunnel's address stays with it from one process account to
		// the next; to a WireGuard one it goes with the record (its engine was
		// stopped at stage 1).
		if (!((from_process && to_process) ? _registration.forget_registration(name) : _registration.forget(name)))
			return fail('state', 'the old registration could not be forgotten; the change is retried', { stage: 3 });
		let dropped = true;
		if (from_scope && !(cur && _common.account_dead(cur)) && stat(CTX.store_path(from_scope)))
			dropped = CTX.drop_instance_secrets(from_scope, name);
		if (!dropped)
			return fail('state', 'the old account\'s keys for this instance could not be forgotten; ' +
				'the change is retried', { stage: 3 });

		let done = with_config(function() {
			_apply.reread(uci);
			uci.set('burrow', name, 'account', target);
			uci.delete('burrow', name, 'account_pending');
			for (let k, v in plan.set)
				uci.set('burrow', name, k, v);
			for (let k in plan.unset)
				if (uci.get('burrow', name, k) != null)
					uci.delete('burrow', name, k);
			if (to_process)
				uci.set('burrow', name, 'tunnel', 'process');
			else if (uci.get('burrow', name, 'tunnel') != null)
				uci.delete('burrow', name, 'tunnel');
			if (!uci.commit('burrow')) {
				uci.revert('burrow');
				return fail('state', 'the configuration could not be written; the change is retried', { stage: 4 });
			}
			return { ok: true };
		});
		if (!done.ok)
			return done;
		return { ok: true, notes: notes };
	}, opts.wait_ms);
	if (type(out.error) == 'object')
		return fail(out.error.code, out.error.message);
	return out;
}

return {
	MAX_ACCOUNTS, SEQ_MAX, CONFIG_LOCK, DRAIN_WAIT_S,
	validate_label, with_config, accounts, account, next_number, create, rename, references, remove, set_options,
	describe, read_tier, login_io, LOGIN_STAGES, login_journal_path, login_journal, read_login_journal, login_unfinished,
	finish_login,
	record_deleted, location_codes, switch_plan, set_instance_account, COUNT_ATTEMPTS, devices_now, device_room,
	room_now
};
