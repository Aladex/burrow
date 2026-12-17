// SPDX-License-Identifier: MIT
// A separate process for the persisted-cooldown checks. The secret store and
// HTTP context are the production ones; curl remains the offline stub.

'use strict';

import { readfile, writefile, unlink } from 'fs';

const CTX = require('burrow.ctx');
const API = require('burrow.provider.airvpn.api');
const A = require('burrow.provider.airvpn');
const RUN = getenv('BURROW_RUN_DIR');
const RESP = RUN + '/curl-response';
const KEY = 'fakeAPIkey0000000';

function respond(status, retry_after) {
	if (status == 0) {
		unlink(RESP);
		unlink(RESP + '.headers');
		return;
	}
	let body = (status == 429) ? { error: 'Too many requests' } :
		{ result: 'ok', user: { login: 'fixture-user', premium: true,
			expiration_unix: int(global.now) + 30 * 86400 }, sessions: [] };
	writefile(RESP, sprintf('%d\n%J\n', status, body));
	if (retry_after != null)
		writefile(RESP + '.headers', sprintf('HTTP/1.1 %d Waiting\r\nRetry-After: %d\r\nContent-Type: application/json\r\n\r\n',
			status, retry_after));
	else
		unlink(RESP + '.headers');
}
function calls() {
	let text = trim(readfile(RUN + '/curl-calls') || '');
	return length(text) ? length(split(text, '\n')) : 0;
}
function context() {
	return CTX.make({ provider: { id: 'airvpn', capabilities: { options: [] } },
		scope: { kind: 'account', id: 'airvpn1' }, options: {}, api_tunnel: false,
		now: function() { return int(global.now); } });
}

respond(int(global.status), (global.retry != null) ? int(global.retry) : null);
unlink(RUN + '/curl-calls');
let ctx = context();
if (global.mode == 'seed') {
	ctx.secrets.set('token', KEY);
	ctx.secrets.set('login', 'fixture-user');
	ctx.secrets.set('expires_at', int(global.now) + 30 * 86400);
	ctx.secrets.set('checked_at', int(global.now));
}
let result = null;
if (global.mode == 'force')
	result = A.maintain(ctx, { force: true });
else
	result = API.get(ctx, 'userinfo', {}, ctx.secrets.get('token'));
writefile(global.out, sprintf('%J', { result: result, calls: calls(), argv: readfile(RUN + '/curl-argv') || '',
	cooldown_until: ctx.secrets.get('cooldown_until'), token: ctx.secrets.get('token') }));
