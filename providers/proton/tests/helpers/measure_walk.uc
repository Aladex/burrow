// SPDX-License-Identifier: MIT
// Peak memory of the provider's /vpn/logicals walk over a realistic fleet, in
// a child process so the number is this process's own VmHWM. The fleet file
// comes from the core's measure_peak.uc (mode=generate), which writes the
// real response shape: \uXXXX city escapes and root fields after the array.
//
//   -D fleet=<path>   the generated fleet
//   -D mode=fix       first, in a child of its own: give every server a real
//                     WireGuard key (the generator's are only key-shaped)
// Output: "input_bytes N", "servers N", "mode walk|whole", "hwm_kB N".

'use strict';

import { readfile, writefile, stat } from 'fs';
const L = require('burrow.provider.proton.logicals');

let path = global.fleet;
if (global.mode == 'fix') {
	let text = replace(readfile(path), /"X25519PublicKey": *"[^"]*"/g,
		'"X25519PublicKey":"Jg4MNxzJf8DWNkuyGBQBwYa8mi3a2gbP5vzmu+Kj6UY="');
	writefile(path, text);
	printf('fixed %d bytes\n', length(text));
	exit(0);
}
let st = stat(path);
if (!st)
	die('no fleet at ' + path + '\n');
let raw = readfile(path);
let acc = L.normalize_body(raw, function(m) { warn(m + '\n'); });
raw = null;
if (!acc)
	die('normalize_body returned null\n');
let m = match(readfile('/proc/self/status') || '', /VmHWM:\s*(\d+) kB/);
printf('input_bytes %d\n', st.size);
printf('servers %d\n', length(acc.servers));
printf('mode %s\n', acc.mode);
printf('hwm_kB %d\n', m ? int(m[1]) : -1);
