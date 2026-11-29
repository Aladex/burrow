// SPDX-License-Identifier: MIT
// The helper of badhelper.uc: it runs a command outside ctx.exec.
'use strict';
function go() {
	return system('true');
}
return { go };
