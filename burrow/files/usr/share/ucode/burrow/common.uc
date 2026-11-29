// SPDX-License-Identifier: MIT
// Placeholder module: the core's real common module replaces this file; it
// carries the shared constants and helpers every other burrow module
// imports. Until then this only holds the version constant the package
// Makefile stamps into the installed copy.
//
// CommonJS return rather than ES `export`: ucode on OpenWrt 24.10 does not
// support `export`, and the CI compile check runs `ucode -c` over this file,
// which compiles it as a program and rejects `export` outside a module.

'use strict';

const VERSION = 'dev';

return { VERSION };
