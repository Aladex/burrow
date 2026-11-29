// SPDX-License-Identifier: MIT
// Placeholder module: the core's real common module replaces this file; it
// carries the shared constants and helpers every other burrow module
// imports. Until then this only holds the version constant the package
// Makefile stamps into the installed copy.
//
// CommonJS return rather than ES `export`: the compile check parses this
// file with `ucode -c`, as a program, and a program rejects `export`. The
// return keeps that check meaningful, and matches how the core modules will
// load (require, of a table the module returns).

'use strict';

const VERSION = 'dev';

return { VERSION };
