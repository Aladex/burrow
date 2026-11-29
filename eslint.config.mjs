// SPDX-License-Identifier: MIT
// ESLint flat config for this repo's CI. Mirrors the subset of openwrt/luci's
// eslint.config.mjs relevant to LuCI JS: js/recommended + the LuCI runtime
// globals, script sourceType with global return. It covers the app
// (luci-app-burrow) and every provider's LuCI plugin (providers/*/htdocs).
// When the luci-app is submitted to openwrt/luci, that repo's own config
// applies instead.

import globals from 'globals';
import js from '@eslint/js';

export default [
	// Third-party code, shipped verbatim — not ours to lint or restyle.
	{
		ignores: ['**/vendor/**']
	},
	{
		files: ['**/*.js'],
		plugins: { js },
		languageOptions: {
			sourceType: 'script',
			ecmaVersion: 2026,
			globals: {
				...globals.browser,
				_: 'readonly', N_: 'readonly', L: 'readonly', E: 'readonly', TR: 'readonly',
				baseclass: 'readonly', dom: 'readonly', form: 'readonly', fs: 'readonly',
				network: 'readonly', poll: 'readonly', request: 'readonly', session: 'readonly',
				rpc: 'readonly', uci: 'readonly', ui: 'readonly', validation: 'readonly',
				view: 'readonly', widgets: 'readonly'
			},
			parserOptions: { ecmaFeatures: { globalReturn: true } }
		},
		linterOptions: { reportUnusedDisableDirectives: 'off' },
		rules: {
			...js.configs.recommended.rules,
			strict: 0,
			'no-prototype-builtins': 0,
			'no-empty': 0,
			'no-undef': 'warn',
			'no-unused-vars': ['off', { caughtErrors: 'none' }],
			'no-regex-spaces': 0,
			'no-control-regex': 0
		}
	},
	// The Proton SRP client is deliberately dual-environment: the LuCI page
	// loads it as a script, and the offline test suite requires it under
	// node, so it sees CommonJS and node globals too.
	{
		files: ['providers/proton/htdocs/**/proton/srp.js'],
		languageOptions: {
			globals: { ...globals.node, ...globals.commonjs }
		}
	}
];
