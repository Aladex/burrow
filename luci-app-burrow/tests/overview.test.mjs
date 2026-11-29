// SPDX-License-Identifier: MIT
// Renders the real overview view through the harness and asserts what the
// user sees: a view that throws in render, renders the wrong text, or grows
// form buttons (nothing on this page saves anything yet) fails here, not on
// a router. This is what pins the placeholder page until the real page replaces it.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadView, makeCtx, text } from './luci-harness.mjs';

const { spec } = loadView();

test('the view renders the heading and the not-implemented note', () => {
	const ctx = makeCtx(spec);
	const page = ctx.render();
	// The page is a div built from [heading, paragraph].
	assert.equal(page.tag, 'div');
	assert.equal(page.children.length, 2);
	const [ heading, note ] = page.children;
	assert.equal(heading.tag, 'h2');
	assert.equal(text(heading), 'burrow');
	assert.equal(note.tag, 'p');
	assert.equal(text(note), 'The burrow interface is not implemented yet.');
});

test('the view hides the form buttons', () => {
	assert.equal(spec.handleSave, null);
	assert.equal(spec.handleSaveApply, null);
	assert.equal(spec.handleReset, null);
});
