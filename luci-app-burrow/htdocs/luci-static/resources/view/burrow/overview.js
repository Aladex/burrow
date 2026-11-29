// SPDX-License-Identifier: MIT
// burrow overview page — placeholder. The real interface (provider selection
// at instance creation, per-provider account cards, server lists, rotation)
// arrives with the core and provider packages; until then this view only
// says so, and exposes the marker the offline harness asserts so the default
// view stays pointed at this file.

'use strict';
'require view';

return view.extend({
	viewId: 'burrow-overview',

	render: function() {
		return E('div', {}, [
			E('h2', {}, _('burrow')),
			E('p', {}, _('The burrow interface is not implemented yet.'))
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
