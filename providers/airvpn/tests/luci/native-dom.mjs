// SPDX-License-Identifier: MIT
// A small DOM with the surface a browser's elements have, and LuCI's own
// E()/dom and ui.showModal() over it, for running the AirVPN plugin as LuCI
// runs it.
//
// The page harness (luci-app-burrow/tests/luci-harness.mjs) records each
// element as a plain object with its attributes in `attrs`, which lets the
// view's tests read what was built. A browser's element has no such field:
// a plugin that reads `option.attrs.value` works under the harness and
// throws in LuCI. Here an element has only what a browser gives it
// (getAttribute(), value, disabled, children, ...), so code that leans on
// the harness's records fails the way it fails on the router.
//
// dom.create(), attr(), append() and content() follow LuCI's luci.js: an
// attribute is set with setAttribute(), a function attribute becomes a
// listener, null is skipped; an array of children becomes elements and
// text nodes, and any other value is assigned to innerHTML. Every innerHTML
// assignment is recorded (htmlLog), since a string that reaches it is
// parsed as markup in the router's admin page. ui.showModal() builds its
// heading as LuCI's ui.js does, dom.create('h4', {}, title), so a title
// string goes through the same assignment.

import { readFileSync } from 'node:fs';

export const htmlLog = [];

class TextNode {
	constructor(data) {
		this.nodeType = 3;
		this.data = String(data);
		this.parentNode = null;
	}
	get textContent() { return this.data; }
}

// The properties a browser reflects from an attribute.
const BOOLEAN = [ 'disabled', 'checked', 'open', 'hidden', 'selected' ];

export class Element {
	constructor(tag, doc) {
		this.nodeType = 1;
		this.tagName = String(tag).toUpperCase();
		this.localName = String(tag).toLowerCase();
		this.ownerDocument = doc;
		this.childNodes = [];
		this.parentNode = null;
		this.style = {};
		this._attrs = new Map();
		this._listeners = {};
		this._value = undefined;
		this._checked = undefined;
		const self = this;
		this.classList = {
			add: (...c) => c.forEach((x) => self._class(x, true)),
			remove: (...c) => c.forEach((x) => self._class(x, false)),
			toggle: (x, on) => self._class(x, on === undefined ? !self.classList.contains(x) : !!on),
			contains: (x) => self.className.split(/\s+/).includes(x)
		};
	}
	_class(x, on) {
		const parts = this.className.split(/\s+/).filter(Boolean).filter((c) => c !== x);
		if (on)
			parts.push(x);
		this.setAttribute('class', parts.join(' '));
	}
	get className() { return this.getAttribute('class') || ''; }
	set className(v) { this.setAttribute('class', v); }
	get id() { return this.getAttribute('id') || ''; }
	setAttribute(k, v) { this._attrs.set(String(k), String(v)); }
	getAttribute(k) { return this._attrs.has(k) ? this._attrs.get(k) : null; }
	hasAttribute(k) { return this._attrs.has(k); }
	removeAttribute(k) { this._attrs.delete(k); }
	get children() { return this.childNodes.filter((c) => c.nodeType === 1); }
	get firstChild() { return this.childNodes[0] || null; }
	get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
	get firstElementChild() { return this.children[0] || null; }
	appendChild(c) {
		if (c && c.nodeType === 11) {
			c.childNodes.slice().forEach((x) => this.appendChild(x));
			return c;
		}
		if (c.parentNode)
			c.parentNode.removeChild(c);
		c.parentNode = this;
		this.childNodes.push(c);
		return c;
	}
	removeChild(c) {
		const i = this.childNodes.indexOf(c);
		if (i >= 0)
			this.childNodes.splice(i, 1);
		c.parentNode = null;
		return c;
	}
	contains(o) {
		for (let n = o; n; n = n.parentNode)
			if (n === this)
				return true;
		return false;
	}
	get textContent() { return this.childNodes.map((c) => c.textContent).join(''); }
	set textContent(v) {
		this.childNodes.slice().forEach((c) => this.removeChild(c));
		this.appendChild(new TextNode(v));
	}
	set innerHTML(v) {
		htmlLog.push(String(v));
		this.childNodes.slice().forEach((c) => this.removeChild(c));
		// What a reader would see once the browser parsed it.
		this.appendChild(new TextNode(String(v).replace(/<[^>]*>/g, '')));
	}
	querySelectorAll() { return []; }
	addEventListener(ev, fn) { (this._listeners[ev] = this._listeners[ev] || []).push(fn); }
	dispatch(ev, extra) {
		const e = Object.assign({ type: ev, target: this, preventDefault() {}, stopPropagation() {} }, extra || {});
		return (this._listeners[ev] || []).map((fn) => fn(e));
	}
	click() { const r = this.dispatch('click'); return r[r.length - 1]; }
	focus() { this.ownerDocument.activeElement = this; }
	blur() {}
	// A select's value is its selected option's; an option's is its value
	// attribute, or its text without one; an input's is what was typed, or
	// its value attribute.
	get value() {
		if (this.localName === 'select') {
			const o = this.selectedOption();
			return o ? o.value : '';
		}
		if (this.localName === 'option')
			return this.hasAttribute('value') ? this.getAttribute('value') : this.textContent;
		if (this._value !== undefined)
			return this._value;
		return this.getAttribute('value') || '';
	}
	set value(v) {
		if (this.localName === 'select') {
			this.options().forEach((o) => { o._sel = false; });
			const hit = this.options().find((o) => o.value === String(v));
			if (hit)
				hit._sel = true;
			else
				this._none = true;
			if (hit)
				this._none = false;
			return;
		}
		this._value = String(v);
	}
	options() {
		const out = [];
		const walk = (n) => n.children.forEach((c) => { if (c.localName === 'option') out.push(c); else walk(c); });
		walk(this);
		return out;
	}
	selectedOption() {
		const opts = this.options();
		if (this._none)
			return null;
		return opts.find((o) => o._sel) || opts.find((o) => o.hasAttribute('selected')) ||
			opts.find((o) => !o.disabled) || null;
	}
	get checked() { return this._checked !== undefined ? this._checked : this.hasAttribute('checked'); }
	set checked(v) { this._checked = !!v; }
}
for (const p of BOOLEAN.filter((x) => x !== 'checked'))
	Object.defineProperty(Element.prototype, p, {
		get() { return this.hasAttribute(p); },
		set(v) { if (v) this.setAttribute(p, ''); else this.removeAttribute(p); }
	});

class Fragment extends Element {
	constructor(doc) { super('#fragment', doc); this.nodeType = 11; }
}

export function makeDocument() {
	const doc = { activeElement: null, visibilityState: 'visible', listeners: {} };
	doc.createElement = (t) => new Element(t, doc);
	doc.createTextNode = (t) => new TextNode(t);
	doc.createDocumentFragment = () => new Fragment(doc);
	doc.addEventListener = (ev, fn) => { (doc.listeners[ev] = doc.listeners[ev] || []).push(fn); };
	doc.body = doc.createElement('body');
	return doc;
}

// LuCI's DOM helpers over `doc`.
export function makeDom(doc) {
	const dom = {
		elem: (e) => e != null && typeof e === 'object' && 'nodeType' in e,
		parse: () => null,
		append(node, children) {
			if (!dom.elem(node))
				return null;
			if (Array.isArray(children)) {
				for (const c of children)
					if (dom.elem(c))
						node.appendChild(c);
					else if (children !== null && children !== undefined)
						node.appendChild(doc.createTextNode(`${c}`));
				return node.lastChild;
			}
			if (typeof children === 'function')
				return dom.append(node, children(node));
			if (dom.elem(children))
				return node.appendChild(children);
			if (children !== null && children !== undefined) {
				node.innerHTML = `${children}`;
				return node.lastChild;
			}
			return null;
		},
		content(node, children) {
			if (!dom.elem(node))
				return null;
			while (node.firstChild)
				node.removeChild(node.firstChild);
			return dom.append(node, children);
		},
		attr(node, key, val) {
			let attr = null;
			if (typeof key === 'object' && key !== null)
				attr = key;
			else if (typeof key === 'string')
				attr = { [key]: val };
			for (const k in attr) {
				if (!Object.prototype.hasOwnProperty.call(attr, k) || attr[k] == null)
					continue;
				if (typeof attr[k] === 'function')
					node.addEventListener(k, attr[k]);
				else if (typeof attr[k] === 'object')
					node.setAttribute(k, JSON.stringify(attr[k]));
				else
					node.setAttribute(k, attr[k]);
			}
		},
		create(html, attr, data) {
			if (!(attr instanceof Object) || Array.isArray(attr)) {
				data = attr;
				attr = null;
			}
			const elem = dom.elem(html) ? html : doc.createElement(html);
			dom.attr(elem, attr);
			dom.append(elem, data);
			return elem;
		},
		isEmpty: (n) => !n || !n.firstChild
	};
	return dom;
}

// The view's nodes(): every value that is not an element becomes text.
export function nodes(v) {
	if (v == null)
		return [];
	if (Array.isArray(v))
		return v;
	if (typeof v === 'object' && 'nodeType' in v)
		return v;
	if (typeof v === 'function')
		return function (node) { return nodes(v(node)); };
	return [ '' + v ];
}

// The plugin, evaluated as LuCI's loader evaluates a class, with these
// globals; `window` records its listeners.
export function loadNative(file, over) {
	const doc = makeDocument();
	const dom = makeDom(doc);
	const modals = [];
	const win = { listeners: {}, addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); } };
	const ui = {
		// ui.js showModal(): the heading is dom.create('h4', {}, title).
		showModal(title, children) {
			const dlg = doc.createElement('div');
			dlg.setAttribute('class', 'modal');
			dom.content(dlg, dom.create('h4', {}, title));
			dom.append(dlg, children);
			modals.push(dlg);
			doc.body.appendChild(dlg);
			return dlg;
		},
		hideModal() {}
	};
	const g = Object.assign({
		baseclass: { extend: (spec) => spec },
		dom, ui, E: (...a) => dom.create(...a),
		L: { bind: (fn, self, ...pre) => fn.bind(self, ...pre) },
		_: (s) => s,
		N_: (n, s, pl) => (n == 1 ? s : pl),
		window: win, document: doc
	}, over || {});
	const names = Object.keys(g);
	const spec = new Function(...names, readFileSync(file, 'utf8'))(...names.map((n) => g[n]));
	return { plugin: Object.create(spec), doc, dom, ui, modals, win };
}

// The elements under `node` (itself included) that match `pred`.
export function all(node, pred) {
	const out = [];
	const walk = (n) => {
		if (!n || n.nodeType !== 1)
			return;
		if (pred(n))
			out.push(n);
		n.childNodes.forEach(walk);
	};
	walk(node);
	return out;
}
