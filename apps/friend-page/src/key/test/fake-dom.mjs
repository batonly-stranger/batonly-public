// A tiny DOM for the view tests: what forget-view.mjs and the list (C33, C39: the small glove of a "Your cards" row)
// use. No packages.

class Node {
  constructor(doc) { this.ownerDocument = doc; this.parentNode = null; this.childNodes = []; }
  get nextSibling() {
    if (!this.parentNode) return null;
    const k = this.parentNode.childNodes;
    return k[k.indexOf(this) + 1] ?? null;
  }
  remove() {
    if (!this.parentNode) return;
    // As in a browser: a focused element taken out of the page (moved too) loses its focus.
    const doc = this.ownerDocument;
    for (let n = doc?.activeElement; n; n = n.parentNode) if (n === this) { doc.activeElement = doc.body ?? null; break; }
    const k = this.parentNode.childNodes;
    k.splice(k.indexOf(this), 1);
    this.parentNode = null;
  }
}

class Text extends Node {
  constructor(doc, text) { super(doc); this.data = text; }
  get textContent() { return this.data; }
}

class Element extends Node {
  constructor(doc, tag) {
    super(doc);
    this.tagName = tag.toUpperCase();
    this.attributes = new Map();
    this.listeners = new Map();
    this.hidden = false;
    this.disabled = false;
    this.id = '';
    this.tabIndex = -1;
    this.dataset = {};
    this.vars = new Map();
    this.style = { setProperty: (k, v) => this.vars.set(k, v), removeProperty: (k) => this.vars.delete(k) };
  }
  toggleAttribute(k, on) { if (on) this.attributes.set(k, ''); else this.attributes.delete(k); return !!on; }
  /** Class selectors only (`.a`), as the glove asks for its thumbs. */
  querySelectorAll(sel) {
    const c = sel.startsWith('.') ? sel.slice(1) : null;
    return c ? this.all().filter((n) => (n.getAttribute('class') ?? '').split(' ').includes(c)) : [];
  }
  get children() { return this.childNodes.filter((n) => n instanceof Element); }
  get textContent() { return this.childNodes.map((n) => n.textContent).join(''); }
  set textContent(t) { this.replaceChildren(new Text(this.ownerDocument, String(t))); }
  setAttribute(k, v) { this.attributes.set(k, String(v)); }
  getAttribute(k) { return this.attributes.has(k) ? this.attributes.get(k) : null; }
  removeAttribute(k) { this.attributes.delete(k); }
  append(...nodes) { for (const n of nodes) this.insertBefore(n, null); }
  insertBefore(n, ref) {
    n.remove();
    n.parentNode = this;
    const i = ref ? this.childNodes.indexOf(ref) : -1;
    if (i < 0) this.childNodes.push(n);
    else this.childNodes.splice(i, 0, n);
    return n;
  }
  replaceChildren(...nodes) {
    for (const n of [...this.childNodes]) n.remove();
    this.append(...nodes);
  }
  addEventListener(type, f) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(f);
  }
  dispatch(type, init = {}) {
    if (type === 'click' && this.disabled) return;
    const e = { type, ...init, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
    for (let n = this; n; n = n.parentNode) for (const f of n.listeners?.get(type) ?? []) f(e);
    return e;
  }
  click() { this.dispatch('click'); }
  focus() { this.ownerDocument.activeElement = this; }
  get isConnected() {
    let n = this;
    while (n.parentNode) n = n.parentNode;
    return n === this.ownerDocument.body;
  }
  // Everything below, in order, as a flat list.
  all() { return this.children.flatMap((c) => [c, ...c.all()]); }
  find(pred) { return this.all().find(pred) ?? null; }
}

export function makeDocument() {
  const doc = { activeElement: null };
  doc.createElement = (tag) => new Element(doc, tag);
  doc.createTextNode = (t) => new Text(doc, t);
  doc.createElementNS = (_, tag) => new Element(doc, tag);
  doc.body = doc.createElement('body');
  return doc;
}
