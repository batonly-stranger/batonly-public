// A small stand-in for the browser's DOM, enough to run hands-view.mjs (and the card, glove and piece views it joins)
// under plain Node: the page has no DOM test tool. It makes no HTML: there is no innerHTML here, so a view that tried
// to use it would fail. Tests only.

export function createFakeDocument() {
  const win = {
    listeners: {},
    timers: [],
    setTimeout(fn) { win.timers.push(fn); return win.timers.length; },
    addEventListener(t, f) { (win.listeners[t] ||= []).push(f); },
    removeEventListener(t, f) { win.listeners[t] = (win.listeners[t] || []).filter((x) => x !== f); },
    fire(t, e) { for (const f of win.listeners[t] || []) f(e); },
  };

  class Node {
    constructor(tag) {
      this.tag = tag;
      this.attrs = new Map();
      this.kids = [];
      this.parentNode = null;
      this.listeners = {};
      this.value = '';
      this.tabIndex = 0;
      this.dataset = {};
      this.vars = new Map();
      this.style = { setProperty: (k, v) => this.vars.set(k, v), removeProperty: (k) => this.vars.delete(k) };
      const self = this;
      this.classList = {
        add: (c) => self.setAttribute('class', [...new Set([...self.classes(), c])].join(' ')),
        remove: (c) => self.setAttribute('class', self.classes().filter((x) => x !== c).join(' ')),
      };
    }
    get ownerDocument() { return doc; }
    get isText() { return this.tag === '#text'; }
    classes() { return (this.attrs.get('class') ?? '').split(/\s+/).filter(Boolean); }
    get id() { return this.attrs.get('id') ?? ''; }
    set id(v) { this.attrs.set('id', String(v)); }
    get hidden() { return this.attrs.has('hidden'); }
    set hidden(v) { if (v) this.attrs.set('hidden', ''); else this.attrs.delete('hidden'); }
    setAttribute(k, v) { this.attrs.set(k, String(v)); }
    getAttribute(k) { return this.attrs.get(k) ?? null; }
    hasAttribute(k) { return this.attrs.has(k); }
    removeAttribute(k) { this.attrs.delete(k); }
    toggleAttribute(k, on) { if (on) this.attrs.set(k, ''); else this.attrs.delete(k); return !!on; }
    append(...kids) {
      for (const k of kids) {
        const n = typeof k === 'string' ? text(k) : k;
        n.parentNode?.kids && (n.parentNode.kids = n.parentNode.kids.filter((x) => x !== n));
        n.parentNode = this;
        this.kids.push(n);
      }
    }
    get childNodes() { return this.kids; }
    insertBefore(n, ref) {
      n.remove?.();
      const i = ref ? this.kids.indexOf(ref) : -1;
      n.parentNode = this;
      if (i < 0) this.kids.push(n); else this.kids.splice(i, 0, n);
      return n;
    }
    replaceChildren(...kids) { for (const k of this.kids) k.parentNode = null; this.kids = []; this.append(...kids); }
    remove() { if (this.parentNode) { this.parentNode.kids = this.parentNode.kids.filter((k) => k !== this); this.parentNode = null; } }
    set textContent(s) { this.replaceChildren(); if (s !== '') this.append(text(s)); }
    get textContent() { return this.isText ? this.data : this.kids.map((k) => k.textContent).join(''); }
    addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
    removeEventListener(t, f) { this.listeners[t] = (this.listeners[t] || []).filter((x) => x !== f); }
    fire(t, e = {}) { for (const f of this.listeners[t] || []) f({ target: this, stopPropagation() {}, preventDefault() {}, ...e }); }
    click() { this.fire('click'); }
    focus() { doc.activeElement = this; }
    setPointerCapture() {}
    all() { return this.kids.flatMap((k) => (k.isText ? [] : [k, ...k.all()])); }
    // A descendant list of simple selectors: `#id`, `.cls`, `tag`, `tag.cls`, `[attr]`, `[attr="v"]` and their mixes.
    querySelectorAll(sel) {
      const parts = sel.trim().split(/\s+/).map((p) => {
        if (p.startsWith('#')) return (n) => n.attrs.get('id') === p.slice(1);
        const m = /^([a-z0-9]*)(?:\.([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(p);
        if (!m) throw new Error(`fake DOM: selector ${sel}`);
        const [, t, c, a, v] = m;
        return (n) => (!t || n.tag === t) && (!c || n.classes().includes(c)) && (!a || (n.attrs.has(a) && (v === undefined || n.attrs.get(a) === v)));
      });
      const last = parts.pop();
      return this.all().filter((n) => {
        if (!last(n)) return false;
        let i = parts.length - 1;
        for (let p = n.parentNode; p && p !== this.parentNode && i >= 0; p = p.parentNode) if (parts[i](p)) i--;
        return i < 0;
      });
    }
    querySelector(sel) { return this.querySelectorAll(sel)[0] ?? null; }
    // Visible to a person: no hidden or inert on the way up.
    shown() { for (let n = this; n; n = n.parentNode) if (n.attrs?.has('hidden')) return false; return true; }
    reachable() { for (let n = this; n; n = n.parentNode) if (n.attrs?.has('hidden') || n.attrs?.has('inert')) return false; return true; }
  }
  const text = (data) => Object.assign(new Node('#text'), { data });
  const doc = {
    defaultView: win,
    activeElement: null,
    createElement: (tag) => new Node(tag),
    createElementNS: (_, tag) => new Node(tag),
    createTextNode: text,
  };
  win.document = doc;
  const container = doc.createElement('main');
  return { doc, win, container };
}
