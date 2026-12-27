// A very small stand-in for the browser's DOM, enough to run piece-view.mjs under plain Node (the page has no
// DOM test tool yet). It makes no HTML: there is no innerHTML here, so a view that tried to use it would fail.
export function createFakeDocument() {
  const events = { created: [], revoked: [], downloads: [], focus: null, timers: [] };
  class Node {
    constructor(tag) { this.tag = tag; this.attrs = {}; this.kids = []; this.handlers = {}; this.parent = null; this.value = ''; this.hidden = false; }
    get isText() { return this.tag === '#text'; }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return this.attrs[k] ?? null; }
    get className() { return this.attrs.class ?? ''; }
    append(...kids) { for (const k of kids) { const n = typeof k === 'string' ? makeText(k) : k; n.parent = this; this.kids.push(n); } }
    replaceChildren(...kids) { this.kids = []; this.append(...kids); }
    remove() { if (this.parent) this.parent.kids = this.parent.kids.filter((k) => k !== this); }
    set textContent(s) { this.kids = []; if (s !== '') this.append(makeText(s)); }
    get textContent() { return this.isText ? this.data : this.kids.map((k) => k.textContent).join(''); }
    addEventListener(t, fn) { (this.handlers[t] ??= []).push(fn); }
    click() { if (this.tag === 'a' && this.attrs.download) events.downloads.push({ href: this.attrs.href, name: this.attrs.download }); (this.handlers.click ?? []).forEach((f) => f({ target: this })); }
    focus() { events.focus = this; }
    get ownerDocument() { return doc; }
    all() { return this.kids.flatMap((k) => [k, ...k.all()]); }
    querySelector(sel) { return this.querySelectorAll(sel)[0] ?? null; }
    querySelectorAll(sel) {
      const parts = sel.split(/\s+/);
      const cls = (n, c) => n.className.split(/\s+/).includes(c);
      const last = parts.at(-1);
      const [t, c] = last.startsWith('.') ? [null, last.slice(1)] : last.split('.');
      return this.all().filter((n) => !n.isText && (!t || n.tag === t) && (!c || cls(n, c)));
    }
  }
  const makeText = (data) => Object.assign(new Node('#text'), { data });
  const doc = {
    body: new Node('body'),
    createElement: (tag) => new Node(tag),
    createTextNode: makeText,
    defaultView: {
      Blob: class { constructor(parts, opts) { this.parts = parts; this.type = opts?.type; } },
      URL: { createObjectURL: (b) => { events.created.push(b); return `blob:fake/${events.created.length}`; }, revokeObjectURL: (u) => events.revoked.push(u) },
      setTimeout: (fn) => { events.timers.push(fn); return events.timers.length; },
    },
  };
  return { doc, events, container: doc.createElement('div') };
}
