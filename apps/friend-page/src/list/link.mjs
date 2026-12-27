// The invite link as the page receives it (C33, #1434; design note part one, N1, N4, N7, N9, N14; invite.md § The
// invite link, § Steps 2). `https://batonly.ai/pair#<payload>` arrives here as `https://pair.batonly.ai/#<payload>`
// (N7's redirect keeps the fragment). The payload is base64url JSON and carries the link's secret, so:
// - it is read only from the fragment, which no server ever sees, and never logged or shown;
// - it is taken out of the address bar and the history entry once the page has stored it (`scrubAddress`);
// - nothing is sent for it before the page is visible and not prerendered (`whenShown`), so a link preview that
//   renders the page without showing it joins nothing (N14).

import { relayUrlFor } from '../relay/allowed.mjs';
import { LINK_MAX_LIFETIME_MS } from './settings.mjs';

export class LinkError extends Error {
  constructor(code, detail) {
    super(`${code}: ${detail}`);
    this.name = 'LinkError';
    this.code = code;
  }
}

const B64U = /^[A-Za-z0-9_-]+$/;
// common.schema.json: `key32` and `device_id` (32 bytes, base64url without padding), `timestamp`.
const KEY32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const TIMESTAMP = /^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{3})?Z$/;
const PAYLOAD_MAX = 2048; // about 450 characters in practice (pairing.md); far more is not a link

function decodeB64u(text) {
  if (!B64U.test(text) || text.length % 4 === 1) throw new LinkError('link.malformed', 'not base64url');
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4);
  let bin;
  try {
    bin = atob(b64);
  } catch {
    throw new LinkError('link.malformed', 'not base64url');
  }
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new LinkError('link.malformed', 'not UTF-8');
  }
}

/**
 * Read an invite link's payload from a location's fragment (`#<payload>`). Null when there is no fragment. Checks the
 * members the page uses (pairing-payload.schema.json): a link of another handshake version is `link.unsupported`
 * (the page offers no six-word pairing), anything else that does not fit is `link.malformed`. Runs no clock and no
 * relay check: `checkLink` does.
 * @param {string} hash `location.hash`, with or without its `#`
 * @returns {null | {v: 3, relay: string, device_id: string, enc_pk: string, secret: string, expires_at: string,
 *   expiresMs: number, name: string|null, wire_name: string|null}}
 */
export function readLink(hash) {
  const text = String(hash ?? '').replace(/^#/, '');
  if (text === '') return null;
  if (text.length > PAYLOAD_MAX) throw new LinkError('link.malformed', 'too long');
  let p;
  try {
    p = JSON.parse(decodeB64u(text));
  } catch (e) {
    if (e instanceof LinkError) throw e;
    throw new LinkError('link.malformed', 'not JSON');
  }
  if (!p || typeof p !== 'object' || Array.isArray(p)) throw new LinkError('link.malformed', 'not an object');
  // `v` first, before anything else is read (pairing.md § Handshake versions).
  if (p.v !== 3) throw new LinkError('link.unsupported', 'not an invite link');
  if (p.type !== 'batonly-pair') throw new LinkError('link.malformed', 'type');
  if (!Array.isArray(p.versions) || !p.versions.includes(1)) throw new LinkError('link.malformed', 'versions');
  if (typeof p.relay !== 'string' || p.relay.length > 256) throw new LinkError('link.malformed', 'relay');
  if (typeof p.device_id !== 'string' || !KEY32.test(p.device_id)) throw new LinkError('link.malformed', 'device_id');
  if (typeof p.enc_pk !== 'string' || !KEY32.test(p.enc_pk)) throw new LinkError('link.malformed', 'enc_pk');
  if (typeof p.secret !== 'string' || !KEY32.test(p.secret)) throw new LinkError('link.malformed', 'secret');
  if (typeof p.expires_at !== 'string' || !TIMESTAMP.test(p.expires_at)) throw new LinkError('link.malformed', 'expires_at');
  const expiresMs = Date.parse(p.expires_at);
  if (!Number.isFinite(expiresMs)) throw new LinkError('link.malformed', 'expires_at');
  let name = null;
  if (p.name !== undefined) {
    // Characters (code points), as the schema's maxLength and the owner's `name_ok` count them, not UTF-16 units.
    const chars = typeof p.name === 'string' ? Array.from(p.name).length : 0;
    if (chars < 1 || chars > 64) throw new LinkError('link.malformed', 'name');
    name = p.name.trim() || null;
  }
  // Only the members the page uses are kept: nothing else of the payload is stored. `name` is for showing;
  // `wire_name` is the link's own, byte for byte, which handshake 3's transcript binds (invite.md § Notation; C67).
  const wire_name = typeof p.name === 'string' ? p.name : null;
  return { v: 3, relay: p.relay, device_id: p.device_id, enc_pk: p.enc_pk, secret: p.secret, expires_at: p.expires_at, expiresMs, name, wire_name };
}

/**
 * What the page may do with a link it read, by its own clock and its own relay (invite.md § Steps 2, N7, N12):
 * `{ok: true, relayUrl}`, or `{ok: false, code}` with `invite.link_expired` (nothing is sent) or `invite.app_only`
 * (the link names another relay: only the app can use it; nothing is dialled).
 * @param {{expiresMs: number, relay: string}} link
 * @param {{pageRelay: string, now: number}} where
 */
export function checkLink(link, { pageRelay, now }) {
  if (!(now < link.expiresMs)) return { ok: false, code: 'invite.link_expired' };
  let relayUrl;
  try {
    relayUrl = relayUrlFor(link.relay, pageRelay);
  } catch (e) {
    if (e?.code === 'relay.not_for_page') return { ok: false, code: 'invite.app_only' };
    throw e;
  }
  // A link that claims to live far longer than any link can is not one the owner's computer made.
  if (link.expiresMs - now > LINK_MAX_LIFETIME_MS) return { ok: false, code: 'link.malformed' };
  return { ok: true, relayUrl };
}

/**
 * Take the fragment out of the address bar and out of the current history entry (N14; `history.replaceState`, which
 * changes no other entry and loads nothing). The path and query stay; the page's own state object stays.
 * @param {{location: Location, history: History}} win
 */
export function scrubAddress(win) {
  const { location, history } = win;
  if (!location.hash && !String(location.href).includes('#')) return;
  history.replaceState(history.state, '', `${location.pathname}${location.search}`);
}

/**
 * Resolve once the page is shown to a person: visible, and not being prerendered (N14). A link preview or a scanner
 * that loads the page without showing it never gets past this. Resolves at once when both already hold.
 * @param {Document} doc
 * @param {AbortSignal} [signal] stops waiting (the promise then never resolves)
 */
export function whenShown(doc, signal) {
  const shown = () => doc.visibilityState === 'visible' && doc.prerendering !== true;
  if (shown()) return Promise.resolve();
  return new Promise((resolve) => {
    const check = () => {
      if (!shown()) return;
      doc.removeEventListener('visibilitychange', check);
      doc.removeEventListener('prerenderingchange', check);
      resolve();
    };
    doc.addEventListener('visibilitychange', check);
    doc.addEventListener('prerenderingchange', check);
    signal?.addEventListener('abort', () => {
      doc.removeEventListener('visibilitychange', check);
      doc.removeEventListener('prerenderingchange', check);
    }, { once: true });
  });
}
