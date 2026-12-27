// Which relay the page may connect to (design note N12, N7): only the one the
// page was built for. The build's relay (C29's deploy/targets.mjs, given to
// the page as its target) is the hosted relay; a link that names any other
// relay is refused here, before anything is dialled, and the page says the
// link works only in the app (C33's words). The content policy's
// `connect-src` names the same relay, so the browser refuses others too.
//
// The address dialled is always made from the page's own relay, never from
// the link.

import { WS_PATH } from "./settings.mjs";
import { RelayError } from "./errors.mjs";

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * Parse a relay address: `wss://host[:port]` with no path or `/v1/ws`, and no
 * user, query or fragment. `ws://` only to a loopback host (tests, as the
 * relay itself allows). Throws RelayError `relay.bad_url`.
 * @param {string} text
 * @returns {URL}
 */
export function parseRelay(text) {
  let u;
  try {
    u = new URL(String(text));
  } catch {
    throw new RelayError("relay.bad_url", "not an address");
  }
  const secure = u.protocol === "wss:";
  const loopbackPlain = u.protocol === "ws:" && LOOPBACK.has(u.hostname);
  if (!secure && !loopbackPlain) throw new RelayError("relay.bad_url", "not a secure WebSocket address");
  if (u.username || u.password || u.search || u.hash || String(text).includes("#") || String(text).includes("?")) {
    throw new RelayError("relay.bad_url", "a user, query or fragment");
  }
  if (u.pathname !== "/" && u.pathname !== WS_PATH) throw new RelayError("relay.bad_url", "another path");
  return u;
}

/**
 * The address to dial for a link's relay, when that relay is the page's own;
 * otherwise throws RelayError `relay.not_for_page` (the link is for another
 * relay: only the app can use it). Scheme, host and port must match exactly.
 * @param {string} linkRelay the `relay` of the link's payload
 * @param {string} pageRelay the relay this build of the page is for
 * @returns {string} `<scheme>://<host[:port]>/v1/ws`, from the page's relay
 */
export function relayUrlFor(linkRelay, pageRelay) {
  const page = parseRelay(pageRelay);
  let link;
  try {
    link = parseRelay(linkRelay);
  } catch {
    throw new RelayError("relay.not_for_page", "the link names an address the page does not use");
  }
  if (link.protocol !== page.protocol || link.host !== page.host) {
    throw new RelayError("relay.not_for_page", "the link is for another relay");
  }
  return wsUrl(page);
}

/** @param {URL} u */
export function wsUrl(u) {
  return `${u.protocol}//${u.host}${WS_PATH}`;
}

/**
 * The `relay_id` the page signs in `auth`: the host it dialled, lowercase,
 * without the port (IPv6 without brackets), as the app's `host_of`. Never
 * the one the relay names in `hello` (relay.md § Device auth, step 3).
 * @param {string} url
 */
export function relayIdOf(url) {
  const h = new URL(url).hostname.toLowerCase();
  return h.startsWith("[") && h.endsWith("]") ? h.slice(1, -1) : h;
}
