// Every fixed value of the friend's page's relay connection (C31, #1432), in
// one place. The relay's side of each is in docs/protocol/relay.md; the app's
// own values are named where they come from.

/** The WebSocket path and subprotocol (relay.md § Connection). */
export const WS_PATH = "/v1/ws";
export const SUBPROTOCOL = "batonly.relay.v1";

/** Relay protocol versions this page speaks. */
export const VERSIONS = Object.freeze([1]);

/** `auth.client`: the same constant from every device, no role, no version (RL-02). */
export const CLIENT_NAME = "batonly";

/** The context string of the `auth` signature (relay.md § Device auth). */
export const AUTH_CONTEXT = "batonly-relay-auth-v1";

/** Envelopes the relay may have delivered and not yet had acked (`auth.window`, the default). */
export const WINDOW = 32;

/** Deliveries past the window kept before the connection counts as broken (the app's DELIVERY_SLACK). */
export const DELIVERY_SLACK = 8;

/** Until `hello` gives `max_frame`: the protocol's frame limit, bytes. */
export const DEFAULT_MAX_FRAME = 393_216;

/** The smallest `max_frame` any relay may advertise (relay.md § Limits). */
export const MIN_MAX_FRAME = 16_384;

/** Reconnect waits (the desktop app's values, crates/batonly-client/src/relay_backend.rs). */
export const BACKOFF_MIN_MS = 500;
export const BACKOFF_MAX_MS = 30_000;
/** A connection that stayed up this long starts the waits over (#245). */
export const STABLE_FOR_MS = 30_000;

/** The longest `retry_after_ms` taken from the relay (the app's MAX_RETRY_AFTER). */
export const MAX_RETRY_AFTER_MS = 3_600_000;

/** From `new WebSocket` until `auth` is signed and sent (the relay's `hello`, then the signature). The relay gives `auth` 10 s after `hello`. */
export const HELLO_WAIT_MS = 15_000;

/** A request with no answer for this long means the connection is dead: it is closed and made again. */
export const REQUEST_WAIT_MS = 45_000;

/** The least time between two tries started by the tab being shown or the network coming back, not by the waits. */
export const WAKE_GAP_MS = 2_000;

/**
 * A tab shown again after it was hidden this long first checks that its
 * connection still answers (an empty `ack`), since a phone may have
 * suspended it without the close reaching the page (N12).
 */
export const HIDDEN_CHECK_AFTER_MS = 30_000;

/** How long that check may take. */
export const CHECK_WAIT_MS = 10_000;

/** |relay clock − page clock| past which the relay refuses `auth` (relay.md § Device auth). */
export const CLOCK_SKEW_MS = 300_000;

/** The Web Lock held by the one tab of the page that keeps the relay connection. */
export const RELAY_LOCK = "batonly-friend-relay";

/** The longest `id` or `to` taken from a receipt, in UTF-16 units (the app's RECEIPT_ID_MAX counts bytes; both IDs are ASCII). */
export const RECEIPT_ID_MAX = 128;
