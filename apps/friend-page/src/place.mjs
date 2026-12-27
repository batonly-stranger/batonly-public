// Where the friend's page runs (C53, #1454): in a browser (`page`, the default) or inside the Batonly app (`app`),
// where "Use a friend's agent" mounts the same list and card table. The app forms are Dee's (16 Dec): a sentence that
// names this page or this browser names this window or this computer instead. Nothing else changes, and the page
// itself never calls `setPlace`.

let place = 'page';
let sixWordPair = false;

/**
 * @param {'page'|'app'} where
 * @param {{sixWordPair?: boolean}} [o] in the app: the pair with this owner was made with the six words, so a six-word
 *   check lifts a pause (Dee's pause sentence for it)
 */
export function setPlace(where, { sixWordPair: six = false } = {}) {
  place = where === 'app' ? 'app' : 'page';
  sixWordPair = place === 'app' && six === true;
}

/** Whether the page runs inside the app. */
export const inApp = () => place === 'app';

/** In the app, whether a six-word check lifts a pause with this owner. */
export const pausedBySixWords = () => sixWordPair;
