// The page asks the browser to keep its data (C32, #1433; N8), once the friend is in. Where the browser supports
// it, data kept this way is not cleared to make room. A refusal, or a browser without it, changes nothing else.
// It does not stop Safari's clearing after 7 days without a visit (N9): nothing the page can do does.
//
// Not on Firefox: there `persist()` puts a question to the person ("store data in persistent storage?") and waits
// for the answer. That would be a choice for the friend, and the rule is no choice without a need (Sam, 13 Dec).
// Chrome, Edge and Safari decide by themselves, without asking anyone. Firefox clears a site's data only when the
// disk runs short.

/** Whether this browser puts persist() to the person (Firefox on a computer or on Android; not Firefox on iOS). */
export function browserAsks(userAgent = globalThis.navigator?.userAgent ?? '') {
  return /\bFirefox\//.test(userAgent);
}

/** Resolves to true when the browser keeps the data, false otherwise. Never throws. */
export async function askToKeep(storage = globalThis.navigator?.storage, { asks = browserAsks() } = {}) {
  try {
    if (!storage || typeof storage.persist !== 'function') return false;
    if (typeof storage.persisted === 'function' && (await storage.persisted())) return true;
    if (asks) return false;
    return (await storage.persist()) === true;
  } catch {
    return false;
  }
}
