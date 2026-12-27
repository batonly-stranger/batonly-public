// C16 part 4 (#1417): the owner's notices about friends' cards, from the connector's status warnings. Each is Dee's
// words with one action; each goes when its cause does (the connector stops reporting it).
//
// - `friends_key_failed {cause}`: OpenRouter refused the owner's key on a friend's card. The cause is the one OpenRouter
//   names (`no_credit`, `limit`) or the refusal itself (`revoked`); a refusal that names none is `unnamed`, with the
//   one shared notice (Bob, 13 Dec). It goes with the next model call OpenRouter answers on the owner's key for any friend's card, or a key save.
// - `friends_route_unset`: Batonly couldn't check what AI models cost, so no route is set. "Check again".

/** The OpenRouter pages a notice may open; Rust holds the addresses (`friends_notice.rs`, `PAGES`). */
export type FriendsPage = "credits" | "keys" | "openrouter";

export type FriendsAction = { kind: "page"; page: FriendsPage } | { kind: "change_key" } | { kind: "check_again" };

export interface FriendsNotice {
  /** The warning it is for, with the cause: `friends_key_failed:no_credit`, `friends_route_unset`. */
  id: string;
  text: string;
  button: string;
  action: FriendsAction;
}

/** The warnings' codes (connector `daemon/friends_check.rs`). */
export const FRIENDS_KEY_FAILED = "friends_key_failed";
export const FRIENDS_ROUTE_UNSET = "friends_route_unset";

/** The causes of `friends_key_failed`, each with Dee's notice (#1417). */
const KEY_NOTICES: Record<string, Omit<FriendsNotice, "id">> = {
  no_credit: {
    text: "You have no OpenRouter credit. Friends' cards come back not done until you add some.",
    button: "Add credit",
    action: { kind: "page", page: "credits" },
  },
  limit: {
    text: "The spending limit on your OpenRouter key is reached. Friends' cards come back not done until you raise it.",
    button: "Raise the limit",
    action: { kind: "page", page: "keys" },
  },
  revoked: {
    text: "OpenRouter no longer accepts your key. Friends' cards come back not done until you add a new one.",
    button: "Add a new key",
    action: { kind: "change_key" },
  },
  unnamed: {
    text: "Your OpenRouter key can't spend any more. Friends' cards come back not done until you add credit or raise the key's limit.",
    button: "Open OpenRouter",
    action: { kind: "page", page: "openrouter" },
  },
};

/** Dee's price-list notice (#1417; Dee, 14 Dec). */
export const ROUTE_UNSET_NOTICE: Omit<FriendsNotice, "id"> = {
  text: "Batonly couldn't check what AI models cost, so friends' cards come back not done until it can.",
  button: "Check again",
  action: { kind: "check_again" },
};

/** The causes the connector names, in its order (`FriendsKeyCause::code`). */
export const KEY_CAUSES = ["revoked", "limit", "no_credit", "unnamed"] as const;

/**
 * The notices for a connector status (`status.get`, or `connector-status-updated`'s payload): one per warning of ours,
 * in the connector's order (the price list, then the key). Anything else, or a cause not on the list, shows nothing.
 */
export function friendsNotices(status: unknown): FriendsNotice[] {
  const warnings = (status as { warnings?: unknown } | null | undefined)?.warnings;
  if (!Array.isArray(warnings)) return [];
  const out: FriendsNotice[] = [];
  for (const w of warnings) {
    const code = (w as { code?: unknown } | null)?.code;
    if (code === FRIENDS_ROUTE_UNSET) {
      out.push({ id: FRIENDS_ROUTE_UNSET, ...ROUTE_UNSET_NOTICE });
    } else if (code === FRIENDS_KEY_FAILED) {
      const cause = (w as { params?: { cause?: unknown } }).params?.cause;
      const notice = typeof cause === "string" && Object.hasOwn(KEY_NOTICES, cause) ? KEY_NOTICES[cause] : undefined;
      if (notice) out.push({ id: `${FRIENDS_KEY_FAILED}:${cause}`, ...notice });
    }
  }
  return out;
}
