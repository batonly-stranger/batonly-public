// Web search (C63, #1464): Dee's words for the "Add web search" and "Web search" screens, the switch's lines C44
// shows, and the sentence a key box shows when the key could not be saved. The one place these words live; a
// screen uses them as they are. No word here is Batonly's own.
import { api, type WebSearchState } from "./api";
import { onWindows } from "./clock";

// The "Add web search" screen (Dee's picture 5, handover, seventh version; C63's acceptance).
export const ADD_INTRO = "With web search, a card can find pages by itself. Without it, a card can open only pages it already has the address of.";
export const ADD_TAVILY = "Batonly searches with Tavily, a search service. You sign up there and paste your key here.";
export const KEY_LABEL = "Tavily key";
export const KEY_HINT = "Paste your key. It starts with tvly-";
export const GET_KEY = "Get a free key from Tavily";
// One name for one thing (Dee): the screen's title, its button and the switch's link that opens it.
export const ADD_NAME = "Add web search";
export const ADD_TITLE = ADD_NAME;
export const ADD_BUTTON = ADD_NAME;
export const ADD_COST = "Tavily gives you 1,000 free searches a month and asks for no payment card. When they are used up, cards open pages only until the 1st of next month.";
export const ANSWER_TO_TAVILY = "Searches run under your own Tavily account. You answer to Tavily for what your friends' cards search for.";
export const ANSWER_TO_TAVILY_SHORT = "You answer to Tavily for what your friends' cards search for.";
export const TAVILY_RULES = "Tavily's rules";
// The back link of both screens (Dee): it returns to the sharing screen and changes nothing; a key typed but not
// added is dropped.
export const BACK = "Back";

// The key box's lines under the field (Dee, C63). The pasted key stays in the field.
export const NOT_A_KEY = "That doesn't look like a Tavily key. A Tavily key starts with tvly-.";
export const KEY_REFUSED = "Tavily doesn't accept this key. Copy it again from Tavily, all of it.";
export const NO_TAVILY = "Batonly couldn't reach Tavily to check the key. Check your connection and try again.";

// The "Web search" screen ("Change web search"; Dee, C63). One action: to change the key, remove web search and add
// it again.
export const CHANGE_TITLE = "Web search";
export const CHANGE_ON = "Web search is on. A card can find pages by itself, through your Tavily account.";
export const CHANGE_COST = "Tavily gives you 1,000 free searches a month. When they are used up, cards open pages only until the 1st of next month.";
export const REMOVE_BUTTON = "Remove web search";
export const REMOVE_NOTE = "Takes your Tavily key out of Batonly. Cards then open pages only. Your Tavily account stays as it is.";
// Under "Remove web search" when the key could not be taken out (Dee); the screen stays as it was.
export const REMOVE_FAILED = "Batonly couldn't take your Tavily key out, so web search is still on. Try again.";
// Under the key field when adding failed for a reason other than the four above (no connector, the connector not
// running, a code this window does not know; Dee). The key stays in the field.
export const ADD_FAILED = "Batonly couldn't add web search just now. Try again.";
export const CHANGE_KEY_REFUSED = "Tavily no longer accepts your key. Remove web search, then add it again with a new key.";

// The lookup switch's lines on the sharing screen (C44 shows them; Dee's redrawn picture 5).
export const SWITCH_NO_KEY = "Cards can open web pages · Public pages only. No web search yet.";
export const SWITCH_ON = "Cards can look things up online · Public pages only. Web search is on.";
export const ADD_LINK = ADD_NAME;
export const CHANGE_LINK = "Change web search";

const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

/** "1 January" for `2027-01-01`; null for anything else. */
export function dayAndMonth(date: string | null | undefined): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date ?? "");
  if (!m) return null;
  const month = MONTHS[Number(m[2]) - 1];
  const day = Number(m[3]);
  return month && day >= 1 && day <= 31 ? `${day} ${month}` : null;
}

/** The switch's second line while the month's searches are used up (C63): "Public pages only. Web search is used up
 * until 1 January.", with the real date. */
export function switchUsedUp(until: string): string {
  return `Public pages only. Web search is used up until ${until}.`;
}

/** The "Web search" screen's first line while the month's searches are used up (Dee, C63). */
export function changeUsedUp(until: string): string {
  return `Web search is used up until ${until}. Cards open pages only until then.`;
}

/** The key box's line when the key could not be saved (Dee, C63): a locked Mac keychain names the box's `button`;
 * Windows has one line for every cause of its own key store (provisional: not yet seen on a Windows computer); any
 * other failure the generic line. One place, for every key box that keeps its key in the system's key store. */
export function notSavedWords(
  failure: { osStore: boolean; locked: boolean },
  button: string,
  userAgent: string = typeof navigator === "undefined" ? "" : navigator.userAgent,
): string {
  const mac = /macintosh|mac os x/i.test(userAgent);
  if (mac && failure.osStore && failure.locked) {
    return `Batonly couldn't save the key because your keychain is locked. Unlock it, then press "${button}" again.`;
  }
  if (onWindows(userAgent) && failure.osStore) {
    return "Windows wouldn't let Batonly save the key. Restart your computer, then paste the key again.";
  }
  return "Batonly couldn't save the key on this computer. Try again.";
}

/** What the window knows of web search: never the key. */
export type { WebSearchState };

type Refusal = { code?: string; params?: Record<string, unknown> };

function refusalOf(e: unknown): Refusal {
  return typeof e === "object" && e !== null ? (e as Refusal) : {};
}

/** The line under the key field for a failed "Add web search", in Dee's words; null for a failure she has no words
 * for here (the connector not running, and the like: the sharing screen says those). */
export function addErrorText(e: unknown, userAgent?: string): string {
  const r = refusalOf(e);
  switch (r.code) {
    case "web_search_bad_key":
      return NOT_A_KEY;
    case "web_search_key_refused":
      return KEY_REFUSED;
    case "web_search_unreachable":
      return NO_TAVILY;
    case "web_search_not_kept":
      return notSavedWords({ osStore: r.params?.os_store === true, locked: r.params?.locked === true }, ADD_BUTTON, userAgent);
    default:
      return ADD_FAILED;
  }
}

/** Whether `key` has a Tavily key's start: checked before anything is sent, so the window can say so at once. */
export function looksLikeKey(key: string): boolean {
  return key.trim().startsWith("tvly-");
}

/** The `sharing` window's web search commands (`web_search.rs`). */
export const webSearchApi = {
  state: api.webSearchState,
  add: api.webSearchAdd,
  remove: api.webSearchRemove,
  openPage: api.webSearchOpenPage,
};
