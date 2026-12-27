// The words of C41 (#1442: phones and computers, screen readers, supported browsers). One place, so Dee's words are
// changed here and nowhere else. Nothing is invented: a text Dee has not given is an empty OPEN_ constant, the page
// shows nothing for it, and test/open-words.test.mjs fails while any is listed.
//
// What a screen reader says needs no words of its own: it is made of the words already on screen
// (hands/announce.mjs).

/** OPEN: nothing. Dee gave the too-old sentence on 15 Dec (through Bob). */
export const OPEN_WORDS = Object.freeze([]);

/**
 * What a browser too old for the page gets in place of the page (#1442: "A browser that is too old gets one sentence,
 * not a broken page"). Dee, 15 Dec: two short sentences on purpose, plain black on white, the size of ordinary reading
 * text, nothing else on the page, no name. It is written into index.html too, as plain text, so the oldest browsers
 * show it with no script at all; test/too-old.test.mjs keeps the two the same. It rests on one fact: a visit that ends
 * here does not use up the link (the page joins nothing; a link is spent only by a card passed, invite.md), so the
 * same link still works in a newer browser.
 */
export const TOO_OLD = "This browser is too old to open your friend's agent. Update it, or open the same link in a newer browser or on another device.";

/**
 * In its place when the browser is new enough but a safety setting has switched off something the page needs (Dee,
 * 15 Dec, her case (a)): an iPhone in Lockdown Mode switches WebAssembly off. The page tells the two apart:
 * browser-check.mjs `tooOldKind`. It never tells the person to turn the setting off.
 */
export const SAFETY_SETTING = "This browser can't open your friend's agent, because a safety setting on this device switches off something the page needs. Open the same link on another device.";
