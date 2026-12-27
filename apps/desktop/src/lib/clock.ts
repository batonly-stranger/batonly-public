// The "this computer's clock is wrong" banner (U-22): the words from the copy
// catalogue (`clock_off`), shown while the relay status says so. The status is
// the back end's word and re-read on every `status-updated`; it is not a thing
// the user dismisses, because it goes away when the clock is set right and
// sending is paused until then.

export interface ClockBanner {
  title: string;
  body: string;
}

// A second copy of the copy catalogue's `clock_off` (batonly-ux design/copy/copy.js); clock.test.ts pins
// the exact text so a change on either side is made on purpose.
const TITLE = "This computer's clock is wrong";
const BODY = 'Nothing can be sent until the time is right. Turn on "Set time automatically" in your computer\'s date and time settings.';
const BODY_WINDOWS = 'Nothing can be sent until the time is right. Turn on "Set time automatically" in Settings, Time & language.';

/**
 * The banner for a relay status, or null. Only an explicit `true` shows it:
 * an absent status (an older back end, a failed read) or any other value shows
 * nothing, so a wrong guess never tells the user their clock is off.
 */
export function clockBanner(status: { clock_off?: unknown } | null | undefined, windows: boolean): ClockBanner | null {
  if (status?.clock_off !== true) return null;
  return { title: TITLE, body: windows ? BODY_WINDOWS : BODY };
}

/** Whether this window runs on Windows (picks the settings path in the words). */
export function onWindows(userAgent: string = typeof navigator === "undefined" ? "" : navigator.userAgent): boolean {
  return /windows/i.test(userAgent);
}
