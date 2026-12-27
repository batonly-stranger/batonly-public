// The times on a "Your cards" row (C39, #1440; Dee, 15 Dec). Pure: the clock and the browser's 12- or 24-hour form
// come in as arguments.
//
// "since", for a card with the owner or the owner's agent: today "since 14:20"; the day before "since yesterday,
// 14:20"; older "since 12 Dec" (the day and the short month, no year, no clock).
// "ago", for a card that is back: under a minute "just now"; "1 minute ago", "12 minutes ago"; "1 hour ago",
// "3 hours ago"; from the day before "yesterday"; then "2 days ago" up to "30 days ago". Whole numbers, rounded down.
// "yesterday" and the days go by the calendar day, not by 24 hours. The clock is in the form the friend's browser is
// set to.

const MONTHS = Object.freeze(['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']);
const MINUTE = 60 * 1000;
const HOUR = 60 * MINUTE;

/** Whole calendar days from `a` to `b` in the browser's own time zone (0: the same day). */
function calendarDays(a, b) {
  const day = (d) => Date.UTC(d.getFullYear(), d.getMonth(), d.getDate());
  return Math.round((day(b) - day(a)) / (24 * HOUR));
}

/** Whether the browser is set to a 24-hour clock (its own locale's form, Intl). */
export function browserUses24h() {
  try {
    const hc = new Intl.DateTimeFormat(undefined, { hour: 'numeric' }).resolvedOptions().hourCycle;
    return hc === 'h23' || hc === 'h24';
  } catch {
    return true;
  }
}

/** The clock, "14:20" or "2:20 PM", in the browser's time zone. */
export function clockText(d, h24) {
  const m = String(d.getMinutes()).padStart(2, '0');
  if (h24) return `${String(d.getHours()).padStart(2, '0')}:${m}`;
  const h = d.getHours() % 12 === 0 ? 12 : d.getHours() % 12;
  return `${h}:${m} ${d.getHours() < 12 ? 'AM' : 'PM'}`;
}

/**
 * @param {string|null} at   RFC 3339
 * @param {number} nowMs
 * @param {{h24?: boolean}} [o]
 * @returns {string|null} null when the time is unknown
 */
export function sinceText(at, nowMs, { h24 = browserUses24h() } = {}) {
  const t = Date.parse(at ?? '');
  if (!Number.isFinite(t)) return null;
  const when = new Date(Math.min(t, nowMs)); // a time ahead of this clock reads as now
  const days = calendarDays(when, new Date(nowMs));
  if (days <= 0) return `since ${clockText(when, h24)}`;
  if (days === 1) return `since yesterday, ${clockText(when, h24)}`;
  return `since ${when.getDate()} ${MONTHS[when.getMonth()]}`;
}

/**
 * @param {string|null} at   RFC 3339
 * @param {number} nowMs
 * @returns {string|null} null when the time is unknown
 */
export function agoText(at, nowMs) {
  const t = Date.parse(at ?? '');
  if (!Number.isFinite(t)) return null;
  const ms = Math.max(0, nowMs - t);
  if (ms < MINUTE) return 'just now';
  if (ms < HOUR) {
    const n = Math.floor(ms / MINUTE);
    return n === 1 ? '1 minute ago' : `${n} minutes ago`;
  }
  const days = calendarDays(new Date(t), new Date(nowMs));
  if (days <= 0) {
    const n = Math.floor(ms / HOUR);
    return n === 1 ? '1 hour ago' : `${n} hours ago`;
  }
  if (days === 1) return 'yesterday';
  return `${days} days ago`;
}
