// The kind of device the page sends with its join (`invite.request` `kind`; invite.md § The kind of device; C67,
// #1468). Dee, 15 Dec: only a kind the page is SURE of: iPhone, iPad, Android phone, Android tablet, Mac, Windows
// computer, Linux computer or Chromebook. When it can tell a phone from a tablet no better than by guessing, or knows
// nothing, it sends `other`, which the owner reads as "A web browser" (C46).
//
// What counts as sure, signal by signal:
// - `(iPhone;` / `(iPad;` in the user agent: what iOS and iPadOS browsers say in their mobile mode. A desktop-mode Safari
//   says `Macintosh` instead, on an iPad AND on an iPhone, so `Macintosh` with a touch screen is `other` (no guess by
//   screen size).
// - `Macintosh` with no touch at all (`maxTouchPoints` 0): a Mac (no Mac has a touch screen).
// - `CrOS`: a Chromebook. `Windows NT`: a Windows computer.
// - Android: a phone or a tablet only where two signals agree: the user agent's `Mobile` token (Chrome's phone mark)
//   and the browser's own client hint (`navigator.userAgentData.mobile`). A browser without client hints (Firefox,
//   older ones), or one where they disagree (a desktop-mode request), is `other`.
// - Linux (not Android, not CrOS) with no touch at all: a Linux computer. A desktop-mode Android browser says
//   `X11; Linux`, and a phone has a touch screen, so Linux with touch is `other`.
// Anything else: `other`. The kind is a hint the owner reads, never checked and never a name (invite.md).

export const KINDS = Object.freeze(['iphone', 'ipad', 'android_phone', 'android_tablet', 'mac', 'windows', 'linux', 'chromebook', 'other']);

/**
 * @param {{userAgent?: string, maxTouchPoints?: number, userAgentData?: {mobile?: boolean, platform?: string}|null}} [nav]
 *   the page's `navigator` (or what a test gives)
 * @returns {string} one of KINDS
 */
export function deviceKind(nav = globalThis.navigator ?? {}) {
  const ua = typeof nav.userAgent === 'string' ? nav.userAgent : '';
  const touch = Number.isFinite(nav.maxTouchPoints) ? nav.maxTouchPoints : null;
  const hints = nav.userAgentData && typeof nav.userAgentData === 'object' ? nav.userAgentData : null;
  const hintPlatform = typeof hints?.platform === 'string' ? hints.platform : null;

  // The device's own name opens the platform part, `(iPhone;` or `(iPad;`: an iPod touch also says `iPhone OS`.
  if (/\(iPhone;/.test(ua)) return 'iphone';
  if (/\(iPad;/.test(ua)) return 'ipad';
  const android = /\bAndroid\b/.test(ua) || hintPlatform === 'Android';
  if (android) {
    if (typeof hints?.mobile !== 'boolean' || !/\bAndroid\b/.test(ua)) return 'other';
    const uaMobile = /\bMobile\b/.test(ua);
    if (hints.mobile && uaMobile) return 'android_phone';
    if (!hints.mobile && !uaMobile) return 'android_tablet';
    return 'other';
  }
  if (/\bCrOS\b/.test(ua) || hintPlatform === 'Chrome OS') return 'chromebook';
  if (/\bWindows NT\b/.test(ua)) return 'windows';
  if (/\bMacintosh\b/.test(ua)) return touch === 0 ? 'mac' : 'other';
  if (/\bLinux\b/.test(ua)) return touch === 0 ? 'linux' : 'other';
  return 'other';
}
