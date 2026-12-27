/**
 * The subscription sign-in record (G21 #1223; Sam's choice B in C44). When the health check finds
 * `subscription_login_warning`, turning sharing on shows the subscription warning first (`subscriptionWarning.ts`,
 * Dee's words). Pressing "Continue" is the owner's answer, saved here as before (its providers), so the
 * warning shows again only for a new provider. It never blocks: there is always "Use an API key instead", and a record
 * that can't be saved does not stop the turn-on.
 */
import type { OwnDevicesRecord } from "./api";
import type { CheckLine } from "./shareSetup";

export const SUBSCRIPTION_CODE = "subscription_login_warning";

const PROVIDER_CODE = /^[a-z0-9_]{1,40}$/;

/** The providers the check named for a subscription sign-in, sorted, no repeats; `[]` when it named none. */
export function subscriptionProviders(lines: CheckLine[] | null): string[] {
  if (!lines) return [];
  const found = new Set<string>();
  for (const l of lines) {
    if (l.code !== SUBSCRIPTION_CODE) continue;
    const p = l.params?.provider;
    found.add(typeof p === "string" && PROVIDER_CODE.test(p) ? p : "unknown");
  }
  return [...found].sort();
}

/** Whether the check has a subscription sign-in at all (it is never set in Mode 2, where the model is the loopback proxy). */
export const hasSubscriptionLogin = (lines: CheckLine[] | null): boolean => subscriptionProviders(lines).length > 0;

/** A changed or an added provider asks again; the same ones do not. */
export function needsConfirmation(lines: CheckLine[] | null, record: OwnDevicesRecord | null): boolean {
  const now = subscriptionProviders(lines);
  if (now.length === 0) return false;
  return !record || !now.every((p) => record.providers.includes(p));
}

export const OWN_CONTINUE = "Continue";
export const OWN_USE_KEY = "Use an API key instead";
export const OWN_KEY_NOTE = "Add an API key for that model in your agent's settings, then run the check again.";
/** The same advice on "Turn sharing on", which has no check button. */
export const OWN_USE_KEY_BACK = "Add an API key for that model in your agent's settings, then press “Turn sharing on” again.";
export const OWN_NOT_SAVED = "Batonly couldn't save your confirmation. You can continue, and Batonly will ask again next time.";
