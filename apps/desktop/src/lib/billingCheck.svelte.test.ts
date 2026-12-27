import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { BillingStatus } from "./types";

vi.mock("./api", () => ({ api: { billingStatus: vi.fn() } }));

import { api } from "./api";
import { BILLING_WAIT_MS, BillingCheck } from "./billingCheck.svelte";

const asked = vi.mocked(api.billingStatus);
const set: BillingStatus = { needed: true, state: "set", last4: "wxyz", problem: null, exposed_dir: null };
const notSet: BillingStatus = { needed: true, state: "not_set", last4: null, problem: null, exposed_dir: null };

/** A question whose answer the test gives when it likes. */
function pending() {
  let resolve: (s: BillingStatus) => void = () => {};
  let reject: (e: unknown) => void = () => {};
  asked.mockReturnValueOnce(new Promise<BillingStatus>((yes, no) => ((resolve = yes), (reject = no))));
  return { resolve, reject: (e: unknown) => reject(e) };
}
const flush = () => vi.advanceTimersByTimeAsync(0);

beforeEach(() => {
  vi.useFakeTimers();
  asked.mockReset();
});
afterEach(() => vi.useRealTimers());

describe("the check that paying for AI is set up", () => {
  it("holds only a task A pays for, and only until the answer is in", async () => {
    const check = new BillingCheck();
    // Before anything was asked, too.
    expect(check.holds(2)).toBe(true);
    expect(check.holds(1)).toBe(false);
    const q = pending();
    check.refresh();
    expect(check.state).toBe("pending");
    expect(check.checking(2)).toBe(true);
    expect(check.checking(1)).toBe(false);
    expect(check.holds(2)).toBe(true);
    q.resolve(set);
    await flush();
    expect(check.state).toBe("known");
    expect(check.checking(2)).toBe(false);
    expect(check.holds(2)).toBe(false);
    expect(check.unchecked(2)).toBe(false);
  });

  it("keeps holding when the setup is missing", async () => {
    const check = new BillingCheck();
    const q = pending();
    check.refresh();
    q.resolve(notSet);
    await flush();
    expect(check.checking(2)).toBe(false);
    expect(check.needsSetup(2)).toBe(true);
    expect(check.holds(2)).toBe(true);
    expect(check.holds(1)).toBe(false);
  });

  it("lets the send through with a note when no answer comes in time", async () => {
    const check = new BillingCheck();
    pending();
    check.refresh();
    await vi.advanceTimersByTimeAsync(BILLING_WAIT_MS - 1);
    expect(check.holds(2)).toBe(true);
    expect(check.unchecked(2)).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(check.state).toBe("unknown");
    expect(check.holds(2)).toBe(false);
    expect(check.unchecked(2)).toBe(true);
    expect(check.unchecked(1)).toBe(false);
  });

  it("takes an answer that comes after the wait was given up", async () => {
    const check = new BillingCheck();
    const q = pending();
    check.refresh();
    await vi.advanceTimersByTimeAsync(BILLING_WAIT_MS);
    expect(check.holds(2)).toBe(false);
    q.resolve(notSet);
    await flush();
    expect(check.state).toBe("known");
    expect(check.holds(2)).toBe(true);
    expect(check.unchecked(2)).toBe(false);
  });

  it("lets the send through at once when the question fails", async () => {
    const check = new BillingCheck();
    const q = pending();
    check.refresh();
    q.reject("backend_error");
    await flush();
    expect(check.state).toBe("unknown");
    expect(check.holds(2)).toBe(false);
    expect(check.unchecked(2)).toBe(true);
  });

  it("ignores the answer to an earlier question", async () => {
    const check = new BillingCheck();
    const first = pending();
    check.refresh();
    const second = pending();
    check.refresh();
    // The newer question is answered first; the older answer arrives after and is dropped.
    second.resolve(set);
    await flush();
    first.resolve(notSet);
    await flush();
    expect(check.status).toEqual(set);
    expect(check.holds(2)).toBe(false);

    // Also a failure, or the time running out, of an earlier question.
    const third = pending();
    check.refresh();
    const fourth = pending();
    check.refresh();
    third.reject("late");
    await vi.advanceTimersByTimeAsync(BILLING_WAIT_MS * 2);
    expect(check.state).toBe("known");
    fourth.resolve(notSet);
    await flush();
    expect(check.status).toEqual(notSet);
  });

  it("keeps the earlier answer while it asks again", async () => {
    const check = new BillingCheck();
    pending().resolve(notSet);
    check.refresh();
    await flush();
    // After the setup sheet closed: still held, not "checking", until the new answer.
    const again = pending();
    check.refresh();
    expect(check.checking(2)).toBe(false);
    expect(check.needsSetup(2)).toBe(true);
    await vi.advanceTimersByTimeAsync(BILLING_WAIT_MS * 2);
    expect(check.holds(2)).toBe(true);
    again.resolve(set);
    await flush();
    expect(check.holds(2)).toBe(false);
  });

  it("holds a Mode 3 task as a Mode 2 one: A pays for the AI in both", async () => {
    const check = new BillingCheck();
    expect(check.holds(3)).toBe(true);
    const q = pending();
    check.refresh();
    expect(check.checking(3)).toBe(true);
    q.resolve(notSet);
    await flush();
    expect(check.needsSetup(3)).toBe(true);
    expect(check.holds(3)).toBe(true);
  });

  it("holds nothing back again when asked again after the wait was given up", async () => {
    const check = new BillingCheck();
    pending();
    check.refresh();
    await vi.advanceTimersByTimeAsync(BILLING_WAIT_MS);
    expect(check.state).toBe("unknown");
    // Asked again (another mode was picked, the setup sheet closed): not "checking" once more.
    const again = pending();
    check.refresh();
    expect(check.state).toBe("unknown");
    expect(check.checking(2)).toBe(false);
    expect(check.holds(2)).toBe(false);
    expect(check.unchecked(2)).toBe(true);
    await vi.advanceTimersByTimeAsync(BILLING_WAIT_MS * 2);
    expect(check.state).toBe("unknown");
    // Only an answer changes it.
    again.resolve(notSet);
    await flush();
    expect(check.state).toBe("known");
    expect(check.holds(2)).toBe(true);
    // The same after a question that failed.
    const failed = new BillingCheck();
    pending().reject("backend_error");
    failed.refresh();
    await flush();
    pending();
    failed.refresh();
    expect(failed.state).toBe("unknown");
    expect(failed.holds(2)).toBe(false);
  });

  it("doesn't start the wait over when asked again while it runs", async () => {
    const check = new BillingCheck();
    pending();
    check.refresh();
    await vi.advanceTimersByTimeAsync(BILLING_WAIT_MS - 1);
    pending();
    check.refresh();
    expect(check.state).toBe("pending");
    // Ten seconds from the first question, not from the second.
    await vi.advanceTimersByTimeAsync(1);
    expect(check.state).toBe("unknown");
    expect(check.holds(2)).toBe(false);
  });

  it("drops an answer that arrives after it was stopped", async () => {
    const check = new BillingCheck();
    const q = pending();
    check.refresh();
    check.stop();
    q.resolve(set);
    await vi.advanceTimersByTimeAsync(BILLING_WAIT_MS * 2);
    expect(check.status).toBeNull();
    expect(check.state).toBe("pending");
  });
});
