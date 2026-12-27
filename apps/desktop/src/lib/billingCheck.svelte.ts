// Whether paying for AI is set up (Settings → AI billing), asked of the Rust
// side before a task A pays for is sent. Shared by the Send dialog and the
// task view; tested in billingCheck.svelte.test.ts.

import { api } from "./api";
import { needsBillingSetup, paysForAi } from "./billing";
import type { BillingStatus } from "./types";

/** How long a send A pays for waits for the first answer before it is let through. */
export const BILLING_WAIT_MS = 10_000;

export class BillingCheck {
  /** The newest answer, if any. */
  status = $state<BillingStatus | null>(null);
  /**
   * `idle`: not asked yet. `pending`: asked, no answer yet. `known`: `status` is an answer.
   * `unknown`: no answer came (it failed, or took longer than `BILLING_WAIT_MS`): nothing is
   * held back any more, and the back end checks the send itself.
   */
  state = $state<"idle" | "pending" | "known" | "unknown">("idle");
  #asked = 0;
  #timer: ReturnType<typeof setTimeout> | undefined;

  /**
   * Ask (again). Only the newest question's answer counts; an earlier answer
   * stays until then. The wait runs once, from the first question: asking
   * again neither restarts it nor, once it was given up, holds anything
   * back again (only an answer does).
   */
  refresh(): void {
    const ask = ++this.#asked;
    if (this.state === "idle") {
      this.state = "pending";
      this.#timer = setTimeout(() => {
        if (this.state === "pending") this.state = "unknown";
      }, BILLING_WAIT_MS);
    }
    api.billingStatus().then(
      (s) => {
        if (ask !== this.#asked) return;
        clearTimeout(this.#timer);
        this.status = s;
        this.state = "known";
      },
      () => {
        if (ask !== this.#asked) return;
        clearTimeout(this.#timer);
        if (this.state === "pending") this.state = "unknown";
      },
    );
  }

  /** Stop: an answer still on its way is dropped. */
  stop(): void {
    this.#asked += 1;
    clearTimeout(this.#timer);
  }

  /** A task in `mode` can't be sent until A sets up paying for AI. */
  needsSetup(mode: number): boolean {
    return needsBillingSetup(mode, this.status);
  }

  /** A task in `mode` waits for the answer: A pays, and it isn't in yet. */
  checking(mode: number): boolean {
    return paysForAi(mode) && (this.state === "idle" || this.state === "pending");
  }

  /** A task in `mode` isn't sent now: the setup is missing, or not known yet. */
  holds(mode: number): boolean {
    return this.needsSetup(mode) || this.checking(mode);
  }

  /** A pays in `mode`, and whether paying is set up couldn't be found out. */
  unchecked(mode: number): boolean {
    return paysForAi(mode) && this.state === "unknown";
  }
}

/** Shown next to a send that waits for the answer. */
export const CHECKING_TEXT = "Checking how you pay…";
/** Shown once the wait was given up. */
export const UNCHECKED_TEXT = "Couldn't check that paying for AI is set up. You can send; it may be refused if it isn't.";
