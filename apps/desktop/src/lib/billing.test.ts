import { describe, expect, it } from "vitest";
import {
  asIpcError,
  billingErrorText,
  billingStateLabel,
  canSaveUnchecked,
  FIRM_LIMIT_LEAD_CAP,
  firmLimitText,
  keyCheckText,
  needsBillingSetup,
  paysForAi,
} from "./billing";
import type { BillingStatus, KeyCheck } from "./types";

const status = (over: Partial<BillingStatus>): BillingStatus => ({
  needed: true,
  state: "not_set",
  last4: null,
  problem: null,
  exposed_dir: null,
  ...over,
});

describe("AI billing words", () => {
  it("asks for setup only when A pays and the key isn't usable", () => {
    expect(paysForAi(1)).toBe(false);
    expect(paysForAi(2)).toBe(true);
    // Mode 3 uses A's key too (and runs the tools on A's computer).
    expect(paysForAi(3)).toBe(true);
    expect(paysForAi(0)).toBe(false);
    expect(needsBillingSetup(3, status({}))).toBe(true);
    expect(needsBillingSetup(3, status({ state: "set", last4: "wxyz" }))).toBe(false);
    expect(needsBillingSetup(2, status({}))).toBe(true);
    expect(needsBillingSetup(2, status({ state: "unusable" }))).toBe(true);
    expect(needsBillingSetup(2, status({ state: "set", last4: "wxyz" }))).toBe(false);
    expect(needsBillingSetup(1, status({}))).toBe(false);
    // Simulated peers need no key; an unanswered status blocks nothing.
    expect(needsBillingSetup(2, status({ needed: false }))).toBe(false);
    expect(needsBillingSetup(2, null)).toBe(false);
  });

  it("labels the status", () => {
    expect(billingStateLabel(status({}), false)).toBe("Not set up");
    expect(billingStateLabel(status({ state: "set", last4: "wxyz" }), false)).toBe("Set (…wxyz)");
    expect(billingStateLabel(status({ state: "set" }), false)).toBe("Set");
    expect(billingStateLabel(status({ state: "set", last4: "wxyz" }), true)).toBe("Not working");
    expect(billingStateLabel(status({ state: "unusable" }), false)).toBe("Not working");
    // There, but it can't be opened: not "not set up", and not necessarily broken.
    const unreadable = status({ state: "unusable", problem: { code: "unreadable", params: { kind: "PermissionDenied" } } });
    expect(billingStateLabel(unreadable, false)).toBe("Can't read the key file");
  });

  it("writes the words for every code the Rust side sends", () => {
    const codes = [
      "empty",
      "bad_format",
      "not_set",
      "symlink",
      "not_regular_file",
      "wrong_owner",
      "loose_permissions",
      "hard_linked",
      "out_of_credit",
      "forbidden",
      "other_account",
      "running_unchecked",
      "tasks_running",
      "copy_left",
      "not_sent",
      "simulated",
      "store_failed",
      "internal",
      "unreadable",
      "write_failed",
      "os_store",
      "invalid",
      "expired",
      "not_management_key",
      "rate_limited",
      "network",
      "provider",
      "open_failed",
    ];
    for (const code of codes) {
      const text = billingErrorText({ code, params: {} });
      expect(text, code).not.toContain("Something went wrong");
      expect(text, code).not.toMatch(/Mode \d/);
    }
    expect(billingErrorText({ code: "loose_permissions", params: { path: "/d/openrouter-mgmt", mode: "644" } })).toContain(
      "(/d/openrouter-mgmt)",
    );
    expect(billingErrorText({ code: "provider", params: { status: 503 } })).toContain("HTTP 503");
    expect(billingErrorText({ code: "provider", params: { status: 0 } })).not.toContain("HTTP");
    expect(billingErrorText({ code: "new_code", params: {} })).toBe("Something went wrong (new_code).");
    // One running task, or several.
    // A key that can't see the running tasks' keys: one plain instruction, and no way round it in the words.
    const other = billingErrorText({ code: "other_account", params: { running: 2, unseen: 2, unchecked: 0 } });
    expect(other).toContain(
      "This key can't see the keys your running tasks use. Wait for those tasks to finish, or cancel them, then save it.",
    );
    expect(other).not.toMatch(/anyway|leave/i);
    expect(billingErrorText({ code: "other_account", params: { running: 3, unseen: 1 } })).toContain(
      "This key can't see 1 of the 3 keys your running tasks use.",
    );
    const unchecked = billingErrorText({ code: "running_unchecked", params: { running: 30, unseen: 0, unchecked: 10 } });
    expect(unchecked).toContain("couldn't check whether this key can see the keys your running tasks use");
    expect(unchecked).toContain("Try again in a moment");
    // The cause is named, including the trap of a task key deleted by hand.
    expect(other).toContain("another OpenRouter account or workspace");
    expect(other).toContain("if you deleted a task's key on openrouter.ai yourself");
    // The timeout case names the way out, since there is no way round.
    expect(unchecked).toContain("once those tasks have finished and their keys have expired");
    expect(billingErrorText({ code: "tasks_running", params: { running: 2 } })).toBe(
      "Tasks you're paying for are still running. Their keys need this management key to be closed. Remove it once they finish, or cancel them.",
    );
    // A hard-linked key file: saving again doesn't remove the other copy, and the words say so.
    expect(billingErrorText({ code: "hard_linked", params: { path: "/d/openrouter-mgmt" } })).toContain(
      "find that copy and delete it yourself",
    );
    // Out of credit and a refused key each get their own advice, not "try again in a moment".
    expect(billingErrorText({ code: "out_of_credit", params: {} })).toContain("out of credit");
    expect(billingErrorText({ code: "forbidden", params: {} })).not.toContain("Try again in a moment");
  });

  it("lets a key be saved unchecked only when the check couldn't be made", () => {
    expect(canSaveUnchecked({ code: "network", params: { inconclusive: true } })).toBe(true);
    expect(canSaveUnchecked({ code: "invalid", params: { inconclusive: false } })).toBe(false);
    expect(canSaveUnchecked({ code: "other_account", params: { running: 2 } })).toBe(false);
    expect(canSaveUnchecked({ code: "network", params: {} })).toBe(false);
    // The running-keys refusals are never "saved unchecked".
    expect(canSaveUnchecked({ code: "running_unchecked", params: { running: 2, unseen: 0, unchecked: 2 } })).toBe(false);
  });

  it("reads a thrown problem, whatever was thrown", () => {
    expect(asIpcError({ code: "invalid", params: {} })).toEqual({ code: "invalid", params: {} });
    expect(asIpcError({ code: "invalid" })).toEqual({ code: "invalid", params: {} });
    expect(asIpcError("boom")).toEqual({ code: "unknown", params: {} });
    expect(asIpcError(null)).toEqual({ code: "unknown", params: {} });
  });

  const checked = (over: Partial<KeyCheck>): KeyCheck => ({
    limit_usd: null,
    limit_remaining_usd: null,
    expires_at: null,
    kind_unknown: false,
    workspace_budget: { state: "not_available" },
    balance_usd: null,
    auto_topup: "unknown",
    ...over,
  });

  it("says what a working key has left", () => {
    expect(keyCheckText(checked({ limit_usd: "20", limit_remaining_usd: "7.25" }))).toBe(
      "This key works. $7.25 left of its $20.00 limit.",
    );
    expect(keyCheckText(checked({ expires_at: "2027-01-01T00:00:00.000Z" }))).toBe(
      "This key works. It has no spending limit of its own; each task still gets its own limit. It expires on 2027-01-01.",
    );
    // Accepted, but OpenRouter didn't say what kind of key it is: a note, not "ordinary key".
    const unknown = keyCheckText(checked({ kind_unknown: true }));
    expect(unknown).toContain("didn't say whether it is a management key");
    expect(unknown).not.toContain("This key works.");
  });

  it("says what firmly limits what you can be charged", () => {
    const lead = "Batonly asks your AI provider to stop each task at about your limit. It isn't a hard stop.";
    const charge = "The firm limit is what OpenRouter will actually charge: your balance, as long as auto top-up is off.";
    // A budget is a further limit, never the firm one: the balance is, with auto top-up off.
    expect(firmLimitText(checked({ workspace_budget: { state: "set", limit_usd: "2", reset: "daily" } }))).toBe(
      `${lead} The firm limit is your OpenRouter balance, as long as auto top-up is off. Your budget there of $2.00 per day is a further limit.`,
    );
    expect(
      firmLimitText(checked({ workspace_budget: { state: "set", limit_usd: "50.5" }, balance_usd: "120" })),
    ).toBe(
      `${lead} The firm limit is your OpenRouter balance, as long as auto top-up is off. Your budget there of $50.50 is a further limit. Balance now: $120.00.`,
    );
    for (const reset of ["weekly", "monthly"]) {
      expect(firmLimitText(checked({ workspace_budget: { state: "set", limit_usd: "9", reset } }))).toContain(
        `of $9.00 per ${reset === "weekly" ? "week" : "month"} is a further limit.`,
      );
    }
    // A reset it doesn't know, or one named like a property every object has, is left out.
    for (const reset of ["hourly", "constructor", "toString", "__proto__"]) {
      expect(firmLimitText(checked({ workspace_budget: { state: "set", limit_usd: "9", reset } }))).toContain(
        "Your budget there of $9.00 is a further limit.",
      );
    }
    expect(firmLimitText(checked({ workspace_budget: { state: "set" } }))).toContain(
      "Your budget there is a further limit.",
    );
    // No budget, the usual case: the balance, with auto top-up off. Not worded as a fault.
    expect(firmLimitText(checked({ workspace_budget: { state: "none" }, balance_usd: "20.5" }))).toBe(
      `${lead} ${charge} You can also set a budget in your OpenRouter workspace. Balance now: $20.50.`,
    );
    // Budgets not on offer, or not readable: don't offer one.
    expect(firmLimitText(checked({}))).toBe(`${lead} ${charge}`);
    // No check made: only what holds for every account; and a lead of its own where a spend cap was just named.
    expect(firmLimitText(null)).toBe(`${lead} ${charge}`);
    expect(firmLimitText(null, FIRM_LIMIT_LEAD_CAP)).toBe(
      `Batonly asks your AI provider to stop the task at about that amount. It isn't a hard stop. ${charge}`,
    );
    expect(firmLimitText(checked({ workspace_budget: { state: "unknown" } }))).toBe(`${lead} ${charge}`);
    // Auto top-up known to be on: the balance is no limit until it is off. Known off, or unknown: the same words.
    for (const state of ["set", "none", "not_available", "unknown"] as const) {
      const on = firmLimitText(checked({ workspace_budget: { state }, auto_topup: true, balance_usd: "5" }));
      expect(on.startsWith(lead)).toBe(true);
      expect(
        on.endsWith(" Auto top-up is on, so your balance isn't a limit until you turn it off. Balance now: $5.00."),
      ).toBe(true);
      expect(firmLimitText(checked({ workspace_budget: { state }, auto_topup: false }))).not.toContain("Auto top-up is on");
    }
    expect(firmLimitText(checked({ auto_topup: false, balance_usd: "5" }))).toBe(`${lead} ${charge} Balance now: $5.00.`);
    // Every case asks for auto top-up to stay off, and none calls a budget the firm limit.
    for (const state of ["set", "none", "not_available", "unknown"] as const) {
      const text = firmLimitText(checked({ workspace_budget: { state } }));
      expect(text).toContain("as long as auto top-up is off");
      expect(text).not.toMatch(/budget[^.]*is the firm limit/);
    }
  });
});
