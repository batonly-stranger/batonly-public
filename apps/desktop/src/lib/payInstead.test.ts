import { describe, expect, it } from "vitest";
import { autoPayAboveLimitLine, autoPayNoteLine, autoPayProblem, autoPaySummary, paidInsteadLine, payInsteadOffered, replacedByPaid, sentAsFree, usedUpAndPaidLine } from "./payInstead";

const SAM = "\u2068Device “Sam”\u2069";
const offersPay = { modes: [2] };
const task = (more: object = {}) => ({ local_id: "local-0", mode: 1, starter: null, paid_instead: null, attachments: [], ...more }) as Parameters<typeof payInsteadOffered>[0];

describe("which tasks were sent free", () => {
  it("B's admission settles it; else Mode 1 to an agent A pays for", () => {
    expect(sentAsFree({ mode: 2, starter: { used: 1, of: 3 } }, null)).toBe(true);
    expect(sentAsFree({ mode: 1, starter: null }, offersPay)).toBe(true);
    expect(sentAsFree({ mode: 1, starter: null }, { modes: [1, 2] })).toBe(false);
    expect(sentAsFree({ mode: 1, starter: null }, null)).toBe(false);
    expect(sentAsFree({ mode: 2, starter: null }, offersPay)).toBe(false);
  });
});

describe("Send again, you pay", () => {
  it("is offered for an ended free task with no files that A hasn't paid for in its place", () => {
    expect(payInsteadOffered(task(), offersPay, true)).toBe(true);
    expect(payInsteadOffered(task(), offersPay, false)).toBe(false);
    expect(payInsteadOffered(task({ paid_instead: { auto: false } }), offersPay, true)).toBe(false);
    expect(payInsteadOffered(task({ attachments: [{}] }), offersPay, true)).toBe(false);
    expect(payInsteadOffered(task({ mode: 2 }), offersPay, true)).toBe(false);
  });
  it("not once a task A paid for names this one: the record is on the paid task, as the back end keeps it", () => {
    const paid = { paid_instead: { of_task: "local-0", auto: false } };
    expect(replacedByPaid(task(), [paid])).toBe(true);
    expect(replacedByPaid(task(), [{ paid_instead: { of_task: "local-9", auto: false } }, { paid_instead: null }, {}] as never)).toBe(false);
    expect(replacedByPaid(task(), [])).toBe(false);
    expect(payInsteadOffered(task(), offersPay, true, [paid])).toBe(false);
    expect(payInsteadOffered(task(), offersPay, true, [{ paid_instead: { of_task: "local-9", auto: true } }])).toBe(true);
  });
});

describe("the lines on a task", () => {
  it("says \"You paid\" only for the automatic resend", () => {
    expect(paidInsteadLine({ paid_instead: { auto: true }, peer_name: "Sam" })).toBe(`You paid: ${SAM}'s free tasks are used up.`);
    expect(paidInsteadLine({ paid_instead: { auto: false }, peer_name: "Sam" })).toBeNull();
    expect(paidInsteadLine({ paid_instead: null, peer_name: "Sam" })).toBeNull();
  });
  it("says a refused free task was sent again as a paid one, without \"add your key\"", () => {
    expect(usedUpAndPaidLine("Sam")).toBe(`${SAM}'s free tasks were used up. It was sent again as a task you paid for.`);
    expect(usedUpAndPaidLine("Sam")).not.toContain("Add your AI key");
  });
  it("says why the setting didn't pay, and that the button is still there", () => {
    expect(autoPayNoteLine({ auto_pay_note: "daily_limit" })).toContain("over your limit for the day");
    expect(autoPayNoteLine({ auto_pay_note: "not_sent" })).toContain("the send didn't go through");
    expect(autoPayNoteLine({ auto_pay_note: null })).toBeNull();
    expect(autoPayNoteLine({ auto_pay_note: "other" as never })).toBeNull();
  });
});

describe("the setting", () => {
  it("needs a cap above zero, and a total not below it", () => {
    expect(autoPayProblem("0.50", "")).toBeNull();
    expect(autoPayProblem("0.50", "1.50")).toBeNull();
    expect(autoPayProblem("0", "")).toMatch(/above \$0/);
    expect(autoPayProblem("abc", "")).toMatch(/above \$0/);
    expect(autoPayProblem("0.50", "x")).toMatch(/24 hours/);
    expect(autoPayProblem("0.50", "0.25")).toMatch(/can't be less/);
  });
  it("says when A's own limit is now below the setting's cap, and nothing otherwise", () => {
    expect(autoPayAboveLimitLine({ spend: "0.50" }, "0.20")).toBe(
      "Your spending limit is now $0.20 for each task, lower than this setting's $0.50. Until you raise your limit or lower this setting, your key won't be used automatically.",
    );
    expect(autoPayAboveLimitLine({ spend: "0.50" }, "0.50")).toBeNull();
    expect(autoPayAboveLimitLine({ spend: "0.50" }, "5.00")).toBeNull();
    // Unreadable or not a dollar amount: nothing is claimed.
    expect(autoPayAboveLimitLine({ spend: "0.50" }, null)).toBeNull();
    expect(autoPayAboveLimitLine({ spend: "0.50" }, "x")).toBeNull();
  });
  it("is summed up in dollars", () => {
    expect(autoPaySummary({ spend: "0.5", daily: null, since_ms: 1 })).toBe("On: up to $0.50 for each task, and three times that in 24 hours.");
    expect(autoPaySummary({ spend: "0.50", daily: "2.00", since_ms: 1 })).toBe("On: up to $0.50 for each task, up to $2.00 in 24 hours.");
  });
});
