import { describe, expect, it } from "vitest";
import { ceilingFromError, sendErrorText } from "./sendError";

describe("sendErrorText", () => {
  it("shows the backend's English text as it is", () => {
    expect(sendErrorText("Sam doesn't allow mode 2")).toBe(
      "Sam doesn't allow mode 2",
    );
  });

  it("words the coded send errors", () => {
    expect(sendErrorText({ code: "ceiling_unreadable", params: {} })).toBe(
      "Your spending limit couldn't be read. Set it again in AI billing.",
    );
    expect(
      sendErrorText({
        code: "spend_cap_missing",
        params: { field: "caps.spend_usd", mode: 2 },
      }),
    ).toBe("Set how much this task may spend.");
  });

  it("words a plain question the agent doesn't take, as errors.md does", () => {
    expect(
      sendErrorText({ code: "plain_chat_not_allowed", params: { field: "skill_id" } }),
    ).toBe("The owner doesn't take plain questions for this agent. Choose a skill and send again.");
  });

  it("says a spend above A's own limit in the same words as before sending, with the limit", () => {
    const refused = { code: "spend_over_ceiling", params: { field: "caps.spend_usd", value: "20", limit: "10.00" } };
    expect(sendErrorText(refused)).toBe("That's more than your spending limit per task ($10.00).");
    expect(ceilingFromError(refused)).toBe("10.00");
    // Amounts as the backend holds them (#548): whole dollars, fewer or more decimals.
    expect(sendErrorText({ code: "spend_over_ceiling", params: { field: "caps.spend_usd", value: "25", limit: "2.5" } })).toBe(
      "That's more than your spending limit per task ($2.50).",
    );
    expect(
      sendErrorText({ code: "spend_over_ceiling", params: { field: "caps.spend_usd", value: "0.000002", limit: "0.000001" } }),
    ).toBe("That's more than your spending limit per task ($0.000001).");
    expect(sendErrorText({ code: "spend_over_ceiling", params: {} })).not.toContain("undefined");
    // Without a limit that can be read, the words do without it, and nothing is offered.
    const bare = { code: "spend_over_ceiling", params: { limit: 10 } };
    expect(sendErrorText(bare)).toBe("That's more than your spending limit per task.");
    expect(ceilingFromError(bare)).toBeNull();
    expect(ceilingFromError({ code: "spend_over_ceiling" })).toBeNull();
    // Only that code carries A's limit.
    expect(ceilingFromError({ code: "spend_cap_missing", params: { limit: "10.00" } })).toBeNull();
    expect(ceilingFromError("spend cap $20 is above your own ceiling of $10 per model key")).toBeNull();
  });

  it("names a code it doesn't know instead of showing an object", () => {
    expect(sendErrorText({ code: "something_new", params: {} })).toBe(
      "Couldn't send: something_new",
    );
    expect(sendErrorText({ code: "something_new", params: {} })).not.toContain(
      "[object",
    );
  });

  it("calls an unknown code by the verb it is given, for an answer or a cancel", () => {
    expect(sendErrorText({ code: "something_new", params: {} }, "Sam", "Couldn't do that")).toBe(
      "Couldn't do that: something_new",
    );
  });

  it("falls back to the message of anything else thrown", () => {
    expect(sendErrorText(new Error("boom"))).toBe("boom");
  });
});

describe("sendErrorText for the files of a send (ui-contract § 2.12.2)", () => {
  const named = (code: string, name?: string) => ({ code, params: name === undefined ? {} : { name } });

  it("names the file a refusal is about", () => {
    expect(sendErrorText(named("file_not_picked", "a.pdf"))).toBe("a.pdf wasn't picked in the file dialog.");
    expect(sendErrorText(named("file_missing", "a.pdf"))).toBe("a.pdf is no longer where it was. Attach it again.");
    expect(sendErrorText(named("file_changed", "a.pdf"))).toBe("a.pdf changed since it was sent. Attach it again.");
    expect(sendErrorText(named("file_linked", "a.pdf"))).toBe(
      "a.pdf has another name on this disk (a hard link). Attach it again.",
    );
  });

  it("says 'A file' when no name came with it", () => {
    expect(sendErrorText(named("file_changed"))).toBe("A file changed since it was sent. Attach it again.");
    expect(sendErrorText({ code: "file_changed", params: { name: 7 } })).toBe("A file changed since it was sent. Attach it again.");
  });

  it("words the refusals of a restore", () => {
    expect(sendErrorText(named("restore_on_follow_up"))).toBe("An earlier task's files can't be attached to a follow-up.");
    expect(sendErrorText(named("restore_in_use"))).toBe("These files are already being sent.");
  });
});
