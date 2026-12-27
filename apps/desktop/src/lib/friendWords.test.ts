// C49 part 5 (#1450, Dee, 15 Dec): the words of the Batonly app of a person who uses someone else's agent, exactly
// as Dee gave them. No sentence carries a name: a name the other device sent is not the owner's first name, so the
// other person is always "your friend". The six words are "six words", a check is "a check", the same/different.
import { describe, expect, it } from "vitest";
import { removeBox } from "./friendsAgentWords";
import {
  COMPARE_WORDS,
  heldText,
  noCardsLine,
  outcome,
  PAIR_DID_NOT_FINISH,
  pairFailedText,
  peerWarningText,
  REQUESTS_PER_DAY,
  REVERIFY_FAILED,
  REVERIFY_START_FAILED,
  REVERIFY_WENT_WRONG,
  refusedUnverifiedText,
  reverifyBanner,
  reverifyErrorCode,
  reverifyErrorText,
  unverifiedText,
  wordsLabel,
} from "./reverify";
import type { ReverifyView } from "./types";

type Role = "show" | "join";
const failed = (code: string, role: Role = "join", params?: Record<string, unknown>) =>
  pairFailedText({ code, params, role } as Parameters<typeof pairFailedText>[0]);
const done = (o: string, by_peer = false, flagged = false, peer_warning?: string) =>
  outcome({ outcome: o, by_peer, flagged, peer_warning } as Parameters<typeof outcome>[0], true);

describe("the pairing dialog", () => {
  it("labels the words without a version", () => {
    expect(wordsLabel()).toBe("Six words");
  });

  it("says each failure in Dee's words, for both roles where they read the same", () => {
    const same: Record<string, string> = {
      "pair.bad_commitment":
        "The check on your friend's side didn't pass, so no six words were shown and you were not let in. Ask your friend for a new link.",
      "pair.reveal_timeout": "Your friend's side didn't finish in time, so you were not let in. Ask your friend for a new link.",
      "pair.link_used": "This computer has already used this link, and a link works once. Ask your friend for a new link.",
      "pair.already_paired":
        "This computer already has a connection to your friend's agent, finished or not. Nothing was changed. Open “Devices”, remove it there, then open the link again.",
      pair_cancelled: "You cancelled. Nothing was changed.",
      link_expired_or_used: "This link has run out or was already used. Ask your friend for a new one.",
      self_mismatch:
        "You said the six words were different, so you were not let in and nothing was shared. Tell your friend, and ask for a new link.",
      session_limit: "This took more than half an hour, so it was stopped. Start again.",
      start_failed: "Batonly couldn't start this. Check your internet connection, then try again.",
      identity_error:
        "Batonly couldn't read its own key on this computer. Restart Batonly. If it keeps happening, tell us with Send feedback in Settings.",
      key_rotation_running:
        "This computer is in the middle of changing its key, so a link can't be opened until that is finished. Finish or discard the key change, then try again.",
      internal: "Batonly ran into a problem of its own. Try again.",
      peer_gave_up: "Your friend stopped waiting. Start again when you are both ready.",
      peer_cancelled: "Your friend cancelled. Nothing was changed.",
      relay_unreachable: "Batonly can't connect right now. Check your internet connection, then try again.",
    };
    for (const [code, text] of Object.entries(same)) {
      for (const role of ["show", "join"] as const) expect(failed(code, role), `${code} ${role}`).toBe(text);
    }
  });

  it("gives the person who made the link and the one who opened it their own form of 42, 52 and 68", () => {
    expect(failed("pair.link_leaked", "join")).toBe(
      "This link was opened on more than one device, so nobody was let in. Ask your friend for a new link.",
    );
    expect(failed("pair.link_leaked", "show")).toBe(
      "This link was opened on more than one device, so nobody was let in. Copy a new invite link and send it only to the person you mean.",
    );
    expect(failed("answer_mismatch", "join")).toBe(
      "This link couldn't be checked, so nothing was opened. Ask your friend for a new one.",
    );
    expect(failed("answer_mismatch", "show")).toBe(
      "The answer to this link couldn't be checked, so nobody was let in. Copy a new invite link.",
    );
    expect(failed("peer_mismatch", "join")).toBe(
      "Your friend said the six words were different, so you were not let in and nothing was shared. Ask your friend for a new link.",
    );
    expect(failed("peer_mismatch", "show")).toBe(
      "Your friend said the six words were different, so nobody was let in and nothing was shared. Copy a new invite link and send it another way.",
    );
  });

  it("says a link from another version, a timeout and a failed save in Dee's words", () => {
    expect(failed("pair.unsupported_version", "join", { older: true })).toBe(
      "This link was made by an older version of Batonly. Ask your friend to update Batonly, then send a new link.",
    );
    expect(failed("pair.unsupported_version", "join", { older: false })).toBe(
      "This link needs a newer version of Batonly. Update Batonly, then open the link again.",
    );
    expect(failed("pair.unsupported_version", "join")).toBe(
      "This link was made by a different version of Batonly. Update Batonly on both computers, then ask your friend for a new link.",
    );
    expect(failed("pair_timeout", "show")).toBe("It took too long and was stopped. Ask your friend for a new link.");
    expect(failed("pair_timeout", "join")).toBe("Your friend's side stopped answering. Ask your friend for a new link.");
    expect(failed("save_failed", "join", { role: "join" })).toBe(
      "The six words were the same, but Batonly couldn't save that on this computer, so you were not let in. Check that the disk isn't full, then try again.",
    );
    expect(failed("save_failed", "show", { role: "show" })).toBe(
      "The six words were the same, but Batonly couldn't save that on this computer, so you are not let in here. Your friend's side may still list you: ask your friend to remove you and send a new link.",
    );
    expect(failed("no_such_code")).toBe("It didn't finish, and you were not let in. Ask your friend for a new link.");
    expect(PAIR_DID_NOT_FINISH).toBe(failed("no_such_code"));
  });

  it("says the compare step's sentence in Dee's words, with no version label and no server", () => {
    expect(COMPARE_WORDS).toBe(
      "Read these six words to each other. Are they the same, in the same order? If you say they are different, connecting ends and a new link is needed.",
    );
    expect(COMPARE_WORDS).not.toMatch(/v\d|server/);
  });

  it("never shows the server's name", () => {
    expect(failed("relay_unreachable", "join", { relay_host: "relay.example" })).not.toContain("relay.example");
  });
});

describe("the Devices dialog", () => {
  it("says what a connection that needs a check means, with no name", () => {
    expect(unverifiedText()).toBe(
      "No cards go between you and your friend until you check six words again and they are the same. Do it with your friend next to you or on a call. If you can't, remove your friend's agent here and ask your friend for a new link.",
    );
  });
});

describe("the check box (and the same text in the banner)", () => {
  it("says each ending in Dee's words", () => {
    const cases: [ReturnType<typeof done>, string][] = [
      [done("match", true), "Your friend said the six words were the same, but you haven't answered on this computer. Check again to confirm it here."],
      [
        outcome({ outcome: "match", by_peer: false, flagged: false, peer_warning: undefined }, false),
        "A check with your friend ended with the words the same, but this window didn't show you the words. Check again to confirm it here.",
      ],
      [done("match", false, false, ""), "You said the six words were the same, but your friend's side did not confirm it. Don't rely on this until you have checked again together."],
      [done("match"), "Your friend is checked. You said the six words were the same."],
      [done("mismatch", true), "Your friend said the six words were different. Nothing was changed on this computer. Check again before you rely on it."],
      [done("mismatch"), "You said the six words were different."],
      [done("declined", true), "Your friend didn't accept the check. Nothing was changed."],
      [done("declined"), "You declined the check. Your friend's side was told."],
      [done("cancelled", true), "Your friend cancelled the check."],
      [done("cancelled"), "You cancelled the check."],
      [done("timeout"), "Neither of you answered in time. Nothing was confirmed."],
      [done("bad_commitment", true), "Your friend's side says the check failed there."],
      [done("incomplete", true), "Your friend's side says the check failed there."],
      [done("busy"), "A check with your friend is already open. Finish that one first."],
      [
        done("rate_limited"),
        `Your friend's side takes at most ${REQUESTS_PER_DAY} check requests a day from this computer, and today's are used. Try again tomorrow.`,
      ],
      [done("stale_key"), "The check couldn't be done just now. Nothing was changed."],
      [done("unsupported"), "Your friend needs to update Batonly before you can check six words."],
      [done("out_of_order"), "The check ended, and the six words were not confirmed. Nothing was changed."],
      [done("out_of_order", false, true), "The check ended, and the six words were not confirmed."],
    ];
    for (const [o, text] of cases) expect(o.text).toBe(text);
  });

  it("says the number of requests a day once", () => {
    expect(done("rate_limited").text.split(String(REQUESTS_PER_DAY)).length).toBe(2);
  });

  it("says a failed or cut-off check of its own as no longer checked, with the no-cards line under it (Dee, 290 and 296)", () => {
    const failedHere = done("bad_commitment", false, true);
    expect(failedHere.text).toBe("The check failed, so no six words were shown. Your friend is no longer checked on this computer.");
    expect(failedHere.flagged).toBe("No cards go between you and your friend until a six-word check passes.");
    const cutOff = done("incomplete", false, true);
    expect(cutOff.text).toBe("The check was cut off before it finished. Your friend is no longer checked on this computer.");
    expect(cutOff.flagged).toBe(noCardsLine());
  });

  it("never says nothing was changed or confirmed where the check flagged this computer's record", () => {
    for (const o of ["mismatch", "bad_commitment", "incomplete", "out_of_order", "other", "no_such_outcome"]) {
      const text = done(o, false, true).text;
      expect(text, o).not.toContain("Nothing was changed");
      expect(text, o).not.toContain("Nothing was confirmed");
    }
  });

  it("says the other side's failed check, and nothing changed here only when nothing did", () => {
    expect(peerWarningText(true)).toBe(
      "Your friend's side says the check failed there. Nothing was changed on this computer. If you didn't expect that, check again.",
    );
    expect(peerWarningText(false)).toBe("Your friend's side says the check failed there. If you didn't expect that, check again.");
  });

  it("says why a command was refused in Dee's words, and keeps an unknown code out of the sentence", () => {
    const code = (c: string) => ({ code: c, message: "Device “Sam” said something" });
    expect(reverifyErrorText(code("reverify_session_mismatch"))).toBe("That check was replaced by a newer one. Nothing was changed.");
    expect(reverifyErrorText(code("reverify_not_running"))).toBe("That check has already ended. Nothing was cancelled.");
    expect(reverifyErrorText(code("reverify_running"))).toBe("That check is still running. Cancel it first.");
    expect(reverifyErrorText(code("internal"))).toBe("Batonly ran into a problem of its own. Try again.");
    expect(reverifyErrorText(code("weird_code"))).toBe("Something went wrong.");
    expect(REVERIFY_WENT_WRONG).toBe("Something went wrong.");
    expect(reverifyErrorCode(code("weird_code"))).toBe("weird_code");
    expect(reverifyErrorCode(code("internal"))).toBeNull();
    expect(reverifyErrorCode(new Error("Device “Sam” is busy"))).toBeNull();
    expect(REVERIFY_FAILED).toBe("That didn't go through. Try again.");
    expect(REVERIFY_START_FAILED).toBe("The check couldn't start. Try again.");
  });
});

describe("the banner", () => {
  const view = (stage: Record<string, unknown>, peer_warning?: string) =>
    ({ device_id: "dev-1", name: "Sam", session: "s1", side: "initiator", peer_warning, ...stage }) as unknown as ReverifyView;

  it("asks, shows the words ready, and waits in Dee's words, with her button labels", () => {
    expect(reverifyBanner(view({ stage: "prompt" }))).toMatchObject({
      text: "Your friend asks to check six words with you.",
      action: "Answer",
    });
    expect(reverifyBanner(view({ stage: "compare" }))).toMatchObject({
      text: "The six words with your friend are ready.",
      action: "Compare",
    });
    expect(reverifyBanner(view({ stage: "waiting_for_peer" })).text).toBe("A six-word check with your friend is waiting.");
  });

  it("puts an ending after \"Check with your friend: \", with Details, or Check again for a match that isn't its own", () => {
    expect(reverifyBanner(view({ stage: "done", outcome: "timeout", by_peer: false, flagged: false }))).toMatchObject({
      text: "Check with your friend: Neither of you answered in time. Nothing was confirmed.",
      action: "Details",
    });
    expect(reverifyBanner(view({ stage: "done", outcome: "match", by_peer: true, flagged: false }))).toMatchObject({
      text: "Your friend said the six words were the same, but you haven't answered on this computer. Check again to confirm it here.",
      action: "Check again",
    });
  });

  it("never names the device, and never sends you to Devices", () => {
    for (const stage of ["prompt", "compare", "waiting_for_peer"]) {
      const b = reverifyBanner(view({ stage }, "x"));
      expect(b.text).not.toContain("Sam");
      expect(b.text).not.toContain("Device");
    }
    expect(REVERIFY_FAILED).not.toContain("Devices");
    expect(REVERIFY_START_FAILED).not.toContain("Devices");
  });
});

describe("a task page", () => {
  it("says the wait for a check and the refusal in Dee's words", () => {
    expect(heldText()).toBe(
      "Waiting: check six words with your friend. This card pays for its AI with a key from this computer, and the key goes only to someone you have checked.",
    );
    expect(refusedUnverifiedText()).toBe(
      "Your friend needs a six-word check with you first. Start one with your friend next to you or on a call, then pass the card again.",
    );
  });
});

describe("the whole set", () => {
  it("has none of the old words", () => {
    const all = [
      wordsLabel(),
      unverifiedText(),
      ...[{}, { key_invalid: true }, { own_device: true }, { own_device: true, key_invalid: true }].flatMap((p) => Object.values(removeBox(p))),
      heldText(),
      refusedUnverifiedText(),
      peerWarningText(true),
      REVERIFY_FAILED,
      REVERIFY_START_FAILED,
      ...[
        "pair.link_leaked",
        "pair.bad_commitment",
        "pair.reveal_timeout",
        "pair.link_used",
        "pair.already_paired",
        "pair_cancelled",
        "answer_mismatch",
        "link_expired_or_used",
        "self_mismatch",
        "session_limit",
        "start_failed",
        "identity_error",
        "key_rotation_running",
        "internal",
        "peer_mismatch",
        "peer_gave_up",
        "peer_cancelled",
        "pair_timeout",
        "save_failed",
        "relay_unreachable",
      ].flatMap((c) => [failed(c, "show"), failed(c, "join")]),
      ...[
        "match",
        "mismatch",
        "declined",
        "cancelled",
        "timeout",
        "bad_commitment",
        "incomplete",
        "busy",
        "rate_limited",
        "stale_key",
        "unsupported",
        "other",
      ].flatMap((o) => [done(o).text, done(o, true).text, done(o, false, true).text]),
    ];
    for (const text of all) {
      expect(text).not.toMatch(/safety words|re-check|verified|\bpair|unpair|\bmatch|Device “|⁨/i);
    }
  });
});
