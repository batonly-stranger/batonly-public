import { describe, expect, it } from "vitest";
import { isoDay, refusedLine, updateErrorText, updateNoticeText, upToDateText } from "./updateError";

describe("updateErrorText", () => {
  it("shows the backend's text as it is", () => {
    expect(updateErrorText("No update is available any more.")).toBe("No update is available any more.");
  });

  it("words a package over the limit", () => {
    expect(
      updateErrorText({ code: "update_too_large", params: { what: "package", limit_bytes: 314572800 } }),
    ).toBe("The update is larger than Batonly accepts (300 MiB), so nothing was installed.");
  });

  it("words a manifest over the limit", () => {
    expect(
      updateErrorText({ code: "update_too_large", params: { what: "manifest", limit_bytes: 262144 } }),
    ).toBe("The update's description is larger than Batonly accepts (256 KiB), so nothing was installed.");
  });

  it("leaves the size out when the limit isn't a number", () => {
    expect(updateErrorText({ code: "update_too_large", params: {} })).toBe(
      "The update is larger than Batonly accepts, so nothing was installed.",
    );
    expect(updateErrorText({ code: "update_too_large" })).toBe(
      "The update is larger than Batonly accepts, so nothing was installed.",
    );
  });

  it("words an install while another runs", () => {
    expect(updateErrorText({ code: "update_install_running", params: {} })).toBe(
      "The update is already being installed.",
    );
  });

  it("words an update signed by a retired or unknown release key", () => {
    const retired = updateErrorText({ code: "update_key_retired", params: { key_id: "0B0B0B0B0B0B0B0B" } });
    expect(retired).toBe(
      "The update is signed by a release key Batonly no longer uses, so it was ignored. Don't install it by hand; please report it.",
    );
    const unknown = updateErrorText({ code: "update_key_unknown", params: { key_id: "0B0B0B0B0B0B0B0B" } });
    expect(unknown).toBe(
      "The update is signed by a key this version of Batonly doesn't know, so it was ignored. If Batonly has announced a new release key, download the current version from https://batonly.ai/download and install it over this one.",
    );
    // The key ID is for the log, not the window.
    expect(retired).not.toContain("0B0B");
    expect(unknown).not.toContain("0B0B");
  });

  it("words a refused signing time", () => {
    expect(
      updateErrorText({ code: "update_signed_before_seen", params: { signed_at: 1794587655, newest_seen: 1794600000 } }),
    ).toBe(
      "The update offered is older than one this computer has already seen, so it was ignored. Try again later; if it keeps happening, please report it.",
    );
    expect(updateErrorText({ code: "update_signed_in_future", params: { signed_at: 1896000000, now: 1794600000 } })).toBe(
      "The update's signing date is later than this computer's clock allows, so it was ignored. Check the date and time settings.",
    );
  });

  it("words each manifest refusal by its code, without params, and never as the bare code (#878)", () => {
    const codes = [
      "update_signature_invalid",
      "update_version_mismatch",
      "update_wrong_channel",
      "update_outside_repository",
      "update_no_platform_entry",
    ];
    const texts = codes.map((code) => updateErrorText({ code, params: {} }));
    for (const [i, text] of texts.entries()) {
      expect(text, codes[i]).not.toContain("update_");
      expect(text, codes[i]).not.toMatch(/^Couldn't install/);
      expect(text, codes[i]).toMatch(/ignored|nothing was installed/);
    }
    expect(new Set(texts).size).toBe(codes.length);
  });

  it("names an unknown code and never shows an object", () => {
    expect(updateErrorText({ code: "something_new", params: {} })).toBe("Couldn't install the update: something_new");
    expect(updateErrorText(new Error("boom"))).toBe("boom");
    expect(updateErrorText(42)).toBe("42");
  });
});

describe("updateNoticeText", () => {
  it("words a changed release key and a damaged record, without showing key IDs", () => {
    const changed = updateNoticeText({
      code: "update_key_changed",
      params: { retired_key_id: "0B0B0B0B0B0B0B0B", trusted_key_id: "1C1C1C1C1C1C1C1C" },
    });
    expect(changed).toBe(
      "Batonly's release key was changed. Updates are signed with the new key from now on, and this computer no longer accepts the old one. Nothing to do.",
    );
    expect(changed).not.toMatch(/0B0B|1C1C/);
    expect(updateNoticeText({ code: "update_record_damaged", params: {} })).toMatch(/set aside and started again/);
  });

  it("words the stale warning with the day the newest release was signed (#878)", () => {
    const text = updateNoticeText({ code: "update_stale", params: { signed_at: Date.UTC(2026, 7, 1) / 1000 } });
    expect(text).toContain("signed on 2026-08-01, more than 90 days ago");
    expect(text).toContain("https://batonly.ai/download");
    // No usable date: still worded, without one.
    expect(updateNoticeText({ code: "update_stale", params: {} })).toMatch(/more than 90 days old/);
  });

  it("words the never-verified warning with the build date (#878)", () => {
    const text = updateNoticeText({ code: "update_never_verified", params: { built_at: Date.UTC(2026, 7, 1) / 1000 } });
    expect(text).toContain("built on 2026-08-01");
    expect(text).toContain("https://batonly.ai/download");
    expect(updateNoticeText({ code: "update_never_verified", params: {} })).toMatch(/more than 90 days old/);
  });

  it("dates a kept refusal by the check it is from (#878)", () => {
    const refused = { code: "update_outside_repository", params: {} };
    const at = Date.UTC(2026, 10, 20) / 1000;
    expect(refusedLine(refused, at)).toBe(`${updateErrorText(refused)} (From the check on 2026-11-20, by this computer's date.)`);
    expect(refusedLine(refused, null)).toBe(updateErrorText(refused));
    expect(refusedLine(refused, undefined)).toBe(updateErrorText(refused));
  });

  it("ignores a code it doesn't know", () => {
    expect(updateNoticeText({ code: "something_new", params: {} })).toBeNull();
  });
});

describe("unrepresentable backend timestamps never throw (#892)", () => {
  const bad: unknown[] = [Number.NaN, Infinity, -Infinity, 8.64e12 + 1, 1e300, null, undefined, "5", {}];
  it("isoDay gives null for them and a day for ordinary values", () => {
    for (const v of bad) expect(isoDay(v)).toBeNull();
    expect(isoDay(8.64e12)).not.toBeNull(); // the last representable instant
    expect(isoDay(-1)).toBe("1969-12-31");
    expect(isoDay(0)).toBe("1970-01-01");
  });
  it("every date line falls back instead of throwing", () => {
    const refused = { code: "update_outside_repository", params: {} };
    for (const v of bad) {
      expect(() => refusedLine(refused, v as number)).not.toThrow();
      expect(refusedLine(refused, v as number)).toBe(updateErrorText(refused));
      expect(upToDateText(v as number)).toBe("No newer version of Batonly has been seen.");
      expect(updateNoticeText({ code: "update_stale", params: { signed_at: v } })).toMatch(/more than 90 days old/);
      expect(updateNoticeText({ code: "update_never_verified", params: { built_at: v } })).toMatch(/more than 90 days old/);
    }
    expect(refusedLine(refused, -5)).toBe(updateErrorText(refused));
  });
});

describe("upToDateText", () => {
  const signed = Date.UTC(2026, 10, 20) / 1000;
  it("says when the newest release seen was signed, and how long ago", () => {
    const day = 86_400_000;
    expect(upToDateText(signed, signed * 1000 + 3 * day)).toBe(
      "No newer version of Batonly has been seen. The newest release this computer has seen was signed on 2026-11-20 (3 days ago).",
    );
    expect(upToDateText(signed, signed * 1000 + day)).toMatch(/\(1 day ago\)/);
    expect(upToDateText(signed, signed * 1000 + 1000)).toMatch(/\(today\)/);
    // A clock behind the signing time never says "-1 days".
    expect(upToDateText(signed, signed * 1000 - day)).toMatch(/\(today\)/);
  });

  it("is quiet when nothing was seen", () => {
    expect(upToDateText(null)).toBe("No newer version of Batonly has been seen.");
  });
});
