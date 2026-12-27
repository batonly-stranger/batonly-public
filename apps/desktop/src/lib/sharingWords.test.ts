import { describe, expect, it } from "vitest";
import { sharingReasonWords } from "./sharingWords";

const t = (reason: string | null, cause?: string) => {
  const reason_params: Record<string, string> = {};
  if (cause) reason_params.cause = cause;
  return { reason, reason_params, peer_name: "Studio" };
};

describe("sharingReasonWords", () => {
  it("says what happened and what to do, naming the device", () => {
    for (const r of ["grant_revoked", "grant_expired", "grant_unknown", "undelivered"]) {
      const s = sharingReasonWords(t(r))!;
      expect(s).toContain("Studio");
      expect(s).toMatch(/ask them|Ask them|Send it again/);
    }
  });

  it("is silent for an undelivered task with a cause, and for other reasons", () => {
    for (const cause of ["waited", "refused", "rotated"]) {
      expect(sharingReasonWords(t("undelivered", cause))).toBeNull();
    }
    expect(sharingReasonWords(t("approval_denied"))).toBeNull();
    expect(sharingReasonWords(t(null))).toBeNull();
  });
});
