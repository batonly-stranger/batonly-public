import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { COPIES_WAITING_FIX } from "./checkWords";

// C94 (#1802): the fix the app says is the one `connector doctor` says (`copies_waiting_fix`), with its steady interval.
describe("COPIES_WAITING_FIX", () => {
  it("is the doctor's sentence, with the interval of the connector's retry", () => {
    const rust = readFileSync(new URL("../../../../crates/batonly-connector/src/daemon/doctor.rs", import.meta.url), "utf8");
    expect(rust).toContain('"Batonly tries again by itself every {} minutes. Run batonly connector service restart. Or, in the app, turn sharing off and then on again."');
    const mod = readFileSync(new URL("../../../../crates/batonly-connector/src/daemon/mod.rs", import.meta.url), "utf8");
    expect(mod).toContain("pub(crate) const COPIES_START_EVERY: Duration = Duration::from_secs(120);");
    expect(COPIES_WAITING_FIX).toBe(
      "Batonly tries again by itself every 2 minutes. Run batonly connector service restart. Or, in the app, turn sharing off and then on again.",
    );
  });
});
