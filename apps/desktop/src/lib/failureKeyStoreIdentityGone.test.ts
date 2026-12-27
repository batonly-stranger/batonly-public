// C89 (#1777; Dee, 17 Dec, word for word): the key store works and no longer holds this device's identity. Mac and
// Windows have their own words; neither names a file or folder, says "delete" or "pair again".

import { describe, expect, it } from "vitest";
import { failureDetails, failureFor } from "./failure";

const STEP = "then press “Check again”. Otherwise tell us with “Send feedback” in Settings.";
const MAC = `Batonly's keys are gone from your Mac's keychain, so sharing can't start. If you have a backup of your keychain, put it back, ${STEP}`;
// The app window's box has "Copy details" only: Dee's own step for it (17 Dec).
const OWN_STEP = "Then quit Batonly and open it again. If this box comes back, press “Copy details” and tell us with “Send feedback” in Settings.";
const APP_MAC = `Batonly's keys are gone from your Mac's keychain, so sharing can't start. If you have a backup of your keychain, put it back. ${OWN_STEP}`;
const APP_WINDOWS = `Batonly's keys are gone from Windows Credential Manager, so sharing can't start. If you have a backup of Credential Manager, put it back. ${OWN_STEP}`;
const WINDOWS = `Batonly's keys are gone from Windows Credential Manager, so sharing can't start. If you have a backup of Credential Manager, put it back, ${STEP}`;

describe("key_store_identity_gone", () => {
  it("says Dee's Mac words on a Mac and her Windows words on Windows", () => {
    expect(failureFor("key_store_identity_gone", { platform: "mac" }).cause).toBe(MAC);
    expect(failureFor("key_store_identity_gone", { platform: "windows" }).cause).toBe(WINDOWS);
  });

  it("is under Sharing couldn't start, with the screen's Check again", () => {
    const f = failureFor("key_store_identity_gone", { platform: "mac", fix: "check_again" });
    expect(f.title).toBe("Sharing couldn't start");
    expect(f.fix).toEqual({ action: "check_again", label: "Check again" });
    expect(f.code).toBe("key_store_identity_gone");
  });

  it("the app's own window has the same words and Copy details only", () => {
    for (const [platform, words] of [["mac", APP_MAC], ["windows", APP_WINDOWS]] as const) {
      const f = failureFor("app_key_store_identity_gone", { platform });
      expect(f.cause).toBe(words);
      expect(f.fix).toEqual({ action: "copy_details", label: "Copy details" });
      expect(failureDetails(f.code)).toBe("Batonly stopped at: app_key_store_identity_gone");
    }
  });

  it("names no file or folder and does not say delete or pair again", () => {
    for (const platform of ["mac", "windows"] as const) {
      for (const code of ["key_store_identity_gone", "app_key_store_identity_gone"]) {
        expect(failureFor(code, { platform }).cause, `${code} ${platform}`).not.toMatch(/delete|key-location|folder|directory|\.key|pair again|re-pair/i);
      }
    }
  });

  it("the app window's step never offers a button it does not have", () => {
    for (const platform of ["mac", "windows"] as const) expect(failureFor("app_key_store_identity_gone", { platform }).cause).not.toContain("Check again");
  });

  it("a Windows user agent gets the Windows words, any other the Mac words", () => {
    const real = navigator.userAgent;
    try {
      Object.defineProperty(navigator, "userAgent", { value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WebView2", configurable: true });
      expect(failureFor("key_store_identity_gone").cause).toBe(WINDOWS);
      Object.defineProperty(navigator, "userAgent", { value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit", configurable: true });
      expect(failureFor("key_store_identity_gone").cause).toBe(MAC);
    } finally {
      Object.defineProperty(navigator, "userAgent", { value: real, configurable: true });
    }
  });

  it("without a platform it reads the window's: Windows only when the user agent says so", () => {
    expect(failureFor("key_store_identity_gone").cause).toBe(/Windows/i.test(navigator.userAgent) ? WINDOWS : MAC);
  });
});
