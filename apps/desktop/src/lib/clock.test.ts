import { describe, expect, it } from "vitest";
import { clockBanner, onWindows } from "./clock";

describe("the clock banner words", () => {
  it("are exactly the copy catalogue's clock_off text (drift fails here)", () => {
    expect(clockBanner({ clock_off: true }, false)).toEqual({
      title: "This computer's clock is wrong",
      body: 'Nothing can be sent until the time is right. Turn on "Set time automatically" in your computer\'s date and time settings.',
    });
    expect(clockBanner({ clock_off: true }, true)?.body).toBe(
      'Nothing can be sent until the time is right. Turn on "Set time automatically" in Settings, Time & language.',
    );
  });
  it("shows the catalogue words only for an explicit clock_off", () => {
    const b = clockBanner({ clock_off: true }, false);
    expect(b?.title).toBe("This computer's clock is wrong");
    expect(b?.body).toContain("Set time automatically");
    expect(b?.body).toContain("date and time settings");
  });
  it("names the Windows path on Windows", () => {
    expect(clockBanner({ clock_off: true }, true)?.body).toContain("Settings, Time & language");
  });
  it("shows nothing for false, absent, null or a value that is not true", () => {
    expect(clockBanner({ clock_off: false }, false)).toBeNull();
    expect(clockBanner({}, false)).toBeNull();
    expect(clockBanner(null, false)).toBeNull();
    expect(clockBanner(undefined, false)).toBeNull();
    expect(clockBanner({ clock_off: "true" }, false)).toBeNull();
    expect(clockBanner({ clock_off: 1 }, false)).toBeNull();
  });
  it("tells Windows from the user agent", () => {
    expect(onWindows("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")).toBe(true);
    expect(onWindows("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")).toBe(false);
  });
});
