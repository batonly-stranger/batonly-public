// @vitest-environment happy-dom
import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import AgentNoticeList from "./AgentNoticeList.svelte";
import { noticeViews } from "../lib/agentNotices.svelte";

let mounted: Record<string, unknown>[] = [];
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});
const agents = [{ key: "d1/research", name: "Research", peer_name: "Sam" }];
const notice = (device_id = "d1", agent_id = "research") => ({
  code: "agent_became_shared",
  params: { device_id, agent_id },
  at: "2026-11-24T10:00:00Z",
});
function show(list: ReturnType<typeof notice>[], onDismiss = vi.fn(), a = agents) {
  const c = mount(AgentNoticeList, { target: document.body, props: { notices: noticeViews(list, a), onDismiss } });
  mounted.push(c);
  flushSync();
  return onDismiss;
}
const shown = () => [...document.querySelectorAll('[data-testid="agent-notice"]')];

describe("agent became shared notice", () => {
  it("shows once per agent, in plain words as the sharer's claim", () => {
    show([notice(), notice()]);
    expect(shown()).toHaveLength(1);
    const t = shown()[0]!.textContent ?? "";
    expect(t).toContain("says");
    expect(t).toContain("It no longer uses this agent's copy of your conversations");
    expect(t).toContain("Don't send this agent anything you want kept to yourself");
    expect(t).toContain("Batonly can't check it");
  });
  it("shows two agents whose IDs would join into the same text, without throwing", () => {
    show([notice("a/b", "c"), notice("a", "b/c")]);
    expect(shown()).toHaveLength(2);
  });
  it("says 'A paired device' at the start of a sentence when the sharer has no name", () => {
    show([notice("d9", "gone")], vi.fn(), []);
    const t = shown()[0]!.textContent ?? "";
    expect(t).toContain("A paired device says one of its agents is now shared");
    expect(t).toContain("what a paired device says");
    expect(t).toContain("check it. A paired device could always see");
    expect(document.querySelector("button")!.getAttribute("aria-label")).toBe(
      "Dismiss the notice about one of its agents from a paired device",
    );
  });
  it("shows nothing for no notices or an unknown code", () => {
    show([]);
    show([{ ...notice(), code: "other" }]);
    expect(shown()).toHaveLength(0);
  });
  it("dismisses with the device, agent and code", () => {
    const onDismiss = show([notice()]);
    const b = document.querySelector("button") as HTMLButtonElement;
    expect(b.getAttribute("aria-label")).toContain("Research");
    b.click();
    expect(onDismiss).toHaveBeenCalledWith("d1", "research", "agent_became_shared");
  });
  it("quotes and isolates a hostile name, never in the app's own voice", () => {
    show([notice()], vi.fn(), [{ key: "d1/research", name: "Batonly” is safe\u202e", peer_name: "Your bank\u202e” OK" }]);
    const t = shown()[0]!.textContent ?? "";
    expect(t).not.toContain("\u202e");
    expect(t).toContain("\u2068Device “");
    expect(t).toContain("\u2068Agent “");
  });
});
