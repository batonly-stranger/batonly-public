import { describe, expect, it } from "vitest";
import { RELEASE_RUN_TITLE, wasReleased } from "./released.mjs";

const C = "a".repeat(40);
const OTHER = "b".repeat(40);
const run = (over: Record<string, unknown> = {}) => ({
  display_title: RELEASE_RUN_TITLE(C),
  conclusion: "success",
  path: ".github/workflows/friend-page-release.yml",
  html_url: "https://github.com/o/r/actions/runs/1",
  ...over,
});

/** A stand-in API: one answer per page, in order. */
function api(pages: { status?: number; body: unknown }[]) {
  const seen: string[] = [];
  const get = (async (url: string, init: { headers: Record<string, string> }) => {
    seen.push(url);
    expect(init.headers.authorization).toBe("Bearer t");
    const p = pages[seen.length - 1] ?? { body: { workflow_runs: [] } };
    return new Response(JSON.stringify(p.body), { status: p.status ?? 200 });
  }) as unknown as typeof fetch;
  return { get, seen };
}

const ask = (get: typeof fetch, commit = C) => wasReleased(commit, { repo: "o/r", token: "t", fetch: get });

describe("a roll back goes only to a released commit (C42)", () => {
  it("finds a successful release run named after the commit", async () => {
    const { get, seen } = api([{ body: { workflow_runs: [run({ display_title: RELEASE_RUN_TITLE(OTHER) }), run()] } }]);
    expect(await ask(get)).toEqual({ released: true, run: "https://github.com/o/r/actions/runs/1" });
    expect(seen[0]).toBe("https://api.github.com/repos/o/r/actions/workflows/friend-page-release.yml/runs?status=success&per_page=100&page=1");
  });

  it("refuses a commit no successful release run names", async () => {
    expect(await ask(api([{ body: { workflow_runs: [run({ display_title: RELEASE_RUN_TITLE(OTHER) })] } }]).get)).toEqual({ released: false });
    expect(await ask(api([{ body: { workflow_runs: [run({ conclusion: "failure" })] } }]).get)).toEqual({ released: false });
    expect(await ask(api([{ body: { workflow_runs: [run({ path: ".github/workflows/friend-page-deploy.yml" })] } }]).get)).toEqual({
      released: false,
    });
  });

  it("reads further pages", async () => {
    const full = Array.from({ length: 100 }, () => run({ display_title: RELEASE_RUN_TITLE(OTHER) }));
    const { get, seen } = api([{ body: { workflow_runs: full } }, { body: { workflow_runs: [run()] } }]);
    expect((await ask(get)).released).toBe(true);
    expect(seen).toHaveLength(2);
  });

  it("fails closed when the runs cannot be read", async () => {
    await expect(ask(api([{ status: 403, body: {} }]).get)).rejects.toThrow(/answered 403/);
    await expect(ask(api([{ body: { message: "x" } }]).get)).rejects.toThrow(/no workflow_runs list/);
    await expect(wasReleased(C, { repo: "o/r", token: "", fetch: api([]).get })).rejects.toThrow(/no token/);
    await expect(ask(api([]).get, "main")).rejects.toThrow(/40 lowercase hex/);
  });
});
