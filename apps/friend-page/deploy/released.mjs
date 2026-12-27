// Was this commit released before? (C42, #1443: roll back only to a released
// commit.) Every run of .github/workflows/friend-page-release.yml is named
// after the commit it releases (`run-name`, RELEASE_RUN_TITLE below), so a
// commit was released when a run of that workflow, with exactly that name,
// ended in success.
//
//   GH_TOKEN=... GITHUB_REPOSITORY=owner/repo node deploy/released.mjs <commit>
//     Exits 0 only when such a run is found. Any failure to read the runs
//     (no token, an error answer, a page that is not the expected shape)
//     exits 1: it fails closed. The token needs `actions: read` only.

import { fileURLToPath } from "node:url";

export const WORKFLOW = "friend-page-release.yml";

/** @param {string} commit */
export const RELEASE_RUN_TITLE = (commit) => `Friend page release ${commit}`;

/**
 * @param {string} commit 40 lowercase hex characters
 * @param {{ repo: string, token: string, fetch?: typeof fetch }} options
 * @returns {Promise<{ released: boolean, run?: string }>} throws when the runs cannot be read
 */
export async function wasReleased(commit, { repo, token, fetch: get = fetch }) {
  if (!/^[0-9a-f]{40}$/.test(commit)) throw new Error("commit must be 40 lowercase hex characters");
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) throw new Error("GITHUB_REPOSITORY is not owner/repo");
  if (!token) throw new Error("no token to read the release runs with");
  const title = RELEASE_RUN_TITLE(commit);
  for (let page = 1; page <= 50; page++) {
    const url = `https://api.github.com/repos/${repo}/actions/workflows/${WORKFLOW}/runs?status=success&per_page=100&page=${page}`;
    const res = await get(url, {
      headers: { accept: "application/vnd.github+json", authorization: `Bearer ${token}`, "x-github-api-version": "2022-11-28" },
    });
    if (res.status !== 200) throw new Error(`reading the release runs answered ${res.status}`);
    const body = /** @type {{ workflow_runs?: unknown }} */ (await res.json());
    const runs = body?.workflow_runs;
    if (!Array.isArray(runs)) throw new Error("the release runs answer has no workflow_runs list");
    for (const r of /** @type {{ display_title?: unknown, conclusion?: unknown, path?: unknown, html_url?: unknown }[]} */ (runs)) {
      if (
        r.display_title === title &&
        r.conclusion === "success" &&
        (r.path === `.github/workflows/${WORKFLOW}` || String(r.path).startsWith(`.github/workflows/${WORKFLOW}@`))
      ) {
        return { released: true, run: String(r.html_url ?? "") };
      }
    }
    if (runs.length < 100) return { released: false };
  }
  throw new Error("too many release runs to read");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const commit = process.argv[2] ?? "";
  try {
    const { released, run } = await wasReleased(commit, { repo: process.env.GITHUB_REPOSITORY ?? "", token: process.env.GH_TOKEN ?? "" });
    if (!released) {
      console.error(`error: no successful ${WORKFLOW} run released ${commit}; roll back only to a released commit`);
      process.exit(1);
    }
    console.log(`ok: ${commit} was released (${run})`);
  } catch (e) {
    console.error(`error: could not tell whether ${commit} was released: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
}
