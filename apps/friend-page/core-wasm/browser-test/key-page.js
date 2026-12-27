// Runs one step of key-checks.js in this browser (C32, #1433); run.mjs loads this page once per step, in one
// browser context, and reads window.__results. The real IndexedDB, Web Locks and storage.
import * as key from "./key-checks.js";
import { forgetMarked, openStore, setForgetMark } from "../../src/key/store.mjs";
import { wipeBrowser } from "../../src/key/wipe.mjs";

const files = { ship: "../../src/lib/core/batonly_core.wasm" };
const load = async (name) => {
  const r = await fetch(files[name]);
  if (!r.ok) throw new Error(`${files[name]}: ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
};
const env = {
  load,
  openStore,
  wipe: () => wipeBrowser(),
  locks: navigator.locks,
  scratch: { get: (k) => localStorage.getItem(k), set: (k, v) => localStorage.setItem(k, v) },
  dbNames: async () => (await indexedDB.databases()).map((d) => d.name),
  localCount: () => localStorage.length,
  setMark: () => setForgetMark(),
  marked: () => forgetMarked(),
};

const params = new URLSearchParams(location.search);
const stepName = params.get("step");
const tab = params.get("tab") || "";
const results = [];
const check = (name, ok, note) => results.push(note ? { name, ok: !!ok, note } : { name, ok: !!ok });
const status = document.getElementById("status");

async function main() {
  switch (stepName) {
    case "make": return key.stepMake(env, check);
    case "reload": return key.stepReload(env, check);
    case "race": window.__got = await key.stepRace(env, check, tab); return undefined;
    case "watch": {
      const { friendKey, gone } = await key.stepWatch(env);
      window.__gone = false;
      gone.then(() => { window.__gone = true; });
      // For run.mjs's diagnostics only: what this tab knows.
      window.__watchState = () => ({ forgotten: friendKey.forgotten });
      // Called by run.mjs after another tab forgot.
      window.__afterGone = async () => {
        const out = [];
        const c = (name, ok) => out.push({ name, ok: !!ok });
        c("watch: this tab was told, and dropped its keys", friendKey.forgotten);
        c("watch: a later open is refused", (await friendKey.open({ envelope: "{}", paired: [] }).then(() => "ok", key.codeOf)) === "key.forgotten");
        c("watch: this tab cannot bring the store back", (await openStore({ create: false })) === null);
        c("watch: still no database", !(await env.dbNames()).length);
        return out;
      };
      return undefined;
    }
    case "forget": return key.stepForget(env, check);
    case "after": return key.stepAfter(env, check);
    case "forget-cut": return key.stepForgetCut(env, check);
    case "mark": return key.stepMark(env, check);
    case "start": return key.stepStart(env, check, params.get("after") || "");
    default: throw new Error(`unknown step ${stepName}`);
  }
}

main().then(
  () => {
    window.__results = results;
    status.textContent = `${stepName}: ${results.filter((r) => r.ok).length} of ${results.length}`;
  },
  (e) => {
    window.__results = [...results, { name: `${stepName} stopped: ${e && e.message}`, ok: false }];
    status.textContent = "stopped";
  },
);
