/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";

// Tauri expects a fixed port and no browser auto-open.
// https://v2.tauri.app/start/frontend/vite/
export default defineConfig(({ mode }) => ({
  plugins: [svelte()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: "127.0.0.1",
    watch: { ignored: ["**/src-tauri/**"] },
    // C46: the owner's window draws the friend's page's glove (src/components/OwnerGloves.svelte), and a test
    // compares its times with the page's. Tests also read the backend's pairing failure codes from its source
    // (src/lib/test-pair-codes.ts).
    fs: {
      allow: [
        ".",
        "../friend-page/src/glove",
        // The glove's tag shortens a long name through this one file (C33); it imports nothing.
        "../friend-page/src/list/owner-name.mjs",
        // "Use a friend's agent" (C53): the friend's page's list, card table and their pure modules, on the app's
        // own channel (lib/friendChannel.ts). Nothing of the page's key, store or relay.
        "../friend-page/src/list",
        "../friend-page/src/hands",
        "../friend-page/src/card",
        "../friend-page/src/place.mjs",
        "../friend-page/src/engine/wire.mjs",
        "../friend-page/src/engine/settings.mjs",
        "../friend-page/src/key/forget-view.mjs",
        "../friend-page/src/key/strings.mjs",
        "../friend-page/terms/release.json",
        ...(mode === "test" ? ["../../crates/batonly-client/src"] : []),
      ],
    },
  },
  build: {
    target: "es2022",
    sourcemap: false,
    // Each window has its own page (src-tauri/src/windows.rs): the main
    // window, the decision box and the sharing window (C47).
    rollupOptions: { input: { main: "index.html", decide: "decide.html", sharing: "sharing.html" } },
  },
  // Component tests mount the components in a DOM (happy-dom), which needs
  // Svelte's browser build; the app's own build is unchanged.
  resolve: mode === "test" ? { conditions: ["browser"] } : undefined,
  test: {
    include: ["src/**/*.test.ts", "scripts/**/*.test.mjs"],
  },
}));
