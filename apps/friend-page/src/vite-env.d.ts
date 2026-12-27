/// <reference types="svelte" />
/// <reference types="vite/client" />

declare const __BATONLY_TARGET__: {
  name: "test" | "production" | "custom";
  origin: string;
  relay: string;
  fileStore: string;
};
