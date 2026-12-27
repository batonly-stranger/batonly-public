<script lang="ts">
  import { onMount, type Component } from "svelte";
  import { api } from "./lib/api";
  import type { TermsStatus } from "./lib/types";
  import App from "./App.svelte";
  import TermsScreen from "./components/TermsScreen.svelte";

  // `Main` is for tests; the app is the app.
  let { Main = App }: { Main?: Component } = $props();

  // D4: until the current beta terms are accepted on this computer, the app
  // behind this is not mounted at all (the Rust side also refuses to start
  // its backend). A status that can't be read counts as not accepted.
  let status = $state<TermsStatus | "unread" | null>(null);
  onMount(() => {
    api.termsStatus().then(
      (s) => (status = s),
      () => (status = "unread"),
    );
  });
</script>

{#if status === null}
  <!-- Reading the answer from this computer. -->
{:else if status !== "unread" && status.accepted}
  <Main />
{:else}
  <TermsScreen version={status === "unread" ? "" : status.version} />
{/if}
