<script lang="ts">
  // The `sharing` window (C47 part C, #1448; N10). It shows what `main` asked for when it opened (`sharing_view`, a
  // closed list): the AI key box (C16 part 2, `AiKeyBox`) in the form asked for, saved with one press and no system
  // question, because only this window may save it; or the six-word switch (C15), which only this window may turn off;
  // or "What should your agent offer?" (C44, `OfferScreen`), or "Share your agent" (C44 part 3b, `ShareStart`), whose
  // one button turns sharing on first and then shows the offer screen. It shows nothing a friend wrote, and it does not listen to
  // the app's events. The web search box (C63) comes here later.
  import { onMount } from "svelte";
  import { api, type SharingView } from "../lib/api";
  import AiKeyBox from "./AiKeyBox.svelte";
  import OfferScreen from "./OfferScreen.svelte";
  import ShareStart from "./ShareStart.svelte";
  import SixWordsSwitch from "./SixWordsSwitch.svelte";

  let {
    done = (saved: boolean) => api.sharingKeyDone(saved),
    view = () => api.sharingView(),
    openPage = (page: "keys" | "terms") => api.sharingOpenPage(page),
    given = null,
  }: {
    done?: (saved: boolean) => Promise<void>;
    view?: () => Promise<SharingView>;
    openPage?: (page: "keys" | "terms") => Promise<void>;
    /** Tests only: what to show, given rather than read. */
    given?: SharingView | null;
  } = $props();

  // Until Rust's answer is read, nothing.
  // svelte-ignore state_referenced_locally
  let shown = $state<SharingView | null>(given);
  // svelte-ignore state_referenced_locally
  let limit = $state<string | null>(given?.cardLimitUsd ?? null);

  onMount(() => {
    if (shown !== null) return;
    void Promise.resolve()
      .then(() => view())
      .then((v) => {
        shown = { ...v, view: v.view === "six_words" || v.view === "offer" || v.view === "turn_on" ? v.view : "key" };
        limit = v.cardLimitUsd;
      })
      .catch(() => {
        // Rust's answer could not be read: the setup's Save form for Hermes (the only one a setup asks for), with no
        // figure.
        shown = { view: "key", form: "save", runtime: "hermes", cardLimitUsd: "" };
        limit = null;
      });
  });
</script>

<main class="sharing" data-testid="sharing-window">
  {#if shown?.view === "turn_on"}
    <!-- C108: Rust's askNow is used by this first showing only; leaving the screen drops it, so coming back presses nothing. -->
    <ShareStart askAtOnce={shown.askNow === true} onOn={() => (shown = shown ? { ...shown, view: "offer", askNow: false } : shown)} />
  {:else if shown?.view === "offer"}
    <OfferScreen
      cardLimitUsd={limit}
      {openPage}
      onNeedsTurnOn={() => (shown = shown ? { ...shown, view: "turn_on", askNow: false } : shown)} />
  {:else if shown?.view === "six_words"}
    <SixWordsSwitch inSharing />
  {:else if shown}
    <AiKeyBox form={shown.form} runtime={shown.runtime ?? "hermes"} cardLimitUsd={limit} onDone={(saved) => void done(saved)} {openPage} />
  {/if}
</main>

<style>
  .sharing {
    padding: 16px;
  }
</style>
