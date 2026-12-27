<script lang="ts">
  // Sam's choice B (C44 follow-up): the honest warning for a subscription sign-in, with "Use an API key instead" and
  // "Continue" (Dee's words, `lib/subscriptionWarning.ts`). No tick box: "Continue" can be pressed at once, and pressing
  // it is the owner's answer. It replaced the own-devices screen and the stop on the first turn-on and in ShareAgain.
  import {
    SUBSCRIPTION_WARNING_TITLE,
    SUBSCRIPTION_WARNING_CONTINUE,
    SUBSCRIPTION_WARNING_USE_KEY,
    subscriptionWarningText,
  } from "../lib/subscriptionWarning";

  let {
    providers,
    busy,
    onContinue,
    onUseKey,
  }: { providers: string[]; busy: boolean; onContinue: () => void; onUseKey: () => void } = $props();
</script>

<section aria-labelledby="sub-warning-title" data-testid="sub-warning">
  <h3 id="sub-warning-title">{SUBSCRIPTION_WARNING_TITLE}</h3>
  <p data-testid="sub-warning-text">{subscriptionWarningText(providers)}</p>
  <div class="row-end">
    <button disabled={busy} onclick={onUseKey} data-testid="sub-warning-use-key">{SUBSCRIPTION_WARNING_USE_KEY}</button>
    <button class="primary" disabled={busy} onclick={onContinue} data-testid="sub-warning-continue">{SUBSCRIPTION_WARNING_CONTINUE}</button>
  </div>
</section>

<style>
  section {
    display: grid;
    gap: 10px;
  }
  h3,
  p {
    margin: 0;
  }
  .row-end {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
  }
</style>
