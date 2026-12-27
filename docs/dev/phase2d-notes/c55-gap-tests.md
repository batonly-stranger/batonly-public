# C55 gap tests: Turn sharing on and Copy invite link (#1456)

Pass is covered in the C53 Pass PR; this file is for the other two buttons.

`apps/desktop/src/components/appViewGaps.svelte.test.ts` mounts the real components with what the app's web view
lacks taken away: no `crypto.randomUUID`, `window.isSecureContext` false, no `navigator.clipboard`. Only the calls
that go to the app's own code (`shareFlowApi`, `api.offerInvite*`) are replaced.

| Button | Component | Result with the web view's gaps |
| --- | --- | --- |
| Turn sharing on (switched-off share) | `ShareAgain.svelte`, `again-confirm` | `keepSharing(true)` is called, no error shown |
| Turn sharing on (approvals window) | `ApprovalsDialog.svelte`, `turn-on` | the app's `onTurnOn` is called once |
| Copy invite link | `OfferCopy.svelte`, `offer-copy-invite` | link is made; with no clipboard the existing `COPY_FAILED` line shows, nothing is copied, nothing thrown; with a clipboard it copies |

No button failed in this setup, so no production code is changed (not security-sensitive: tests and this note only).
The press of "Turn sharing on" in the approvals window ends in the app's own handler in `App.svelte`; that handler is
not mounted here.
The Windows "already lent" box of Copy invite link (`onLent`) is not exercised here: every facts answer has `windows: false`.
