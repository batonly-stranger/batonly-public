# C60 follow-up: usage-counts words (Refs #1461)

Sam approved Dee's words on 17 Dec (item 1210). The lists now match what the app sends after C60: `app_opened`, `sharing_on_day_7`, `update_installed` and `crash:panic`. Setup and pairing counts are no longer sent, so they are no longer listed.

- `docs/security/vitals-privacy-notice.md`, "Usage counts (beta)": first sentence ends "how the beta is used"; the first point of "What is sent" is gone and the second is the new short list.
- `apps/desktop/src/lib/vitals.ts`: the consent screen intro and list say the same. The old setup item is removed.
- No one is asked again: a shorter list narrows what they already agreed to, so there is no re-consent change.
- What the app sends is not changed. The site page is not touched (Dee gives Sam the text).

If the setup or pairing counts are ever sent again, these lists change first.
