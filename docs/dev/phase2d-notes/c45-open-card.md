# C45: opening a card (#1446), notes

What the screen builds and the readings it took. The design is the issue's acceptance lines and Dee's words (her answers of 15 Dec to the builder's questions); this page records only what the code had to decide.

## What is built

- **The way in.** On "What should your agent offer?", the name of an offerable skill switched on, with a chevron after it, opens its card in the `sharing` window, in place of the screen (`OfferCard.svelte`). A screen reader hears "Open the card for <name>". A skill switched off, greyed out or "Can't be offered" has no chevron and does not open; nor does one whose card the app could not read. "What your agent offers" goes back, and the focus returns to the name.
- **The card's name** is the one a friend's list shows: the label the sentence is drafted from (the `AgentSkill` name, the skill ID for a skill switched on since the connector started). `skill.list` now gives it in each card (`name`); the app shows the skill's name instead when it is over 64 characters or has a character the sentence's rule refuses.
- **The sentence with gaps**: one box per part, fixed words and gaps (a gap's box is dashed and holds its hint). Leaving a changed box saves the whole sentence (`offer_card_sentence`, `card.sentence_set` with the yes); there is no Save button. A box of fixed words left exactly empty is taken out (one holding spaces is kept). A gap's starting word (`word`) is kept as it was; this screen does not change it. "Batonly wrote this from your skill. Change any word." shows only while the sentence is Batonly's draft. Going back to the draft is left out (Dee: the owner can change any word back by hand).
- **Saving** never wipes what is being typed: the boxes take the connector's sentence only while they hold no unsaved change, and a box left while a save or the file switch runs is saved after it.
- **Failures**, in Dee's words: the four causes a sentence can't be used for are told apart in Rust before anything is sent (`offer::sentence_to_save`), anything else card.md's rule refuses gets the general line; another failure says the sentence wasn't saved, with "Try again". A file switch that fails goes back to where the connector has it (read again; if that read fails too, to where it was). A card that can't be read shows only its line, "Try again" and the back link.
- **"Friends can add a file"**, on to start. The connector keeps a card's file off until it is set (C25), so the app sets it: a skill switched on in `sharing` gets `card.files_on` with `start` right after `skill.switch_on`, with the same press as its yes (`Switch::files_to_start`). With `start` the connector turns the file on only while the card's file switch was never set (`CardSetting::files_set`, `owner_skills::start_card_files`; a card stored before C45, without `files_set`, counts as set, so an owner's earlier off stays off): an owner who switched it off keeps it off when the skill is switched off and on again, or withdrawn as changed and switched on again. If that op fails the skill stays on with its file off, and the card shows it so. A skill switched on from the terminal keeps the connector's own default, off.
- **What your friend sees**: the card's name on a row like the friend's button (`card-row-button`), which can't be pressed, as the list shows it (the list shows a card's title only, C33).
- **Not on this screen**: the lookup switch (one switch for the whole agent, C44), and the line about how a skill is worded (said once, on the sharing screen, C44).

## Readings

- **The file line.** #1446 gives "A text document, used for this card only"; the design note (part 2, section 8) gives "A text document of up to about 5 pages, used for this card only." Dee (15 Dec): the note's line, with its full stop, is the later text. It is true by C3 and C25: text documents only, at most 16,384 bytes.
- **No terms gate on the sentence.** Changing a card's words widens nothing (the card is already offered), so `offer_card_sentence` is not behind the terms gate; it is the `sharing` window's only, and the connector's `card.sentence_set` needs the yes (`Dialog`).

## Tests

- `offer::tests`: a card reaches the window only as its name, sentence and two switches; the file switch widens on, narrows off and starts on with its skill; each cause of a sentence is told apart. `Switch::op` marks the file switch on as widening, which `offer_switch` puts behind the terms gate; `the_terms_gate_refuses_a_switch_that_widens` calls it through Tauri and sees `terms_not_accepted`.
- `windows::tests`: `offer_card_sentence` is refused to the other windows and reaches `sharing`; it answers nothing a friend wrote.
- `offerCard.svelte.test.ts`: the way in, every line in Dee's words, saving on leaving a box, each failure, the back link and the focus, text only.
- `owner_skills_ops::tests::the_drafted_sentence_and_the_owners_change`: `skill.list`'s card carries its name.
- `owner_skills_ops::tests::files_c25::card_files_start_never_overrides_the_owners_choice`: `start` turns a never-set file on and leaves an owner's off as it is.
- `owner_skills_ops::tests::files_c25::a_record_from_before_c45_keeps_the_owners_file_switch`: a card stored before C45 counts as set.
