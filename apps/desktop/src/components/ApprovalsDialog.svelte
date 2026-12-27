<script lang="ts">
  import { escapeCloses } from "../lib/sheet";
  import { onMount, untrack } from "svelte";
  import CopyDetailsLine from "./CopyDetailsLine.svelte";
  import { api } from "../lib/api";
  import {
    approvalRequest,
    asRefusal,
    BROKEN,
    CHANGED_NOTE,
    contentsNote,
    emptyMessage,
    fromWords,
    kindWords,
    markersNote,
    messageHeading,
    moreLine,
    NO_QUESTION,
    NO_VIEW,
    nothingLine,
    notReadyLine,
    partHeading,
    questionMissing,
    refusalWords,
    TURN_ON_BUTTON,
    RESUME_WORDS,
    resumeAnswer,
    codeSpans,
    sizeLine,
    UNSEEN_HEAD,
    unseenLine,
  } from "../lib/approval";
  import { NO_FACTS, connKey, pressed, refused, resumeAnswered, resumePressed, windowLines, type WindowFacts } from "../lib/approvalsWindow";
  import { extractionNote } from "../lib/extractionFlag";
  import { bytes, drawnTall, quotedDevice, shortId, shownName, timeLeft } from "../lib/format";
  import { fresh, keepRows, pause, type Row } from "../lib/steady";
  import type { ApprovalsState, ApprovalView } from "../lib/types";

  let {
    info,
    onClose,
    onRefresh,
    onTurnOn,
    note = null,
  }: {
    info: ApprovalsState | null;
    onClose: () => void;
    /** Read the waiting requests again now (a decision was refused because one changed). */
    onRefresh?: () => void;
    /** #1315: the app's own way to turn sharing on ("Share an agent from this computer"), after this window closes. */
    onTurnOn?: () => void;
    /** Said at the top: why the last "Turn sharing on" did not open the sharing screens (#1326). */
    note?: string | null;
  } = $props();

  // #1326 r5: the lines that depend on the connector are derived, never stored (one exception, which can't go stale:
  // `info.problem`, shown straight from the state now). The window keeps only facts (what
  // was pressed, what came back, and `epoch`, the connector state it was about) and `windowLines` says what shows.
  // `epoch` goes up each time the connector's running or problem changes, so a fact from before is about a state
  // that no longer holds and its line goes by itself.
  let facts = $state<WindowFacts>(NO_FACTS);
  let epoch = $state(0);
  let lastKey = untrack(() => connKey(info));
  $effect(() => {
    const k = connKey(info);
    if (k === lastKey) return;
    lastKey = k;
    untrack(() => epoch++);
  });
  // The app's "can't open now" line (`note`) answers this window's last "Turn sharing on" press, or its opening (the
  // app opens it again with the line when the sharing screens did not open): a fact about the state then.
  let turnOnAt = $state(0);
  function turnOn() {
    turnOnAt = epoch;
    onTurnOn?.();
  }

  let resumes = 0;
  // C51: the code of a failed "Resume sharing", for "Copy details" under the line that says to copy them.
  let resumeCode = $state("resume_failed");
  async function resume() {
    if (facts.resume !== null && facts.resume.answer === null) return;
    const id = ++resumes;
    facts = resumePressed(facts, epoch, id);
    let failure: unknown | null = null;
    try {
      await api.connectorResume();
    } catch (e) {
      failure = e;
      resumeCode = typeof e === "object" && e !== null && "code" in e ? String((e as { code: unknown }).code) : "resume_failed";
    }
    facts = resumeAnswered(facts, resumeAnswer(failure), id);
    onRefresh?.();
  }

  let dialog: HTMLDialogElement;
  let busy = $state<string | null>(null);
  // What one request is remembered by: its view, the connector's name for
  // exactly what is shown. A task can wait more than once (its start, an
  // answer, the agent's own request), each time with another view, and
  // nothing decided, opened or said about one carries over to the next.
  const keyOf = (a: ApprovalView) => a.view || a.task_id;
  // Per request: what B's decision came to. Why one failed is a fact (`facts.refusals`); its line is derived.
  let done = $state<Record<string, string>>({});
  // What ended a task, from a refusal that canceled it: kept for the row that stays after the task leaves the list.
  // Only those refusals, so a passing one ("busy, try again") is never shown for another reason the task went.
  let endedBy = $state<Record<string, string>>({});
  let now = $state(Date.now());

  // The rows, in the order they first appeared. While the dialog is open a
  // row never moves and never goes away: a task the connector no longer
  // lists (decided, withdrawn, past its deadline) stays where it was,
  // marked, and a new one goes to the end. So a button is never replaced
  // by another task's under the pointer.
  let rows = $state<Row<ApprovalView>[]>([]);
  // The buttons pause when the dialog opens and whenever a row that is
  // shown changes (it went, or its outcome or an error came back, or it
  // was opened in full, or its request became another one): what comes
  // after it moves then.
  let settling = $state(true);
  const settle = pause((p) => (settling = p));
  // A row that just appeared at the end moves no other row: only its own
  // buttons pause, and a press half given on another row stands.
  let justAdded = $state(new Set<string>());
  const added = fresh((keys) => (justAdded = keys));
  // A long request: what B opened in full, per request (everything the
  // window draws of it, as one text). A request that is not the one B
  // opened counts as not opened.
  let opened = $state<Record<string, string>>({});
  // A request the row count takes as short: what was drawn and measured to
  // fit in the rows of a short request, per task. One not measured (yet,
  // or because it can't be), or measured taller, is long: it is opened in
  // full before it can be approved. Characters can't say how tall their
  // glyphs are drawn; the drawn height can.
  let fits = $state<Record<string, string>>({});
  function measured(el: HTMLElement, given: { id: string; text: string; whole: boolean }) {
    let now = given;
    const check = () => {
      // Only with the whole request in the element (not a long request's preview).
      if (!now.whole) return;
      if (!drawnTall(el)) {
        if (fits[now.id] !== now.text) fits[now.id] = now.text;
      } else if (fits[now.id] !== undefined) {
        delete fits[now.id];
      }
    };
    check();
    // Again whenever the box is laid out anew (the window's width changed).
    const watch = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(check);
    watch?.observe(el);
    window.addEventListener("resize", check);
    return {
      update(next: { id: string; text: string; whole: boolean }) {
        now = next;
        check();
      },
      destroy() {
        watch?.disconnect();
        window.removeEventListener("resize", check);
      },
    };
  }
  // Views that took the place of another one B was reading, in the same row.
  let changed = $state<Record<string, true>>({});
  $effect(() => {
    const items = info?.items ?? [];
    untrack(() => {
      const before = new Map(rows.filter((r) => !r.gone).map((r) => [r.item.task_id, keyOf(r.item)]));
      const next = keepRows(rows, items, (a) => a.task_id);
      rows = next.rows;
      added.add(next.added);
      for (const r of next.rows) {
        const was = before.get(r.item.task_id);
        if (r.gone || was === undefined || was === keyOf(r.item)) continue;
        // Another request than the one B was reading (not one B decided,
        // whose task now waits again): say so. Nothing said or half
        // decided about the old one is kept, since all of it goes by view.
        if (done[was] === undefined) changed[keyOf(r.item)] = true;
      }
      if (next.changed) {
        // The pause starts over.
        settle.touch();
      }
    });
  });

  // Every connector-dependent line, from the state now and the facts (windowLines).
  const lines = $derived(
    windowLines(
      { running: info ? info.running : null, problem: !!info?.problem, epoch },
      { ...facts, turnOnNote: note ? { text: note, at: turnOnAt } : null },
      rows.map((r) => ({ key: keyOf(r.item) })),
      { turnOn: onTurnOn !== undefined },
    ),
  );

  let heading: HTMLHeadingElement;
  onMount(() => {
    dialog.showModal();
    // The keyboard starts on the heading, never on a button of a row.
    heading.focus();
    settle.touch();
    const t = setInterval(() => (now = Date.now()), 5_000);
    return () => {
      clearInterval(t);
      settle.stop();
      added.stop();
    };
  });

  // A card in B's hand has one button, "Open": the decision is made in the box, the app's own window that shows this
  // card alone (C47, N10). This window decides nothing.
  async function openBox(a: ApprovalView) {
    const key = keyOf(a);
    busy = a.task_id;
    facts = pressed(facts, key);
    delete endedBy[key];
    try {
      await api.cardBoxOpen(a.task_id);
    } catch (e) {
      const why = asRefusal(e);
      const refusal = refusalWords(why);
      facts = refused(facts, key, { code: why.code, text: refusal.text, at: epoch });
      if (refusal.action === "gone") {
        if (refusal.ended) endedBy[key] = refusal.text;
        onRefresh?.();
      }
    } finally {
      busy = null;
      // The row shows an error now, and may be taller.
      settle.touch();
    }
  }

  // B opened a long request in full: the rows after it move down.
  function open(a: ApprovalView, text: string) {
    opened[keyOf(a)] = text;
    settle.touch();
  }

  function expired(a: ApprovalView): boolean {
    return !!a.deadline && timeLeft(a.deadline, now) === null;
  }
</script>

<!-- A sentence with `commands` set apart as code, not shown with their backticks. -->
{#snippet spans(text: string)}{#each codeSpans(text) as part, i (i)}{#if part.code}<code>{part.text}</code>{:else}{part.text}{/if}{/each}{/snippet}

<dialog class="sheet" onkeydown={escapeCloses} bind:this={dialog} onclose={onClose} oncancel={(e) => { if (busy !== null) e.preventDefault(); }}>
  <div class="body">
    <h2 tabindex="-1" bind:this={heading}>Waiting for your approval</h2>
    <p class="help">
      Someone you shared an agent with sent something for a skill you set to <em>ask</em>. Your agent gets it only if
      you approve. If you don't answer in time, it is refused.
    </p>

    <!-- Every line here that depends on the connector comes from `lines` (windowLines, #1326 r5), but for
         `info.problem`, which is shown as the state says it now. -->
    {#if lines.note}<p class="warn" role="alert" data-testid="approvals-note">{lines.note}</p>{/if}
    {#if lines.resume}
      <!-- The row says why; this is only the way back, so nothing is said twice. -->
      <div class="warn" data-testid="paused">
        <button disabled={lines.resume === RESUME_WORDS.working} onclick={() => void resume()} data-testid="resume">{lines.resume}</button>
      </div>
    {/if}
    {#if lines.resumeLine}<p class="muted" role="status" data-testid="resumed">{lines.resumeLine}</p>{/if}
    {#if lines.resumeLine === RESUME_WORDS.failed}<CopyDetailsLine code={resumeCode} testid="resume-copy-details" />{/if}

    {#if info?.problem}
      <p class="warn" role="alert">{info.problem}</p>
    {:else if lines.notice}
      <div class="warn" role="status" data-testid="not-running">
        <p>{lines.notice.line}{lines.notice.words ? ` ${lines.notice.words}` : ""}</p>
        {#if lines.notice.turnOn && onTurnOn}
          <!-- The app decides first, and closes this window only when the sharing screens can open (#1326 r2):
               a close here would clear the "can't open now" line set in the same press. -->
          <button onclick={turnOn} data-testid="turn-on">{TURN_ON_BUTTON}</button>
        {/if}
      </div>
    {/if}

    {#if rows.length === 0 && !info?.problem}
      <p class="muted">Nothing is waiting for you.</p>
    {/if}

    {#each rows as row (row.item.task_id)}
      {@const a = row.item}
      {@const key = keyOf(a)}
      {@const req = approvalRequest(a)}
      {@const words = kindWords(a.kind)}
      {@const who = quotedDevice(a.requester_name)}
      {@const long = req.long || fits[key] !== req.text}
      {@const whole = !long || opened[key] === req.text}
      {@const rowPaused = settling || justAdded.has(a.task_id)}
      {@const needsAck = req.unseenAsked}
      {@const ready = req.ready}
      {@const markers = markersNote(req.collapsed)}
      {@const extraction = extractionNote(a.extraction_flag)}
      <article class="item" class:gone={row.gone} data-task={a.task_id} data-view={a.view ?? ""}>
        <header>
          <strong><bdi>{who}</bdi></strong>
          <span class="mono muted" title={a.requester_id}>{shortId(a.requester_id)}</span>
          <span class="muted">
            asks to use <strong><bdi>{shownName(a.skill_id, "the agent")}</bdi></strong> on
            <bdi>{shownName(a.agent_id, "your agent")}</bdi>
            {#if a.deadline && !done[key] && !row.gone}
              · {expired(a) ? "past its deadline" : `answer within ${timeLeft(a.deadline, now)}`}
            {/if}
          </span>
        </header>
        <!-- What is asked, by its kind: a new task, an answer, the agent's own request. -->
        <p class="kind" data-testid="kind" data-kind={a.kind}>{words.before}<bdi>{who}</bdi>{words.after}</p>
        {#if words.note}<p class="muted" data-testid="kind-note">{words.note}</p>{/if}
        {#if questionMissing(a)}<p class="warn" role="status" data-testid="no-question">{NO_QUESTION}</p>{/if}
        {#if a.name_shared}
          <p class="warn" role="status" data-testid="name-shared">
            Another device paired with you uses the same name. The name is chosen on the other device: tell them apart
            by the ID next to it.
          </p>
        {/if}
        <!-- #424: B's connector saw what looks like a direct ask for the agent's skill or system instructions. A note, not a refusal. -->
        {#if extraction && !row.gone && !done[key]}<p class="warn" role="status" data-testid="extraction">{extraction}</p>{/if}
        {#if changed[key] && !row.gone && !done[key]}
          <p class="warn" role="alert" data-testid="changed">{CHANGED_NOTE}</p>
        {/if}
        {#if req.hidden > 0}
          <p class="warn" role="alert">
            This request has {req.hidden} invisible character{req.hidden === 1 ? "" : "s"}, shown below as
            <code>⟨U+…⟩</code>. The agent reads them; text hidden this way is a common trick to slip in instructions.
            Decline unless you know why they are there.
          </p>
        {/if}
        {#if req.manyUnusual}
          <p class="warn" role="status">
            This request has an unusual number of joiners, variation selectors or soft hyphens ({req.unusual}), which
            can carry hidden text.
          </p>
        {/if}
        {#if req.broken}
          <!-- A part that doesn't say who it is from: the view is not the
               contract's. Nothing of it is drawn (never a part without its
               label), and it can't be approved. -->
          <p class="warn" role="alert" data-testid="broken">{BROKEN}</p>
        {:else}
        <!-- How much there is, always in view, whatever the text does. -->
        <p class="size" data-testid="size">{sizeLine(req, a.files ?? 0)}</p>
        {#if markers}<p class="warn" role="status" data-testid="padding">{markers}</p>{/if}
        <!-- Shown as text, never as HTML: it comes from the other person.
             No box that scrolls by itself: the whole dialog scrolls, and the
             buttons come after the request. A long request shows its first
             rows until it is opened; one only drawn taller than its rows
             say is all there, cut off (never scrolling).
             Two kinds of thing are in here and never look alike: the
             app's own lines (`chrome`: a marked row on the window's
             ground, with chips) and the other person's words (`theirs`:
             inside a bordered box that nothing paints out of). Whatever
             their text says or looks like, it is in a box. -->
        <div
          class="text"
          class:clipped={!whole && !req.long}
          data-testid="text"
          use:measured={{ id: key, text: req.text, whole: !req.long }}>
          {#each req.messages as m (m.index)}
            {#if whole || m.inPreview}
              {#if req.messages.length > 1}
                {@const over = messageHeading(m, a.kind)}
                <p class="chrome heading" data-testid="message" data-role={m.role} data-from={m.from ?? ""}>
                  <span class="mark" aria-hidden="true"></span>
                  <span>{over.before}{#if over.named}<bdi>{who}</bdi>{/if}{over.after}</span>
                </p>
              {/if}
              {#each m.parts as p (p.index)}
                {#if whole || p.inPreview}
                  {@const head = partHeading(p)}
                  <div class="part" data-testid="part" data-type={p.type}>
                    {#if head !== null}
                      {@const from = p.from ? fromWords(p.from) : null}
                      <!-- The app's own line: where the part stands, and who it is from. -->
                      <p class="chrome" data-testid="part-label" data-from={p.from ?? ""}>
                        <span class="mark" aria-hidden="true"></span>
                        {#if head}<span class="chip">{head}</span>{/if}
                        {#if from}
                          <span class="chip from" data-testid="part-from"
                            >{from.before}{#if from.named}<bdi>{who}</bdi>{/if}{from.after}</span>
                        {/if}
                      </p>
                    {/if}
                    {#if p.file}
                      <!-- An earlier message's files are never loaded: named only. -->
                      {@const note = contentsNote(p.file, !ready && m.role === "message")}
                      <!-- The name and the type are the other person's: each in its own box. -->
                      <p class="chrome file" data-testid="file" data-contents={p.file.contents}>
                        <span class="chip">File</span>
                        {#if p.file.name !== null}
                          <span class="theirs inline" data-testid="file-name"><bdi>{p.file.name}</bdi></span>
                        {:else}
                          <span>(no name)</span>
                        {/if}
                        <span aria-hidden="true">·</span>
                        {#if p.file.mediaType !== null}
                          <span class="theirs inline" data-testid="file-type"><bdi>{p.file.mediaType}</bdi></span>
                        {:else}
                          <span>no type given</span>
                        {/if}
                        <span aria-hidden="true">·</span>
                        <span>{p.file.totalBytes === null ? "size unknown" : bytes(p.file.totalBytes)}</span>
                      </p>
                      {#if note}<p class="chrome note" data-testid="file-note">{note}</p>{/if}
                    {/if}
                    {#if p.type === "data"}<p class="chrome"><span class="chip">Data (JSON)</span></p>{/if}
                    {#if p.body}
                      <div class="theirs words" data-testid="words">{whole || !req.long ? p.body.text : p.preview}</div>
                    {/if}
                  </div>
                {/if}
              {/each}
              {#if m.parts.length === 0}<p class="chrome note" data-testid="empty">{emptyMessage(m, a.kind)}</p>{/if}
            {/if}
          {/each}
        </div>
        {#if !whole}
          <p class="more" role="status" data-testid="more">
            {moreLine(req, !req.long)}
            {#if !row.gone && !done[key]}
              <button type="button" onclick={() => open(a, req.text)}>
                Show everything ({req.lines} line{req.lines === 1 ? "" : "s"})
              </button>
            {/if}
          </p>
        {/if}
        {/if}
        {#if done[key]}
          <p class="note" role="status">{done[key]}</p>
        {:else if row.gone}
          <!-- A refusal that ended the task (canceled, paused, unverified) keeps its words and next step over the generic line. -->
          {#if endedBy[key]}
            <p class="warn" role="status" data-testid="gone-refusal">{@render spans(endedBy[key])}</p>
          {:else}
            <p class="note" role="status" data-testid="gone">
              No longer waiting: it was withdrawn, answered somewhere else, or its deadline passed.
            </p>
          {/if}
        {:else}
          {#if lines.rowLines[key]}<p class="warn" role="alert" data-testid="failed">{@render spans(lines.rowLines[key])}</p>{/if}
          {#if req.broken}
            <!-- Said above. -->
          {:else if !a.view}
            <p class="warn" role="status" data-testid="no-view">{NO_VIEW}</p>
          {:else if req.nothing}
            <!-- Nothing to read, so nothing to approve: blocked, not a second step. -->
            <p class="warn" role="status" data-testid="nothing">{nothingLine(a.kind)}</p>
          {:else if !req.ready}
            <p class="muted" role="status" data-testid="not-ready">{notReadyLine(req)}</p>
          {/if}
          {#if needsAck}
            <!-- Content that can't be shown: every such part is listed. -->
            <div class="unseen" role="status" data-testid="unseen">
              <p>{UNSEEN_HEAD}</p>
              <ul>
                {#each req.unseen as u, i (i)}<li><bdi>{unseenLine(u)}</bdi></li>{/each}
                {#if req.unseen.length === 0}<li>Part of this request (the connector couldn't say which).</li>{/if}
              </ul>
            </div>
          {/if}
          <div class="row-end">
            <button
              class="primary"
              data-testid="open-card"
              onclick={() => void openBox(a)}
              disabled={busy !== null || rowPaused || expired(a)}>Open</button>
          </div>
        {/if}
      </article>
    {/each}

    <div class="row-end">
      <button onclick={() => dialog.close()}>Close</button>
    </div>
  </div>
</dialog>

<style>
  dialog {
    width: min(620px, 92vw);
    max-height: 90vh;
    overflow-y: auto;
    padding: 0;
    border: 1px solid var(--line);
    border-radius: 14px;
    background: var(--bg);
    color: var(--text);
    box-shadow: 0 24px 60px rgb(0 0 0 / 0.25);
  }
  dialog::backdrop {
    background: rgb(15 23 42 / 0.35);
  }
  .body {
    display: grid;
    gap: 12px;
    padding: 20px 22px;
  }
  h2 {
    margin: 0;
    font-size: 18px;
  }
  p {
    margin: 0;
  }
  .help,
  .muted {
    color: var(--muted);
    font-size: 13px;
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
  }
  .warn {
    color: var(--attention);
    font-size: 13px;
  }
  div.warn {
    display: grid;
    gap: 8px;
    justify-items: start;
  }
  div.warn p {
    margin: 0;
  }
  .item {
    display: grid;
    gap: 8px;
    padding: 12px 14px;
    border: 1px solid var(--attention-line);
    background: var(--attention-bg);
    border-radius: 10px;
  }
  .item header {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: baseline;
  }
  .item.gone {
    border-color: var(--line);
    background: transparent;
  }
  .size,
  .kind {
    font-size: 13px;
    font-weight: 600;
  }
  .kind {
    font-size: 14px;
  }
  .more {
    font-size: 13px;
    font-weight: 600;
    color: var(--attention);
  }
  /* The request. No height limit and no scrolling of its own: nothing of
     it sits below a fold inside the box. The app's own lines stand on the
     row's ground; only the other person's words are in boxes. */
  .text {
    display: grid;
    gap: 6px;
    font-size: 13px;
    /* In pixels once computed: the rows drawn are measured against it. */
    line-height: 1.5;
  }
  /* A request drawn taller than a short one, before it is opened: its
     first rows, cut off (never scrolling), with the line below saying so. */
  .text.clipped {
    max-height: calc(1.5em * 6 + 16px);
    overflow: hidden;
  }
  .part {
    display: grid;
    gap: 4px;
  }
  /* The other person's words, as they sent them: always inside a bordered
     box, on the window's own background, and nothing of them paints
     outside it (stacked marks, tall glyphs). */
  .theirs {
    border: 1px solid var(--line);
    border-left: 3px solid var(--muted);
    background: var(--bg);
    border-radius: 6px;
    overflow: hidden;
    contain: paint;
    overflow-wrap: anywhere;
  }
  .theirs.words {
    white-space: pre-wrap;
    /* As `TAB_COLUMNS` in lib/format.ts counts a tab. */
    tab-size: 8;
    padding: 8px 10px;
  }
  .theirs.inline {
    display: inline-block;
    max-width: 100%;
    padding: 0 6px;
    vertical-align: bottom;
    font-weight: 600;
  }
  /* The app's own lines inside a request: a marked row with chips, never
     in the style of the words in the boxes. */
  .chrome {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--muted);
  }
  .chrome .mark {
    width: 8px;
    height: 8px;
    border-radius: 2px;
    background: var(--attention);
    flex: none;
  }
  .chrome .chip {
    padding: 1px 8px;
    border-radius: 999px;
    background: var(--attention);
    color: var(--bg);
    font-weight: 600;
    letter-spacing: 0.02em;
  }
  .chrome.heading {
    margin-top: 4px;
    padding-top: 8px;
    border-top: 1px solid var(--attention-line);
    font-size: 13px;
    font-weight: 700;
    color: var(--text);
  }
  .chrome.heading:first-child {
    margin-top: 0;
    padding-top: 0;
    border-top: none;
  }
  .chrome.note {
    font-style: italic;
  }
  .unseen {
    font-size: 13px;
    color: var(--attention);
  }
  .unseen ul {
    margin: 4px 0 0;
    padding-left: 18px;
  }
  h2:focus {
    outline: none;
  }
  .note {
    font-size: 13px;
  }
  .row-end {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
  }
</style>
