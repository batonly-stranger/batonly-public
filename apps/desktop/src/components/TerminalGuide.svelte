<script lang="ts">
  // The one drawing of a terminal guide (lib/linuxGuide.ts). Everything is text, never markup. No connection is needed.
  import type { Guide } from "../lib/linuxGuide";
  let { guide, testid }: { guide: Guide; testid: string } = $props();
</script>

<section class="guide" data-testid={testid}>
  <h2>{guide.title}</h2>
  {#if guide.notice}<p data-testid={`${testid}-notice`}>{guide.notice}</p>{/if}
  <p>{guide.intro}</p>
  {#each guide.sections as section (section.id)}
    <section data-testid={`${testid}-${section.id}`}>
      <h3>{section.heading}</h3>
      {#each section.paragraphs ?? [] as paragraph, p (p)}<p>{paragraph}</p>{/each}
      <ol>
        {#each section.steps as step, i (i)}
          <li>
            {step.text}
            {#if step.file}<p class="file"><code>{step.file}</code></p>{/if}
            {#if step.example}<pre class="example" data-kind="example"><code>{step.example}</code></pre>{/if}
            {#if step.note}<p class="file">{step.note}</p>{/if}
            {#if step.command}<pre class="command" data-kind="command"><code>{step.command}</code></pre>{/if}
          </li>
        {/each}
      </ol>
      {#if section.closing}<p>{section.closing}</p>{/if}
    </section>
  {/each}
</section>

<style>
  /* Colours come only from the app's tokens (app.css), so both themes stay readable on every engine. The global `code`
     chip (a light background) must not show inside a block: it is reset here. */
  pre { overflow-x: auto; margin: 0.25rem 0 0.75rem; padding: 0.4rem 0.6rem; color: var(--text); border-radius: 4px; }
  pre code { background: transparent; color: inherit; padding: 0; }
  .command { -webkit-user-select: all; user-select: all; background: var(--chip); border: 1px solid var(--line); }
  .example { -webkit-user-select: text; user-select: text; background: var(--bg); border: 1px dashed var(--muted); }
  .file { margin: 0.25rem 0; }
</style>
