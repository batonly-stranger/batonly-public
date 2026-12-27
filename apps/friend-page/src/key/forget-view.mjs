// "Forget this browser" on the page (C32, #1433; Dee, 13 Dec). A second small grey link after "Terms", on the list of
// cards only: C33 owns that line and passes it in. The link does not act at once. It replaces the bottom line with
// one sentence and two buttons, "Forget" and "Cancel". "Cancel" (or Escape) puts the line back and returns focus to
// the link. "Forget" runs the caller's `onForget` (forget.mjs) once; afterwards the whole page reads one sentence.
//
// Plain DOM, text only: no raw HTML, no inline style. The hidden line is `hidden`, so it is out of the tab order and
// out of the accessibility tree while the question shows.

import { CANCEL, FORGET, FORGET_LINK, FORGOTTEN, confirmText } from './strings.mjs';

let ids = 0;

/**
 * @param {{ line: HTMLElement, page: HTMLElement, ownerName?: string|null, onForget: () => Promise<unknown> }} args
 *   `line`: the bottom line of the list of cards, ending with "Terms". `page`: the element whose content the last
 *   sentence replaces.
 */
export function mountForget({ line, page, ownerName = null, onForget }) {
  const doc = line.ownerDocument;
  const el = (tag, cls, text) => {
    const n = doc.createElement(tag);
    if (cls) n.setAttribute('class', cls);
    if (text !== undefined) n.textContent = text;
    return n;
  };

  const link = el('button', 'forget-link', FORGET_LINK);
  link.setAttribute('type', 'button');
  const gap = doc.createTextNode(' ');
  line.append(gap, link);

  let ask = null;
  let busy = false;
  // After a wipe that did not finish, this tab's keys are already dropped: there is no list to go back to, so
  // "Cancel" goes away and only "Forget" (try again) stays.
  let noWayBack = false;

  function close() {
    if (!ask || busy || noWayBack) return;
    ask.remove();
    ask = null;
    line.hidden = false;
    line.removeAttribute('data-forget-hidden');
    link.focus();
  }

  function open() {
    if (ask) return;
    const sentenceId = `forget-ask-${++ids}`;
    ask = el('div', 'forget-ask');
    ask.setAttribute('role', 'group');
    ask.setAttribute('aria-labelledby', sentenceId);
    const sentence = el('p', 'forget-ask-text', confirmText(ownerName));
    sentence.id = sentenceId;
    const yes = el('button', 'forget-yes', FORGET);
    yes.setAttribute('type', 'button');
    const no = el('button', 'forget-no', CANCEL);
    no.setAttribute('type', 'button');
    const buttons = el('div', 'forget-ask-buttons');
    buttons.append(yes, no);
    ask.append(sentence, buttons);

    no.addEventListener('click', close);
    ask.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        close();
      }
    });
    yes.addEventListener('click', async () => {
      if (busy) return;
      busy = true;
      yes.disabled = true;
      no.disabled = true;
      ask.setAttribute('aria-busy', 'true');
      try {
        await onForget();
      } catch {
        // The wipe did not finish (wipe.mjs reports which part). The question stays, and the friend can press
        // Forget again; Cancel goes (see noWayBack).
        busy = false;
        noWayBack = true;
        yes.disabled = false;
        no.remove();
        ask.removeAttribute('aria-busy');
        yes.focus();
        return;
      }
      showForgotten(page);
    });

    // `hidden`, and a marker forget.css hides with priority, in case the line's own CSS sets `display`.
    line.hidden = true;
    line.setAttribute('data-forget-hidden', '');
    line.parentNode.insertBefore(ask, line.nextSibling);
    no.focus();
  }

  link.addEventListener('click', open);

  return {
    link,
    destroy() {
      ask?.remove();
      ask = null;
      line.hidden = false;
      line.removeAttribute('data-forget-hidden');
      gap.remove();
      link.remove();
    },
  };
}

/** The page after Forget, here or in another tab of the page: one sentence, and nothing else. */
export function showForgotten(page) {
  const doc = page.ownerDocument;
  const p = doc.createElement('p');
  p.setAttribute('class', 'forgotten');
  p.textContent = FORGOTTEN;
  p.tabIndex = -1;
  page.replaceChildren(p);
  p.focus();
}
