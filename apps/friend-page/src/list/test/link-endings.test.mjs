// #1452 (C51): the friend's side of the Invite table of errors.md has a sentence for every code, Dee's exactly (15 Dec).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { LINK_ENDINGS, linkEnding } from '../link-endings.mjs';
import { createListState, screen } from '../list-model.mjs';
import { listWords } from '../strings.mjs';

const DOC = new URL('../../../../../docs/protocol/errors.md', import.meta.url);

/** The rows of the Invite table that the friend's page shows (side J, or I and J). */
function friendSide() {
  const md = readFileSync(DOC, 'utf8');
  const start = md.indexOf('\n## Invite (handshake 3)\n');
  assert.ok(start > -1);
  const rest = md.slice(start + 1);
  const sec = rest.slice(0, rest.indexOf('\n## ', 3));
  return [...sec.matchAll(/^\| `(invite\.[a-z_]+)` \| (I and J|J) \|/gm)].map((m) => m[1]);
}

test('every code the friend sees has its words: here, or in strings.mjs', () => {
  const inStrings = new Set(['invite.app_only']);
  const own = new Set(['link.bad', 'no_link']); // the page's own codes, not the Invite table's
  const codes = friendSide();
  assert.ok(codes.length >= 9);
  for (const c of codes) assert.ok(inStrings.has(c) || Object.hasOwn(LINK_ENDINGS, c), `no words for ${c}`);
  for (const c of Object.keys(LINK_ENDINGS)) assert.ok(codes.includes(c) || own.has(c), `${c} is not a friend-side code`);
  const keys = Object.keys(LINK_ENDINGS);
  assert.deepEqual(keys, [...keys].sort());
  for (const e of Object.values(LINK_ENDINGS)) {
    assert.ok((e.title ?? '').trim() !== '' || (e.cause ?? '').trim() !== '');
    if (e.title) assert.doesNotMatch(e.title, /\.$/, 'a title has no full stop (Dee, 15 Dec)');
  }
});

// Dee, 15 Dec (C39): each state's title and sentence; titles have no full stop.
const TITLED = [
  ['invite.link_expired', ['This link has run out', 'Ask Sam for a new one.'], ['This link has run out', 'Ask your friend for a new one.']],
  ['invite.link_withdrawn', ['Sam took this link back', 'Ask Sam for a new one if you need it.'], ['Your friend took this link back', 'Ask your friend for a new one if you need it.']],
  ['invite.replaced', ['This link was opened on another device', undefined], ['This link was opened on another device', undefined]],
  ['invite.removed', ["Sam's agent isn't lent to you any more", 'Ask Sam for a new link if you need it.'], ["Your friend's agent isn't lent to you any more", 'Ask your friend for a new link if you need it.']],
  ['invite.used_up', ['This link no longer works', 'Ask Sam for a new one.'], ['This link no longer works', 'Ask your friend for a new one.']],
  // A used link and a browser that lost its key look the same to the page: one screen.
  ['invite.link_used', ['This link no longer works', 'Ask Sam for a new one.'], ['This link no longer works', 'Ask your friend for a new one.']],
  ['link.bad', ["This link can't be opened", 'It is incomplete or too old. Ask your friend to send it again, or to copy a new one.'], ["This link can't be opened", 'It is incomplete or too old. Ask your friend to send it again, or to copy a new one.']],
  ['no_link', ["Open your friend's link", 'This page opens from the invite link a friend sent you. Open that link to get started.'], ["Open your friend's link", 'This page opens from the invite link a friend sent you. Open that link to get started.']],
];

test("Dee's titles and sentences, exactly, with the owner's name and with none", () => {
  for (const [c, [t1, s1], [t2, s2]] of TITLED) {
    assert.equal(linkEnding(c, 'Sam')?.title, t1, c);
    assert.equal(linkEnding(c, 'Sam')?.text, s1, c);
    assert.equal(linkEnding(c, null)?.title, t2, c);
    assert.equal(linkEnding(c, null)?.text, s2, c);
  }
  assert.equal(linkEnding('invite.replaced', 'Sam').button, 'Use it here');
  // The two C39 gave no title keep their one sentence (C17, C51).
  const S = [
    ['invite.agent_busy', "Sam's agent is lent to someone else right now. Sam has a notice about it. Open this link again later.", 'Your friend\'s agent is lent to someone else right now. Your friend has a notice about it. Open this link again later.'],
    ['invite.bad_accept', "This link couldn't be checked, so nothing was opened. Ask Sam for a new one.", "This link couldn't be checked, so nothing was opened. Ask your friend for a new one."],
  ];
  for (const [c, named, bare] of S) {
    assert.deepEqual(linkEnding(c, 'Sam'), { text: named }, c);
    assert.deepEqual(linkEnding(c, null), { text: bare }, c);
  }
});

test('a used link and a lost key: one screen, and no button (no way to open a message app)', () => {
  assert.deepEqual(linkEnding('invite.link_used', 'Sam'), linkEnding('invite.used_up', 'Sam'));
  assert.equal(linkEnding('invite.used_up', 'Sam').button, undefined);
});

test('an unknown code gives nothing, and a name that holds a placeholder is never expanded again', () => {
  assert.equal(linkEnding('invite.nope', 'Sam'), null);
  assert.equal(linkEnding('constructor', 'Sam'), null);
  assert.equal(linkEnding(null, 'Sam'), null);
  assert.deepEqual(linkEnding('invite.link_withdrawn', '{who}'), { title: '{who} took this link back', text: 'Ask {who} for a new one if you need it.' });
});

test('a list that has ended shows the ending: its title, its sentence, its button where Dee gave one', () => {
  const s = screen(createListState({ ownerName: 'Sam', ending: 'invite.link_withdrawn' }));
  assert.deepEqual(s, { kind: 'sentence', code: 'invite.link_withdrawn', title: 'Sam took this link back', text: 'Ask Sam for a new one if you need it.' });
  assert.equal(screen(createListState({ ownerName: 'Sam', ending: 'invite.replaced' })).button, 'Use it here');
  assert.equal(screen(createListState({ ownerName: 'Sam', ending: 'invite.app_only' })).text, listWords('Sam').appOnly);
});
