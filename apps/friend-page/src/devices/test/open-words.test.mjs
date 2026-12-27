// C41's words are Dee's (#1442). A text she has not given is an empty OPEN_ constant, and this test fails while any is
// left: the page must not ship with a sentence missing.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as S from '../strings.mjs';

test('no text is open', () => {
  assert.deepEqual([...S.OPEN_WORDS], []);
  for (const [k, v] of Object.entries(S)) {
    if (k.startsWith('OPEN_') && k !== 'OPEN_WORDS') assert.notEqual(v, '', `${k} is still empty: Dee's words are missing`);
  }
});

test("the safety-setting sentence is Dee's, word for word (15 Dec, her case (a)), and never says to turn it off", () => {
  assert.equal(S.SAFETY_SETTING, "This browser can't open your friend's agent, because a safety setting on this device switches off something the page needs. Open the same link on another device.");
  assert.doesNotMatch(S.SAFETY_SETTING, /Sam|turn|off the|Lockdown|<|>|&/);
});

test("the too-old sentence is Dee's, word for word (15 Dec), and names no one", () => {
  assert.equal(S.TOO_OLD, "This browser is too old to open your friend's agent. Update it, or open the same link in a newer browser or on another device.");
  assert.doesNotMatch(S.TOO_OLD, /Sam|<|>|&/);
});
