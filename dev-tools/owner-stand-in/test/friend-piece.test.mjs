// BATONLY-DEV-ONLY-STAND-IN: development and test tool; never part of a released page or app.
// The back of the friend's card (C37) draws the pieces the stand-in sends, and asks for a change in the shape the stand-in expects.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createStandIn } from '../engine.mjs';
import { checkFriendMessage } from '../messages.mjs';
import * as P from '../../../apps/friend-page/src/card/piece-model.mjs';

function setup(opts) {
  const standIn = createStandIn({ stepMs: null, ...opts });
  const tasks = new Map();
  standIn.subscribe((m) => { if (m.type === 'task') tasks.set(m.task.id, m.task); });
  standIn.send({ type: 'hello' });
  return { standIn, tasks };
}
const pass = (s, id = 't1') => { s.standIn.send({ type: 'pass_card', id, cardId: 'trip-plan', gaps: { length: 'weekend', place: 'the coast' } }); };

test('a finished piece draws, then "Ask for a change" gives Version 2 of 2 and Version 1 stays readable', () => {
  const s = setup();
  const cards = []; s.standIn.subscribe((m) => m.type === 'cards' && cards.push(m)); s.standIn.send({ type: 'hello' });
  const card = cards[0].cards[0];
  s.standIn.send({ type: 'pass_card', id: 't1', cardId: card.id, gaps: Object.fromEntries(card.sentence.filter((p) => p.gap).map((p) => [p.gap, p.options[0]])) });
  s.standIn.control.advance('t1');
  const drafts = P.createPieceDrafts();
  let v = P.pieceView(s.tasks.get('t1'), drafts.get({ id: 't1' }), { ownerName: 'Sam' });
  assert.equal(v.versionLine, "Version 1 · From Sam's agent");
  assert.equal(v.webPages, "Sam's agent read 2 web pages.");

  const d = drafts.get({ id: 't1' });
  P.startChange(d);
  P.setChangeNote(d, 'shorter please');
  const msg = P.tryPassBack(s.tasks.get('t1'), d);
  assert.equal(checkFriendMessage(msg), null);
  s.standIn.send(msg);
  s.standIn.control.advance('t1');
  const task = s.tasks.get('t1');
  assert.equal(task.versions.length, 2);
  v = P.pieceView(task, d, { ownerName: 'Sam' });
  assert.equal(v.versionLine, "Version 2 of 2 · From Sam's agent");
  assert.match(v.piece, /shorter please/);
  P.stepVersion(task, d);
  assert.equal(P.pieceView(task, d).piece, task.versions[0].text);
});

test('a piece that came back as a file is saved as that file once opened, as text before; a long piece is whole in the view', () => {
  const s = setup();
  s.standIn.control.setPieceKind('file');
  const cards = []; s.standIn.subscribe((m) => m.type === 'cards' && cards.push(m)); s.standIn.send({ type: 'hello' });
  const card = cards[0].cards[0];
  s.standIn.send({ type: 'pass_card', id: 't2', cardId: card.id, gaps: Object.fromEntries(card.sentence.filter((p) => p.gap).map((p) => [p.gap, p.options[0]])) });
  s.standIn.control.advance('t2');
  // C38: the page gets the file's name, never its text, with the piece; until it opens it (open_file, which the
  // stand-in does not answer), "Save" saves the piece's own text under the piece's title.
  const task = s.tasks.get('t2');
  const d = P.createPieceDrafts().get({ id: 't2' });
  let f = P.pieceView(task, d).file;
  assert.equal(f.name, `${task.versions[0].title}.txt`);
  assert.equal(f.text, task.versions[0].text);
  // Opened as text: "Save" hands over that file, its own text under its own name.
  assert.equal(P.fileToOpen(task, d), 1);
  P.openedFile(d, 1, { name: 'summary.txt', text: 'The summary.' });
  f = P.pieceView(task, d).file;
  assert.equal(f.name, 'summary.txt');
  assert.equal(f.text, 'The summary.');
  assert.equal(f.type, 'text/plain;charset=utf-8');

  s.standIn.control.setPieceKind('long');
  s.standIn.send({ type: 'pass_card', id: 't3', cardId: card.id, gaps: Object.fromEntries(card.sentence.filter((p) => p.gap).map((p) => [p.gap, p.options[0]])) });
  s.standIn.control.advance('t3');
  const long = P.pieceView(s.tasks.get('t3'), P.createPieceDrafts().get({ id: 't3' }));
  assert.equal(long.piece.split('\n').length, 60);
  assert.equal(long.piece, s.tasks.get('t3').versions[0].text);
});
