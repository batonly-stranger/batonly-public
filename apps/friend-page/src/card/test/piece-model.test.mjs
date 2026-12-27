import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pieceWords, tookText } from '../piece-strings.mjs';
import * as P from '../piece-model.mjs';
import { pageTask } from '../../engine/wire.mjs';

// Made-up tasks in the shape the owner's side sends (no real data).
const v1 = { n: 1, title: 'Your trip plan', text: 'Day 1: arrive.', tookSeconds: 180, webPages: 2 };
const v2 = { n: 2, title: 'Your trip plan', text: 'Day 1: arrive by train.', tookSeconds: 90, webPages: 0 };
const one = { id: 't1', versions: [v1] };
const two = { id: 't1', versions: [v1, v2] };
const draftFor = (t) => P.createPieceDrafts().get(t);

test('the back shows the one small line, the piece, "Save" and "Ask for a change"', () => {
  const v = P.pieceView(one, draftFor(one), { ownerName: 'Sam' });
  assert.equal(v.versionLine, "Version 1 · From Sam's agent");
  assert.equal(v.stepLabel, null);
  assert.equal(v.piece, 'Day 1: arrive.');
  assert.equal(v.saveLabel, 'Save');
  assert.equal(v.askLabel, 'Ask for a change');
  assert.equal(v.webPages, "Sam's agent read 2 web pages.");
});

test('with no owner name the page says "your friend\'s agent"', () => {
  const v = P.pieceView(one, draftFor(one));
  assert.equal(v.versionLine, "Version 1 · From your friend's agent");
  assert.equal(v.webPages, "Your friend's agent read 2 web pages.");
});

test('the view never carries a file type, size, task code, turn count, limit or cost', () => {
  const rich = { id: 'task-code-9', versions: [{ ...v1, file: { name: 'a.txt', mediaType: 'text/plain' }, bytes: 17, turns: 4, limit: 'x', cost: 0.5, mediaType: 'text/plain' }], turns: 3, cost: 1 };
  const v = P.pieceView(rich, draftFor(rich), { ownerName: 'Sam' });
  const shown = JSON.stringify([v.versionLine, v.stepLabel, v.piece, v.took, v.webPages, v.saveLabel, v.askLabel]);
  for (const bad of ['task-code', 'text/plain', '17', 'turn', 'limit', 'cost', ' B']) assert.ok(!shown.includes(bad), bad);
});

test('"Done in ..." rounds to the nearest whole unit', () => {
  const t = tookText;
  assert.equal(t(0), 'Done in under a minute.');
  assert.equal(t(29), 'Done in under a minute.');
  assert.equal(t(30), 'Done in 1 minute.');
  assert.equal(t(60), 'Done in 1 minute.');
  assert.equal(t(12 * 60 + 10), 'Done in 12 minutes.');
  assert.equal(t(59 * 60), 'Done in 59 minutes.');
  assert.equal(t(3570), 'Done in 1 hour.');
  assert.equal(t(3600), 'Done in 1 hour.');
  assert.equal(t(3 * 3600 + 600), 'Done in 3 hours.');
  assert.equal(t(23.4 * 3600), 'Done in 23 hours.');
  assert.equal(t(23.6 * 3600), 'Done in 1 day.');
  assert.equal(t(86400), 'Done in 1 day.');
  assert.equal(t(2 * 86400 + 3600), 'Done in 2 days.');
  for (const bad of [undefined, null, '5', NaN, -1, Infinity]) assert.equal(t(bad), '', String(bad));
});

test('the "Done in" line is per version', () => {
  const d = draftFor(two);
  const task = { id: 't1', versions: [{ ...v1, tookSeconds: 720 }, { ...v2, tookSeconds: 3 * 3600 }] };
  assert.equal(P.pieceView(task, d).took, 'Done in 3 hours.');
  P.stepVersion(task, d);
  assert.equal(P.pieceView(task, d).took, 'Done in 12 minutes.');
});

test('web pages: only with a known non-zero number', () => {
  const w = pieceWords('Sam');
  assert.equal(w.webPagesLine(1), "Sam's agent read 1 web page.");
  assert.equal(w.webPagesLine(2), "Sam's agent read 2 web pages.");
  assert.equal(pieceWords(null).webPagesLine(2), "Your friend's agent read 2 web pages.");
  const show = (webPages) => P.pieceView({ id: 'x', versions: [{ ...v1, webPages }] }, draftFor({ id: 'x' })).webPages;
  for (const bad of [0, undefined, null, -1, 1.5, '2', NaN]) assert.equal(show(bad), '', String(bad));
  assert.equal(show(1), "Your friend's agent read 1 web page.");
});

test('lookups paused: the slip replaces the web-pages line, with or without the owner name (C27)', () => {
  assert.equal(pieceWords('Sam').lookupsPausedLine, "Sam's agent can't look things up online right now.");
  assert.equal(pieceWords(null).lookupsPausedLine, "Your friend's agent can't look things up online right now.");
  const show = (lookupsPaused, ownerName = null) =>
    P.pieceView({ id: 'x', versions: [{ ...v1, lookupsPaused }] }, draftFor({ id: 'x' }), { ownerName }).webPages;
  for (const code of ['vpn', 'offline', 'cannot_check', 'a_later_code']) {
    assert.equal(show(code, 'Sam'), "Sam's agent can't look things up online right now.", code);
  }
  assert.equal(show('vpn'), "Your friend's agent can't look things up online right now.");
  // No pause: the web-pages line as before.
  for (const none of [undefined, null, '', true, 1]) assert.equal(show(none), "Your friend's agent read 2 web pages.");
});

test('the version label: not a button with one version; spoken text names the version a tap shows', () => {
  const v = P.pieceView(one, draftFor(one), { ownerName: 'Sam' });
  assert.equal(v.versionLine, "Version 1 · From Sam's agent");
  assert.equal(v.stepLabel, null);
  assert.equal(v.stepSpoken, null);
  const three = { id: 't3', versions: [v1, v2, { ...v2, n: 3 }] };
  const d = draftFor(three);
  const spoken = () => P.pieceView(three, d).stepSpoken;
  assert.equal(spoken(), 'Version 3 of 3, show version 2');
  P.stepVersion(three, d);
  assert.equal(spoken(), 'Version 2 of 3, show version 1');
  P.stepVersion(three, d);
  assert.equal(spoken(), 'Version 1 of 3, show version 3');
  P.stepVersion(three, d);
  assert.equal(P.pieceView(three, d).stepLabel, 'Version 3 of 3');
});

test('"Ask for a change" puts a note slip on; the button becomes "Pass it back"; an empty note sends nothing', () => {
  const d = draftFor(one);
  P.startChange(d);
  let v = P.pieceView(one, d);
  assert.equal(v.askLabel, 'Pass it back');
  assert.deepEqual(v.note, { label: 'Your note', text: '', invalid: false });
  assert.equal(P.tryPassBack(one, d), null);
  assert.equal(P.pieceView(one, d).note.invalid, true);
  P.setChangeNote(d, '  by train  ');
  assert.deepEqual(P.tryPassBack(one, d), { type: 'ask_change', id: 't1', note: 'by train' });
});

test('taking the slip away puts the button back', () => {
  const d = draftFor(one);
  P.startChange(d);
  P.setChangeNote(d, 'x');
  P.cancelChange(d);
  const v = P.pieceView(one, d);
  assert.equal(v.askLabel, 'Ask for a change');
  assert.equal(v.note, null);
  assert.equal(d.note, '');
});

test('Version 2 of 2: a tap shows Version 1; from Version 1 a tap shows the newest, Version 2', () => {
  const d = draftFor(two);
  let v = P.pieceView(two, d, { ownerName: 'Sam' });
  assert.equal(v.versionLine, "Version 2 of 2 · From Sam's agent");
  assert.equal(v.stepLabel, 'Version 2 of 2');
  assert.ok(v.versionLine.startsWith(v.stepLabel));
  P.stepVersion(two, d);
  v = P.pieceView(two, d, { ownerName: 'Sam' });
  assert.equal(v.piece, 'Day 1: arrive.');
  assert.equal(v.stepLabel, 'Version 1 of 2');
  P.stepVersion(two, d);
  assert.equal(P.pieceView(two, d).piece, 'Day 1: arrive by train.');
});

test('a new version shows itself; asking for a change shows the newest version', () => {
  const d = draftFor(two);
  P.stepVersion(two, d); // on Version 1 of 2
  P.startChange(d);
  assert.equal(P.pieceView(two, d).piece, v2.text);
  const three = { id: 't1', versions: [v1, v2, { ...v2, n: 3, text: 'third' }] };
  P.cancelChange(d);
  P.stepVersion(two, d);
  assert.equal(P.pieceView(three, d).piece, 'Day 1: arrive.'); // the friend's place is kept while reading
});

test('"Save" saves the version on the screen, as a plain text file named after the title', () => {
  const d = draftFor(two);
  assert.deepEqual(P.pieceView(two, d).file, { name: 'Your trip plan.txt', type: 'text/plain;charset=utf-8', text: v2.text });
  P.stepVersion(two, d);
  assert.equal(P.pieceView(two, d).file.text, v1.text);
});

test('a title the agent chose cannot make a path, a program name or a hidden or reserved name', () => {
  const name = (title) => P.fileFor({ title, text: 't' }).name;
  assert.equal(name('../../etc/passwd'), 'etc passwd.txt');
  assert.equal(name('a\\b:c*d?"e<f>g|h'), 'a b c d e f g h.txt');
  assert.equal(name('.hidden'), 'hidden.txt');
  assert.equal(name('con'), '_con.txt');
  assert.equal(name('nul.txt'), '_nul.txt.txt');
  assert.equal(name('trail. . '), 'trail.txt');
  assert.equal(name('x‮gnp.exe'), 'xgnp.exe.txt'); // right-to-left override removed
  assert.equal(name('line\nbreak\u0000'), 'line break.txt');
  assert.equal(name(''), 'piece.txt');
  assert.equal(name(undefined), 'piece.txt');
  assert.equal(name('   '), 'piece.txt');
  assert.ok([...name('é'.repeat(500))].length <= 80 + 4);
});

test('a piece that came back as a file is handed over as that file, with a safe name and a plain text type', () => {
  // The file's own text, once the page opened it (C38).
  const f = (file) => P.fileFor({ title: 'Your summary', text: '', file: { text: 'body', ...file } });
  assert.deepEqual(f({ name: 'summary.txt', mediaType: 'text/plain' }), { name: 'summary.txt', type: 'text/plain;charset=utf-8', text: 'body' });
  assert.equal(f({ name: 'notes.md', mediaType: 'text/html' }).type, 'text/plain;charset=utf-8'); // the agent's type is never used
  assert.equal(f({ name: 'run.exe' }).name, 'run.exe.txt');
  assert.equal(f({ name: 'page.html' }).name, 'page.html.txt');
  assert.equal(f({ name: '../x.sh' }).name, 'x.sh.txt');
  assert.equal(f({ name: '' }).name, 'piece.txt');
  // Not opened yet: no file text here, so the piece saves as text under its title.
  assert.deepEqual(P.fileFor({ title: 'Your summary', text: 'body', file: { name: 'summary.md' } }), { name: 'Your summary.txt', type: 'text/plain;charset=utf-8', text: 'body' });
});

test('a piece with no versions draws nothing', () => {
  assert.equal(P.pieceView({ id: 'x', versions: [] }, draftFor({ id: 'x' })), null);
  assert.equal(P.pieceView({ id: 'y' }, draftFor({ id: 'y' })), null);
});

// ---------------------------------------------------------------- C83: one fenced block as its own file

const fence = (word, inner, mark = '```') => `${mark}${word}\n${inner}${mark}\n`;
const saved = (text, opts) => P.fileFor({ title: 'Q3 report', text }, opts);

test('C83: exactly one closed csv, tsv, json or md block is saved alone, as "<title>.<ext>", its bytes unchanged', () => {
  const csv = 'name,amount\n"Smith, J.",12\n';
  assert.deepEqual(saved(`Here is the table:\n\n${fence('csv', csv)}\nAsk if you need more.`), { name: 'Q3 report.csv', type: 'text/plain;charset=utf-8', text: csv });
  assert.equal(saved(fence('tsv', 'a\tb\n')).name, 'Q3 report.tsv');
  assert.equal(saved(fence('tsv', 'a\tb\n')).text, 'a\tb\n');
  assert.deepEqual(saved(fence('json', '{"a": 1}\n')), { name: 'Q3 report.json', type: 'text/plain;charset=utf-8', text: '{"a": 1}\n' });
  assert.deepEqual(saved(fence('md', '# Notes\n')), { name: 'Q3 report.md', type: 'text/plain;charset=utf-8', text: '# Notes\n' });
  // The word in any case, words after it, a tilde fence, a longer fence, CRLF line endings, an indented fence.
  assert.equal(saved(fence('CSV', 'a\n')).name, 'Q3 report.csv');
  assert.equal(saved('```csv title="x.exe"\na\n```').name, 'Q3 report.csv');
  assert.equal(saved(fence('csv', 'a\n', '~~~')).text, 'a\n');
  assert.equal(saved('`````csv\na\n```\nb\n`````').text, 'a\n```\nb\n');
  assert.equal(saved('```csv\r\na,b\r\n1,2\r\n```\r\n').text, 'a,b\r\n1,2\r\n');
  assert.equal(saved('  ```csv\n  a\n b\nc\n  ```').text, 'a\nb\nc\n');
});

test('C83: zero or two fences, an unclosed fence, another word or an empty block: the whole piece as .txt, as before', () => {
  const whole = (text) => assert.deepEqual(saved(text), { name: 'Q3 report.txt', type: 'text/plain;charset=utf-8', text });
  whole('a,b\n1,2\n');
  whole(`${fence('csv', 'a\n')}${fence('csv', 'b\n')}`);
  whole(`${fence('csv', 'a\n')}${fence('python', 'print(1)\n')}`);
  whole('```csv\na,b\n1,2\n');
  whole('```csv\na\n~~~\n'); // a tilde line does not close a backtick fence
  whole('````csv\na\n```\n'); // nor does a shorter one
  whole(fence('python', 'a\n'));
  whole(fence('html', '<b>a</b>\n'));
  whole(fence('exe', 'MZ\n'));
  whole(fence('', 'a\n'));
  whole(fence('csv', ''));
  whole('```cs`v\na\n```'); // a backtick in a backtick fence's info: not a fence
  whole('    ```csv\n    a\n    ```'); // four spaces in: indented code, not a fence
  whole('> ```csv\n> a\n> ```'); // inside a quote
});

test('C83: the fence cannot choose the name, the extension or the type; fences inside fences are its text', () => {
  // The name is the title's, made safe as for .txt; nothing after the word reaches it.
  assert.equal(P.fileFor({ title: '../../etc/passwd', text: fence('csv', 'a\n') }).name, 'etc passwd.csv');
  assert.equal(P.fileFor({ title: 'con', text: fence('json', '{}\n') }).name, '_con.json');
  assert.equal(P.fileFor({ title: 'x‮vsc.exe', text: fence('csv', 'a\n') }).name, 'xvsc.exe.csv');
  assert.equal(P.fileFor({ title: '', text: fence('md', 'a\n') }).name, 'piece.md');
  assert.equal(saved('```csv ../../evil.exe text/html\na\n```').name, 'Q3 report.csv');
  assert.equal(saved('```csv.exe\na\n```').name, 'Q3 report.txt'); // not one of the four words
  assert.equal(saved(fence('json', '{}\n')).type, 'text/plain;charset=utf-8');
  // A fence inside a longer fence is the outer block's text, and counts as no fence of its own.
  const inner = '```csv\nx,y\n```\n';
  assert.deepEqual(saved(`\`\`\`\`md\n${inner}\`\`\`\`\n`), { name: 'Q3 report.md', type: 'text/plain;charset=utf-8', text: inner });
  assert.equal(saved(`\`\`\`\`python\n${inner}\`\`\`\`\n`).name, 'Q3 report.txt');
});

test('C83: a CSV with quoted line breaks, quotes and commas comes out byte for byte', () => {
  const csv = 'id,note\n1,"line one\nline two"\n2,"say ""hi"", then go"\n3,"```"\n';
  assert.equal(saved(fence('csv', csv)).text, csv);
});

test('C83: the CSV formula rule is off by default; the block is saved as it is', () => {
  assert.equal(P.CSV_FORMULA_GUARD, false);
  const csv = '=HYPERLINK("http://x"),+1,@SUM(A1),-2\n';
  assert.equal(saved(fence('csv', csv)).text, csv);
  assert.equal(saved(fence('csv', csv), { formulaGuard: false }).text, csv);
});

test('C83: with the CSV formula rule on, a cell starting with =, +, @, a tab or CR gets an apostrophe; - is left alone', () => {
  const on = (text, word = 'csv') => saved(fence(word, text), { formulaGuard: true }).text;
  assert.equal(on('=1+1,+2,@a,-x,-2,-2.5,-1e3,a=b,ok\n'), "'=1+1,'+2,'@a,-x,-2,-2.5,-1e3,a=b,ok\n");
  assert.equal(on('"\r=x",a\n'), `"'\r=x",a\n`);
  assert.equal(on('"=cmd|x",\t=y\r\n"plain","-3"\r\n'), `"'=cmd|x",'\t=y\r\n"plain","-3"\r\n`);
  assert.equal(on('"a\n=b",=c\n'), `"a\n=b",'=c\n`); // a line break inside quotes starts no cell
  assert.equal(on('"say ""=x""",=y\n'), `"say ""=x""",'=y\n`);
  assert.equal(on('=a\t=b,c\n', 'tsv'), "'=a\t'=b,c\n");
  assert.equal(on('a,,b,\n'), 'a,,b,\n');
  // JSON and Markdown are never changed.
  assert.equal(saved(fence('json', '["=x"]\n'), { formulaGuard: true }).text, '["=x"]\n');
  assert.equal(saved(fence('md', '=x\n'), { formulaGuard: true }).text, '=x\n');
  assert.equal(P.guardFormulas('', ','), '');
});

test('C83: the piece on the card is the whole text, fence included; only the saved file changes', () => {
  const text = `Here:\n${fence('csv', 'a,b\n')}Done.`;
  const t = { id: 't1', versions: [{ ...v1, title: 'Q3 report', text }] };
  const view = P.pieceView(t, draftFor(t));
  assert.equal(view.piece, text);
  assert.deepEqual(view.file, { name: 'Q3 report.csv', type: 'text/plain;charset=utf-8', text: 'a,b\n' });
  assert.equal(view.saveLabel, 'Save');
});

// ---------------------------------------------------------------- the saved file's name on a real card (C83, Tess)

// A card as the engine builds it (wire.mjs pageTask): the owner's runtimes send results with no artifact name, so a
// version's title is null and the card's own title (the card the friend passed) names the file.
const realTask = (cardTitle, ...replies) => pageTask({
  id: 'p1', cardId: 'c1', title: cardTitle, passedAt: '2026-12-16T05:00:00Z', pending: null,
  tasks: replies.map((text, k) => ({
    id: `t${k}`, contextId: 'x', state: 'TASK_STATE_COMPLETED', message: null,
    meta: { wall_clock_started_at: '2026-12-16T05:00:00Z', ended_at: '2026-12-16T05:01:00Z' },
    artifacts: [{ artifactId: `a${k}`, parts: [{ text }] }],
  })),
});

test('on a real card the saved file is named after the card when the piece has no title of its own', () => {
  const t = realTask('report-writer', 'The report.', 'The report, shorter.');
  assert.equal(t.versions[0].title, null); // what the owner's connector sends today
  const d = draftFor(t);
  assert.equal(P.pieceView(t, d).file.name, 'report-writer.txt');
  P.stepVersion(t, d); // version 1 of 2: same name, its own text
  assert.deepEqual(P.pieceView(t, d).file, { name: 'report-writer.txt', type: 'text/plain;charset=utf-8', text: 'The report.' });
  // A piece's own title still wins; a name the agent only mentions in its text is never used.
  const own = { id: 'p2', title: 'report-writer', versions: [{ n: 1, title: 'Q3 report', text: 'Saved as sales.csv, see below.' }] };
  assert.equal(P.pieceView(own, draftFor(own)).file.name, 'Q3 report.txt');
  const prose = realTask('report-writer', 'I saved it as "sales-2026.csv" for you.');
  assert.equal(P.pieceView(prose, draftFor(prose)).file.name, 'report-writer.txt');
  // The card's title is made safe the same way, and with neither title the file is still "piece".
  assert.equal(P.pieceView(realTask('../Plan: <A>', 'x'), draftFor({ id: 'p1' })).file.name, 'Plan A.txt');
  const none = realTask(null, 'x');
  assert.equal(P.pieceView(none, draftFor(none)).file.name, 'piece.txt');
});

test('on a real card a returned file that is opened keeps its own name; the card title is only the fallback', () => {
  const t = { id: 'p3', title: 'report-writer', versions: [{ n: 1, title: null, text: '', file: { name: 'sales.csv', mediaType: 'text/csv', refused: null } }] };
  const d = draftFor(t);
  P.openedFile(d, 1, { text: 'a,b\n', name: 'sales.csv' });
  assert.equal(P.pieceView(t, d).file.name, 'sales.csv');
});
