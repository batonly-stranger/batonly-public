// One fence rule (C83 and #882): the block the screen draws is the block "Save" hands over, for every way of writing a
// fence that C83 counts, and for the ways it does not.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileFor } from '../piece-model.mjs';
import { parseMarkdown, renderMarkdown } from '../markdown.mjs';
import { createFakeDocument } from './fake-dom.mjs';

function drawn(text) {
  const { container } = createFakeDocument();
  const { plain } = renderMarkdown(container, parseMarkdown(text));
  return { plain, pres: container.querySelectorAll('pre').map((p) => p.textContent), shown: container.textContent };
}
const saved = (text) => fileFor({ title: 'Q3 report', text });
/** What Save's block looks like on the screen: its lines, without the last line ending, line endings as "\n". */
const asShown = (block) => block.replace(/\r\n?/g, '\n').replace(/\n$/, '');

const ONE_BLOCK = [
  ['backticks', 'Here:\n```csv\na,b\n1,2\n```\nDone.', 'csv'],
  ['tildes', 'Here:\n~~~csv\na,b\n~~~\nDone.', 'csv'],
  ['a longer fence holding a ``` line', '`````md\n# a\n```\nb\n`````\n', 'md'],
  ['a four-backtick fence holding a csv fence', '````md\n```csv\nx,y\n```\n````\n', 'md'],
  ['an indented fence (its indent comes off)', '  ```csv\n  a\n b\nc\n  ```', 'csv'],
  ['CRLF line endings', '```csv\r\na,b\r\n1,2\r\n```\r\n', 'csv'],
  ['words after the fence word', '```csv title="x.exe"\na\n```', 'csv'],
  ['a closing fence with spaces after it', '```json\n{}\n```   \n', 'json'],
  ['the word in capitals', '~~~TSV\na\tb\n~~~', 'tsv'],
];

for (const [name, text, ext] of ONE_BLOCK) {
  test(`one rule: ${name}: Save hands over the block, and the screen draws that same block, no fence lines shown`, () => {
    const file = saved(text);
    assert.equal(file.name, `Q3 report.${ext}`, name);
    const d = drawn(text);
    assert.equal(d.plain, false, name);
    assert.deepEqual(d.pres, [asShown(file.text)], name);
    for (const mark of ['```', '~~~']) assert.ok(!d.shown.replace(asShown(file.text), '').includes(mark), `${name}: ${mark} shown`);
  });
}

// `plain`: the fence never closes, so the screen draws the whole piece as plain text (it fails closed), as Save keeps
// the whole piece (a lone closing line after a line that is no fence opens one that never closes, for both).
// Otherwise the line is no fence for either, and the screen draws no code block.
const NOT_A_BLOCK = [
  ['an unclosed fence', '```csv\na,b\n', true],
  ['a tilde line does not close a backtick fence', '```csv\na\n~~~\n', true],
  ['a shorter fence does not close a longer one', '````csv\na\n```\n', true],
  ['a backtick in a backtick fence\'s info', '```cs`v\na\n```', true], // its last line opens a fence that never closes,
  ['four spaces in', '    ```csv\n    a\n    ```', false],
  ['inside a quote', '> ```csv\n> a\n> ```', false],
  ['a zero-width space before the fence', '\u200b```csv\na\n```', true], // its last line opens a fence that never closes,
  ['a control character before the fence', '\u0001```csv\na\n```', true], // its last line opens a fence that never closes,
];

for (const [name, text, plain] of NOT_A_BLOCK) {
  test(`one rule: ${name}: Save keeps the whole piece, and the screen draws no block of its own`, () => {
    assert.equal(saved(text).name, 'Q3 report.txt', name);
    const d = drawn(text);
    assert.equal(d.plain, plain, name);
    assert.deepEqual(d.pres, [], name);
  });
}

test('one rule: two blocks: Save keeps the whole piece; the screen draws both blocks', () => {
  const text = '```csv\na\n```\n```csv\nb\n```\n';
  assert.equal(saved(text).name, 'Q3 report.txt');
  assert.deepEqual(drawn(text).pres, ['a', 'b']);
});
