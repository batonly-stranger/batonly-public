import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FILE_TOO_LARGE, refusedFileLine } from '../returned-file.mjs';

// A file part as the core's `open` gives it when the file is over 8 MiB.
const over = (filename) => ({ url: 'batonly-blob:x', filename, batonly_file_refused: FILE_TOO_LARGE });

test('Dee\'s words: the file\'s name, then the owner\'s name', () => {
  assert.equal(
    refusedFileLine(over('report.pdf'), 'Sam'),
    'report.pdf is too big to open on this page. Ask Sam to send it another way.',
  );
});

test('a file with no name', () => {
  const want = 'This file is too big to open on this page. Ask Sam to send it another way.';
  assert.equal(refusedFileLine(over(undefined), 'Sam'), want);
  assert.equal(refusedFileLine(over(''), 'Sam'), want);
});

test('an owner with no name: "your friend", as the glove tag', () => {
  assert.equal(
    refusedFileLine(over('report.pdf'), null),
    'report.pdf is too big to open on this page. Ask your friend to send it another way.',
  );
});

test('the name stays plain text: markup is not read, only passed on as text', () => {
  assert.equal(
    refusedFileLine(over('<b>x</b>.txt'), 'Sam'),
    '<b>x</b>.txt is too big to open on this page. Ask Sam to send it another way.',
  );
});

test('no line for a file the page opens, or another refusal', () => {
  assert.equal(refusedFileLine({ url: 'batonly-blob:x', filename: 'a.txt', batonly_file: 'h' }, 'Sam'), null);
  assert.equal(refusedFileLine({ batonly_file_refused: 'file.malformed' }, 'Sam'), null);
  assert.equal(refusedFileLine(null, 'Sam'), null);
});
