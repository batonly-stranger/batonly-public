// The times of a "Your cards" row (C39; Dee, 15 Dec), exactly. Times are made in the machine's own time zone, so the
// calendar day is the same one the page reads, wherever the test runs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { agoText, clockText, sinceText } from '../when.mjs';

const at = (d, h, m = 0, s = 0) => new Date(2026, 11, d, h, m, s);
const iso = (d) => d.toISOString();
const NOW = at(15, 16, 30);

test('since: today the clock, the day before "yesterday" and the clock, older the day and the short month', () => {
  assert.equal(sinceText(iso(at(15, 14, 20)), +NOW, { h24: true }), 'since 14:20');
  assert.equal(sinceText(iso(at(15, 14, 20)), +NOW, { h24: false }), 'since 2:20 PM');
  assert.equal(sinceText(iso(at(15, 0, 5)), +NOW, { h24: true }), 'since 00:05');
  assert.equal(sinceText(iso(at(15, 0, 5)), +NOW, { h24: false }), 'since 12:05 AM');
  assert.equal(sinceText(iso(at(14, 23, 59)), +NOW, { h24: true }), 'since yesterday, 23:59');
  assert.equal(sinceText(iso(at(14, 9, 0)), +NOW, { h24: false }), 'since yesterday, 9:00 AM');
  assert.equal(sinceText(iso(at(12, 10, 0)), +NOW, { h24: true }), 'since 12 Dec');
  assert.equal(sinceText(iso(new Date(2026, 0, 3, 10)), +NOW, { h24: true }), 'since 3 Jan', 'no year');
});

test('since: a time ahead of this clock reads as now; an unknown time gives nothing', () => {
  assert.equal(sinceText(iso(at(15, 18, 0)), +NOW, { h24: true }), 'since 16:30');
  assert.equal(sinceText(null, +NOW), null);
  assert.equal(sinceText('not a time', +NOW), null);
});

test('ago: just now, minutes, hours, yesterday, then days; whole numbers rounded down; by the calendar day', () => {
  const ago = (d) => agoText(iso(d), +NOW);
  assert.equal(ago(at(15, 16, 29, 30)), 'just now');
  assert.equal(ago(at(15, 16, 30)), 'just now');
  assert.equal(ago(at(15, 16, 29)), '1 minute ago');
  assert.equal(ago(at(15, 16, 28, 1)), '1 minute ago', 'rounded down');
  assert.equal(ago(at(15, 16, 18)), '12 minutes ago');
  assert.equal(ago(at(15, 15, 30)), '1 hour ago');
  assert.equal(ago(at(15, 13, 0)), '3 hours ago');
  assert.equal(ago(at(15, 0, 1)), '16 hours ago', 'still today');
  assert.equal(ago(at(14, 23, 0)), 'yesterday', 'the day before, though under 24 hours');
  assert.equal(ago(at(14, 1, 0)), 'yesterday');
  assert.equal(ago(at(13, 23, 0)), '2 days ago');
  assert.equal(ago(new Date(2026, 10, 15, 16, 30)), '30 days ago');
  assert.equal(agoText(null, +NOW), null);
  assert.equal(agoText(iso(at(15, 17, 0)), +NOW), 'just now', 'ahead of this clock');
});

test('the clock in each form', () => {
  assert.equal(clockText(at(15, 12, 0), false), '12:00 PM');
  assert.equal(clockText(at(15, 9, 7), true), '09:07');
});
