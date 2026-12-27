// The page asks the browser to keep its data (C32, N8); a refusal or no support changes nothing else. Not on
// Firefox, where the browser would put a question to the friend.
import test from 'node:test';
import assert from 'node:assert/strict';
import { askToKeep, browserAsks } from '../persist.mjs';

const no = { asks: false };

test('asks, and says what the browser answered', async () => {
  let asked = 0;
  assert.equal(await askToKeep({ persisted: async () => false, persist: async () => { asked++; return true; } }, no), true);
  assert.equal(asked, 1);
  assert.equal(await askToKeep({ persisted: async () => false, persist: async () => false }, no), false);
});

test('already kept: does not ask again', async () => {
  assert.equal(await askToKeep({ persisted: async () => true, persist: async () => assert.fail('asked') }, no), true);
});

test('no support, or an error: false, never a throw', async () => {
  assert.equal(await askToKeep(undefined, no), false);
  assert.equal(await askToKeep({}, no), false);
  assert.equal(await askToKeep({ persist: async () => { throw new Error('denied'); } }, no), false);
});

test('a browser that would put the question to the friend is not asked', async () => {
  assert.equal(await askToKeep({ persisted: async () => false, persist: async () => assert.fail('asked') }, { asks: true }), false);
  assert.equal(await askToKeep({ persisted: async () => true, persist: async () => assert.fail('asked') }, { asks: true }), true);
});

test('Firefox puts it to the person; Chrome, Safari and Firefox on iOS do not', () => {
  assert.equal(browserAsks('Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0'), true);
  assert.equal(browserAsks('Mozilla/5.0 (Android 15; Mobile; rv:140.0) Gecko/140.0 Firefox/140.0'), true);
  assert.equal(browserAsks('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36'), false);
  assert.equal(browserAsks('Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1'), false);
  assert.equal(browserAsks('Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/140.0 Mobile/15E148 Safari/605.1.15'), false);
});
