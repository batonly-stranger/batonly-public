// The kind of device the page sends with its join (C67; Dee, 15 Dec): a kind it is sure of, else `other`.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { KINDS, deviceKind } from '../kind.mjs';

const UA = {
  iphone: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
  ipad: 'Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1',
  macSafari: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
  androidPhone: 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
  androidTablet: 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  androidFirefox: 'Mozilla/5.0 (Android 14; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0',
  desktopLinux: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  windows: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0',
  chromebook: 'Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
};

test('every kind of the list, when the page is sure', () => {
  assert.equal(deviceKind({ userAgent: UA.iphone, maxTouchPoints: 5 }), 'iphone');
  assert.equal(deviceKind({ userAgent: UA.ipad, maxTouchPoints: 5 }), 'ipad');
  assert.equal(deviceKind({ userAgent: UA.androidPhone, maxTouchPoints: 5, userAgentData: { mobile: true, platform: 'Android' } }), 'android_phone');
  assert.equal(deviceKind({ userAgent: UA.androidTablet, maxTouchPoints: 10, userAgentData: { mobile: false, platform: 'Android' } }), 'android_tablet');
  assert.equal(deviceKind({ userAgent: UA.macSafari, maxTouchPoints: 0 }), 'mac');
  assert.equal(deviceKind({ userAgent: UA.windows, maxTouchPoints: 0, userAgentData: { mobile: false, platform: 'Windows' } }), 'windows');
  assert.equal(deviceKind({ userAgent: UA.desktopLinux, maxTouchPoints: 0, userAgentData: { mobile: false, platform: 'Linux' } }), 'linux');
  assert.equal(deviceKind({ userAgent: UA.chromebook, maxTouchPoints: 0, userAgentData: { mobile: false, platform: 'Chrome OS' } }), 'chromebook');
});

test('Android, unsure: no client hints, or the two signals disagree', () => {
  // Firefox on Android has no client hints: a phone or a tablet only by guessing.
  assert.equal(deviceKind({ userAgent: UA.androidFirefox, maxTouchPoints: 5 }), 'other');
  // Chrome's phone mark without the hint, and the hint without the mark.
  assert.equal(deviceKind({ userAgent: UA.androidPhone, maxTouchPoints: 5 }), 'other');
  assert.equal(deviceKind({ userAgent: UA.androidPhone, maxTouchPoints: 5, userAgentData: { mobile: false, platform: 'Android' } }), 'other');
  assert.equal(deviceKind({ userAgent: UA.androidTablet, maxTouchPoints: 5, userAgentData: { mobile: true, platform: 'Android' } }), 'other');
  // A desktop-mode request on an Android phone: the user agent says Linux, the hint says Android.
  assert.equal(deviceKind({ userAgent: UA.desktopLinux, maxTouchPoints: 5, userAgentData: { mobile: false, platform: 'Android' } }), 'other');
});

test('a touch screen where a computer would have none, or nothing known: other', () => {
  // Desktop-mode Safari says Macintosh on an iPad and on an iPhone alike.
  assert.equal(deviceKind({ userAgent: UA.macSafari, maxTouchPoints: 5 }), 'other');
  assert.equal(deviceKind({ userAgent: UA.macSafari }), 'other');
  // A desktop-mode Android browser without client hints says X11; Linux.
  assert.equal(deviceKind({ userAgent: UA.desktopLinux, maxTouchPoints: 5 }), 'other');
  assert.equal(deviceKind({ userAgent: UA.desktopLinux }), 'other');
  assert.equal(deviceKind({ userAgent: '' }), 'other');
  assert.equal(deviceKind({}), 'other');
  assert.equal(deviceKind({ userAgent: 'Mozilla/5.0 (iPod touch; CPU iPhone OS 15_0 like Mac OS X)' }), 'other');
});

test('the list is the protocol\'s closed list', () => {
  assert.deepEqual([...KINDS], ['iphone', 'ipad', 'android_phone', 'android_tablet', 'mac', 'windows', 'linux', 'chromebook', 'other']);
});
