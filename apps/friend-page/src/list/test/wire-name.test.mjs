// The owner's name as the link has it (C67): the page shows it trimmed, and keeps it byte for byte for handshake 3,
// whose transcript binds it (invite.md § Notation). A trimmed name in the transcript fails the owner's proof check.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { readLink } from '../link.mjs';

const base = {
  v: 3, type: 'batonly-pair', versions: [1], relay: 'wss://relay.batonly.ai/v1',
  device_id: `${'A'.repeat(42)}A`, enc_pk: `${'B'.repeat(42)}A`, secret: `${'C'.repeat(42)}A`, expires_at: '2026-12-16T12:00:00Z',
};
const hashOf = (p) => `#${Buffer.from(JSON.stringify(p), 'utf8').toString('base64url')}`;

test('a name with spaces at its ends: shown trimmed, kept exactly for the handshake', () => {
  const l = readLink(hashOf({ ...base, name: ' Sam ' }));
  assert.equal(l.name, 'Sam');
  assert.equal(l.wire_name, ' Sam ');
});

test('no name, or only spaces: none shown; the handshake has the link\'s own', () => {
  assert.equal(readLink(hashOf(base)).wire_name, null);
  const blank = readLink(hashOf({ ...base, name: '   ' }));
  assert.equal(blank.name, null);
  assert.equal(blank.wire_name, '   ');
});
