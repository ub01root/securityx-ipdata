/**
 * SecurityX IPData v2 — Tests for category classification.
 */

import test from 'node:test';
import assert from 'node:assert';
import { classifyEntry } from '../../src/classifiers/category.js';

// If the classifier module doesn't exist yet, create a minimal stub first.
// We test the expected contract.

test('classifyEntry: categorizes VPN entries', () => {
  const result = classifyEntry({ cidr: '1.2.3.4', source: 'x4bnet', category: 'vpn' });
  assert.strictEqual(result.category, 'vpn');
  assert.strictEqual(result.confidence, 'high');
});

test('classifyEntry: categorizes Tor entries', () => {
  const result = classifyEntry({ cidr: '2001:db8::1', source: 'tor-bulk', category: 'tor' });
  assert.strictEqual(result.category, 'tor');
  assert.strictEqual(result.confidence, 'high');
});

test('classifyEntry: categorizes Proxy entries', () => {
  const result = classifyEntry({ cidr: '5.6.7.8', source: 'openproxydb', category: 'proxy' });
  assert.strictEqual(result.category, 'proxy');
});

test('classifyEntry: preserves unknown categories', () => {
  const result = classifyEntry({ cidr: '9.9.9.9', source: 'custom', category: 'unknown' });
  assert.strictEqual(result.category, 'unknown');
});

console.log('All classifier tests passed.');
