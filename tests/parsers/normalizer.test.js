/**
 * SecurityX IPData v2 — Tests for list normalizer.
 */

import test from 'node:test';
import assert from 'node:assert';
import { normalizeList, NormalizationResult } from '../../src/normalizers/list.js';

test('Normalizer: empty text', () => {
  const r = normalizeList('');
  assert.ok(r instanceof NormalizationResult);
  assert.strictEqual(r.count, 0);
  assert.strictEqual(r.totalLines, 0);
});

test('Normalizer: single IPv4', () => {
  const r = normalizeList('1.2.3.4');
  assert.strictEqual(r.count, 1);
  assert.ok(r.toArray().includes('1.2.3.4'));
});

test('Normalizer: deduplicates', () => {
  const r = normalizeList('1.2.3.4\n1.2.3.4\n1.2.3.4');
  assert.strictEqual(r.count, 1);
});

test('Normalizer: sorts output', () => {
  const r = normalizeList('3.3.3.3\n1.1.1.1\n2.2.2.2');
  const arr = r.toArray();
  assert.strictEqual(arr[0], '1.1.1.1');
  assert.strictEqual(arr[1], '2.2.2.2');
  assert.strictEqual(arr[2], '3.3.3.3');
});

test('Normalizer: skips comments and blanks', () => {
  const r = normalizeList('# comment\n\n1.2.3.4\n; another comment\n5.6.7.8');
  assert.strictEqual(r.count, 2);
  assert.strictEqual(r.empty, 3);
});

test('Normalizer: strips inline comments', () => {
  const r = normalizeList('1.2.3.4 # note');
  assert.strictEqual(r.count, 1);
  assert.ok(r.toArray().includes('1.2.3.4'));
});

test('Normalizer: invalid lines tracked', () => {
  const r = normalizeList('1.2.3.4\n999.999.999.999\n5.6.7.8');
  assert.strictEqual(r.count, 2);
  assert.strictEqual(r.invalid.length, 1);
  assert.strictEqual(r.invalid[0].reason, 'invalid IPv4 octet');
});

test('Normalizer: IPv6 with ::', () => {
  const r = normalizeList('::1\n2001:4860::1', { allowReserved: true });
  assert.strictEqual(r.count, 2);
});

test('Normalizer: CIDR notation', () => {
  const r = normalizeList('10.0.0.0/8\n172.16.0.0/12', { allowReserved: true });
  assert.strictEqual(r.count, 2);
  assert.ok(r.toArray().includes('10.0.0.0/8'));
  assert.ok(r.toArray().includes('172.16.0.0/12'));
});

console.log('All normalizer tests passed.');
