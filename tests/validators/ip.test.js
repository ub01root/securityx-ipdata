/**
 * SecurityX IPData v2 — Tests for IP validators.
 *
 * Run with: node --test tests/validators/ip.test.js
 */

import test from 'node:test';
import assert from 'node:assert';
import {
  validateIp,
  validateIpv4,
  validateIpv6,
  validateCidrLine,
  isReservedIpv4,
  isReservedIpv6,
} from '../../src/validators/ip.js';

// ---------------------------------------------------------------------------
// IPv4
// ---------------------------------------------------------------------------

test('IPv4: valid address', () => {
  const r = validateIpv4('1.2.3.4');
  assert.ok(r.valid);
  assert.strictEqual(r.ip, '1.2.3.4');
  assert.strictEqual(r.prefix, 32);
});

test('IPv4: valid CIDR /24', () => {
  const r = validateIpv4('1.2.3.0/24');
  assert.ok(r.valid);
  assert.strictEqual(r.prefix, 24);
});

test('IPv4: invalid octet > 255', () => {
  const r = validateIpv4('256.1.1.1');
  assert.ok(!r.valid);
  assert.strictEqual(r.reason, 'invalid IPv4 octet');
});

test('IPv4: invalid prefix > 32', () => {
  const r = validateIpv4('1.2.3.4/33');
  assert.ok(!r.valid);
  assert.strictEqual(r.reason, 'invalid IPv4 prefix length');
});

test('IPv4: host bits set', () => {
  const r = validateIpv4('1.2.3.1/24');
  assert.ok(!r.valid);
  assert.strictEqual(r.reason, 'IPv4 host bits set');
});

test('IPv4: reserved (private) rejected by default', () => {
  const r = validateIpv4('192.168.1.1');
  assert.ok(!r.valid);
  assert.strictEqual(r.reason, 'reserved IPv4 address');
});

test('IPv4: reserved allowed when allowReserved=true', () => {
  const r = validateIpv4('192.168.1.1', { allowReserved: true });
  assert.ok(r.valid);
});

test('IPv4: 0.0.0.0/0 with allowReserved', () => {
  const r = validateIpv4('0.0.0.0/0', { allowReserved: true });
  assert.ok(r.valid);
  assert.strictEqual(r.prefix, 0);
});

test('IPv4: not enough octets', () => {
  const r = validateIpv4('1.2.3');
  assert.ok(!r.valid);
});

// ---------------------------------------------------------------------------
// IPv6
// ---------------------------------------------------------------------------

test('IPv6: valid full address (public)', () => {
  const r = validateIpv6('2001:4860:4860::8888');
  assert.ok(r.valid);
  assert.strictEqual(r.prefix, 128);
});

test('IPv6: compressed :: address (public)', () => {
  const r = validateIpv6('2a00:1450::');
  assert.ok(r.valid);
});

test('IPv6: invalid prefix > 128', () => {
  const r = validateIpv6('2001:4860::/129');
  assert.ok(!r.valid);
  assert.strictEqual(r.reason, 'invalid IPv6 prefix length');
});

test('IPv6: reserved (documentation 2001:db8::/32) rejected', () => {
  const r = validateIpv6('2001:db8::1');
  assert.ok(!r.valid);
  assert.strictEqual(r.reason, 'reserved IPv6 address');
});

test('IPv6: multicast ff00::/8 rejected', () => {
  const r = validateIpv6('ff02::1');
  assert.ok(!r.valid);
  assert.strictEqual(r.reason, 'reserved IPv6 address');
});

test('IPv6: :: (unspecified) rejected', () => {
  const r = validateIpv6('::');
  assert.ok(!r.valid);
});

// ---------------------------------------------------------------------------
// Generic validateIp
// ---------------------------------------------------------------------------

test('validateIp: detects IPv4', () => {
  const r = validateIp('8.8.8.8');
  assert.ok(r.valid);
  assert.strictEqual(r.version, 4);
});

test('validateIp: detects IPv6', () => {
  const r = validateIp('2001:4860:4860::8888');
  assert.ok(r.valid);
  assert.strictEqual(r.version, 6);
});

test('validateIp: empty string invalid', () => {
  const r = validateIp('');
  assert.ok(!r.valid);
});

test('validateIp: garbage invalid', () => {
  const r = validateIp('not an ip');
  assert.ok(!r.valid);
});

// ---------------------------------------------------------------------------
// validateCidrLine
// ---------------------------------------------------------------------------

test('validateCidrLine: valid IPv4 CIDR', () => {
  const r = validateCidrLine('1.2.3.0/24');
  assert.ok(r.valid);
});

test('validateCidrLine: valid IPv6 CIDR', () => {
  const r = validateCidrLine('2001:4860::/32', { allowReserved: true });
  assert.ok(r.valid);
});

test('validateCidrLine: comment line invalid', () => {
  const r = validateCidrLine('# comment');
  assert.ok(!r.valid);
});

// ---------------------------------------------------------------------------
// Reserved checks
// ---------------------------------------------------------------------------

test('isReservedIpv4: 10.0.0.1 reserved', () => {
  assert.ok(isReservedIpv4([10, 0, 0, 1]));
});

test('isReservedIpv4: 8.8.8.8 not reserved', () => {
  assert.ok(!isReservedIpv4([8, 8, 8, 8]));
});

test('isReservedIpv6: fc00::1 reserved (ULA)', () => {
  assert.ok(isReservedIpv6([0xfc00, 0, 0, 0, 0, 0, 0, 1]));
});

test('isReservedIpv6: 2001:4860:: not reserved', () => {
  assert.ok(!isReservedIpv6([0x2001, 0x4860, 0, 0, 0, 0, 0, 0]));
});

console.log('All IP validator tests passed.');
