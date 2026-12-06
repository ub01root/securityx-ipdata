/**
 * SecurityX IPData v2 — Tests for OpenProxyDB parser.
 */

import test from 'node:test';
import assert from 'node:assert';
import { collectOpenProxyDb } from '../../src/collectors/openproxydb.js';

// Sample OpenProxyDB CSV content.
const SAMPLE_CSV = `ip,anonblock,proxy,vpn,cdn,public-wifi,rangeblock,school-block,tor,webhost
1.2.3.4,true,true,false,false,false,false,false,false,true
5.6.7.8/32,false,true,false,false,false,false,false,false,false
9.9.9.9,false,false,true,false,false,false,false,false,false
invalid-ip,true,true,false,false,false,false,false,false,false
2001:db8::1,false,true,false,false,false,false,false,false,false
2001:db8::2,false,false,true,false,false,false,false,false,false
`;

function makeFetch(csvText) {
  return async () => ({
    text: csvText,
    url: 'https://example.com/proxy_blocks.csv',
    status: 200,
    bytes: csvText.length,
    etag: '"abc"',
    lastModified: 'Wed, 01 Jan 2026 00:00:00 GMT',
    retries: 0,
  });
}

test('openproxydb: parses CSV headers and categorizes', async () => {
  const results = await collectOpenProxyDb({ fetchFn: makeFetch(SAMPLE_CSV) });

  // Proxy bucket should have 1.2.3.4 and 5.6.7.8/32.
  const proxy = results.get('proxy');
  assert.ok(proxy, 'proxy bucket exists');
  const proxyV4 = proxy.entries.filter((e) => e.version === 4).map((e) => e.cidr);
  assert.ok(proxyV4.includes('1.2.3.4'), '1.2.3.4 in proxy');
  assert.ok(proxyV4.includes('5.6.7.8/32'), '5.6.7.8/32 in proxy');

  // VPN bucket should have 9.9.9.9.
  const vpn = results.get('vpn');
  assert.ok(vpn, 'vpn bucket exists');
  const vpnV4 = vpn.entries.filter((e) => e.version === 4).map((e) => e.cidr);
  assert.ok(vpnV4.includes('9.9.9.9'), '9.9.9.9 in vpn');

  // Webhost bucket should have 1.2.3.4.
  const webhost = results.get('webhost');
  assert.ok(webhost, 'webhost bucket exists');
  const webhostV4 = webhost.entries.filter((e) => e.version === 4).map((e) => e.cidr);
  assert.ok(webhostV4.includes('1.2.3.4'), '1.2.3.4 in webhost');

  // IPv6 entries.
  const proxyV6 = proxy.entries.filter((e) => e.version === 6).map((e) => e.cidr);
  assert.ok(proxyV6.includes('2001:db8::1'), '2001:db8::1 in proxy v6');
  const vpnV6 = vpn.entries.filter((e) => e.version === 6).map((e) => e.cidr);
  assert.ok(vpnV6.includes('2001:db8::2'), '2001:db8::2 in vpn v6');

  // Invalid IP should not appear.
  const allV4 = [...proxyV4, ...vpnV4];
  assert.ok(!allV4.includes('invalid-ip'), 'invalid-ip not in any bucket');
});

test('openproxydb: throws on unexpected header', async () => {
  await assert.rejects(
    collectOpenProxyDb({
      fetchFn: async () => ({
        text: 'bad,header\n1.2.3.4,true,false',
        url: 'https://example.com/bad.csv',
        status: 200,
        bytes: 30,
        etag: '"abc"',
        lastModified: null,
        retries: 0,
      }),
    }),
    /openproxydb: unexpected header: bad,header/
  );
});

console.log('All OpenProxyDB parser tests passed.');
