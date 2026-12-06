/**
 * SecurityX IPData v2 — Tor collector.
 *
 * Fetches from:
 *   https://check.torproject.org/torbulkexitlist   (plain text, one IP per line)
 *   https://onionoo.torproject.org/                 (JSON, relay details)
 */

import { fetchWithRetry, CollectorResult } from './base.js';
import { validateIp } from '../validators/ip.js';

const TOR_BULK_URL = 'https://check.torproject.org/torbulkexitlist';
// flag=Exit limits to exit nodes only; limit=5000 enables pagination.
const ONIONOO_URL = 'https://onionoo.torproject.org/details?type=relay&running=true&flag=Exit&limit=5000';

/**
 * Collect Tor exit nodes from the bulk exit list (plain text).
 */
async function collectTorBulk() {
  const result = await fetchWithRetry(TOR_BULK_URL);

  const ipv4 = new Set();
  const ipv6 = new Set();
  let invalid = 0;

  for (const raw of result.text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const v = validateIp(line, { allowReserved: false });
    if (v.valid) {
      if (v.version === 4) ipv4.add(line);
      else ipv6.add(line);
    } else {
      invalid += 1;
    }
  }

  return new CollectorResult({
    sourceId: 'tor-bulk',
    category: 'tor',
    version: 'mixed',
    entries: [
      ...[...ipv4].map((ip) => ({ cidr: ip, original: ip, source: 'tor-bulk', version: 4 })),
      ...[...ipv6].map((ip) => ({ cidr: ip, original: ip, source: 'tor-bulk', version: 6 })),
    ],
    invalid: [],
    meta: {
      provider: 'Tor Project (bulk exit list)',
      url: TOR_BULK_URL,
      license: 'public',
      fetched: [{
        url: TOR_BULK_URL,
        status: result.status,
        bytes: result.bytes,
        etag: result.etag,
        lastModified: result.lastModified,
        retries: result.retries,
        validCount: ipv4.size + ipv6.size,
        invalidCount: invalid,
        fetchedAt: new Date().toISOString(),
      }],
    },
  });
}

/**
 * Collect Tor relay details from Onionoo (for Tor exit node classification).
 * Onionoo returns Exit nodes with their exit addresses.
 */
async function collectTorOnionoo() {
  const result = await fetchWithRetry(ONIONOO_URL);
  const data = JSON.parse(result.text);

  const ipv4 = new Set();
  const ipv6 = new Set();
  let invalid = 0;

  const relays = data?.relays ?? [];
  for (const relay of relays) {
    // Onionoo exit addresses are in "exit_addresses" (IPv4) and "exit_addresses_v6" (IPv6).
    const exitsV4 = relay?.exit_addresses ?? [];
    const exitsV6 = relay?.exit_addresses_v6 ?? [];

    // Also extract IP from or_addresses (format "ip:port").
    const orAddresses = relay?.or_addresses ?? [];
    const orV4 = [];
    const orV6 = [];
    for (const addr of orAddresses) {
      const match = addr.match(/^([0-9a-fA-F:.]+):\d+$/);
      if (match) {
        if (match[1].includes(':')) orV6.push(match[1]);
        else orV4.push(match[1]);
      }
    }

    for (const ip of exitsV4) {
      const v = validateIp(ip, { allowReserved: false });
      if (v.valid && v.version === 4) ipv4.add(ip);
      else invalid += 1;
    }
    for (const ip of exitsV6) {
      const v = validateIp(ip, { allowReserved: false });
      if (v.valid && v.version === 6) ipv6.add(ip);
      else invalid += 1;
    }
    for (const ip of orV4) {
      const v = validateIp(ip, { allowReserved: false });
      if (v.valid && v.version === 4) ipv4.add(ip);
      else invalid += 1;
    }
    for (const ip of orV6) {
      const v = validateIp(ip, { allowReserved: false });
      if (v.valid && v.version === 6) ipv6.add(ip);
      else invalid += 1;
    }
  }

  return new CollectorResult({
    sourceId: 'tor-onionoo',
    category: 'tor',
    version: 'mixed',
    entries: [
      ...[...ipv4].map((ip) => ({ cidr: ip, original: ip, source: 'tor-onionoo', version: 4 })),
      ...[...ipv6].map((ip) => ({ cidr: ip, original: ip, source: 'tor-onionoo', version: 6 })),
    ],
    invalid: [],
    meta: {
      provider: 'Tor Project (Onionoo)',
      url: ONIONOO_URL,
      license: 'public',
      fetched: [{
        url: ONIONOO_URL,
        status: result.status,
        bytes: result.bytes,
        etag: result.etag,
        lastModified: result.lastModified,
        retries: result.retries,
        validCount: ipv4.size + ipv6.size,
        invalidCount: invalid,
        fetchedAt: new Date().toISOString(),
      }],
    },
  });
}

export { collectTorBulk, collectTorOnionoo };
