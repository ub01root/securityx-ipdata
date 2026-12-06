/**
 * SecurityX IPData v2 — X4BNet lists_vpn collector.
 *
 * Fetches plain-text CIDR lists from https://github.com/X4BNet/lists_vpn
 * and normalizes them per category (vpn, datacenter).
 */

import { fetchWithRetry, CollectorResult } from './base.js';
import { normalizeList } from '../normalizers/list.js';

const RAW_BASE = 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output';

/**
 * Category → remote file mapping.
 */
const FILES = {
  vpn: { ipv4: `${RAW_BASE}/vpn/ipv4.txt`, ipv6: `${RAW_BASE}/vpn/ipv6.txt` },
  datacenter: {
    ipv4: `${RAW_BASE}/datacenter/ipv4.txt`,
    ipv6: `${RAW_BASE}/datacenter/ipv6.txt`,
  },
};

/**
 * Collector for X4BNet.
 *
 * Input: { category: 'vpn' | 'datacenter' }
 * Output: CollectorResult with entries per IP version.
 */
export async function collectX4BNet({ category }) {
  const files = FILES[category];
  if (!files) {
    throw new Error(`x4bnet: unknown category ${category}`);
  }

  const allEntries = new Map(); // key: "ipv4|cidr" or "ipv6|cidr" -> { cidr, original }
  let totalInvalid = 0;
  const fetched = [];

  for (const [version, url] of Object.entries(files)) {
    const result = await fetchWithRetry(url);
    const normalized = normalizeList(result.text, { allowReserved: false });

    for (const cidr of normalized.toArray()) {
      const key = `${version}|${cidr}`;
      if (!allEntries.has(key)) {
        allEntries.set(key, {
          cidr,
          original: cidr,
          source: 'x4bnet',
          version: version === 'ipv4' ? 4 : 6,
        });
      }
    }

    totalInvalid += normalized.invalid.length;
    fetched.push({
      url,
      status: result.status,
      bytes: result.bytes,
      etag: result.etag,
      lastModified: result.lastModified,
      retries: result.retries,
      validCount: normalized.count,
      invalidCount: normalized.invalid.length,
      fetchedAt: new Date().toISOString(),
    });
  }

  return new CollectorResult({
    sourceId: 'x4bnet',
    category,
    version: 'mixed',
    entries: [...allEntries.values()],
    invalid: [],
    meta: {
      provider: 'X4BNet lists_vpn',
      url: `https://github.com/X4BNet/lists_vpn`,
      license: 'MIT',
      fetched,
      totalInvalid,
    },
  });
}

export default collectX4BNet;
