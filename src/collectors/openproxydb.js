/**
 * SecurityX IPData v2 — OpenProxyDB collector.
 *
 * Fetches https://github.com/NetworkCats/OpenProxyDB/releases/latest/download/proxy_blocks.csv
 * and categorizes rows into proxy, vpn, tor, webhost, cdn buckets.
 */

import { fetchWithRetry, CollectorResult } from './base.js';
import { normalizeList } from '../normalizers/list.js';

const CSV_URL =
  'https://github.com/NetworkCats/OpenProxyDB/releases/latest/download/proxy_blocks.csv';

const TRUTHY = new Set(['true', '1', 'yes', 'y']);

const CATEGORY_KEYS = ['proxy', 'vpn', 'tor', 'webhost', 'cdn'];

/**
 * Collector for OpenProxyDB.
 *
 * Output: CollectorResult per category. The caller decides how to merge.
 */
export async function collectOpenProxyDb() {
  const result = await fetchWithRetry(CSV_URL);

  const rows = result.text.split(/\r?\n/);
  const header = (rows.shift() ?? '').split(',').map((h) => h.trim().toLowerCase());
  const colIp = header.indexOf('ip');
  const cols = {};
  for (const key of CATEGORY_KEYS) {
    cols[key] = header.indexOf(key);
  }

  if (colIp < 0 || CATEGORY_KEYS.some((k) => cols[k] < 0)) {
    throw new Error(`openproxydb: unexpected header: ${header.join(',')}`);
  }

  // Per-category accumulators keyed by "ipv4|cidr" / "ipv6|cidr".
  const buckets = new Map(); // category -> Map<key, {cidr, original}>
  let invalid = 0;

  for (const row of rows) {
    if (!row.trim()) continue;
    const cells = row.split(',');
    const rawIp = (cells[colIp] ?? '').trim();
    if (!rawIp) {
      invalid += 1;
      continue;
    }

    // Detect IP version.
    const isV4 = rawIp.includes('.') && /^\d{1,3}(\.\d{1,3}){3}$/.test(rawIp);
    const isV6 = rawIp.includes(':') && /^[0-9a-fA-F:]+$/.test(rawIp);
    if (!isV4 && !isV6) {
      invalid += 1;
      continue;
    }
    const version = isV4 ? 4 : 6;

    for (const key of CATEGORY_KEYS) {
      const val = (cells[cols[key]] ?? '').trim().toLowerCase();
      if (!TRUTHY.has(val)) continue;

      const keyStr = `${version}|${rawIp}`;
      if (!buckets.has(key)) buckets.set(key, new Map());
      const catMap = buckets.get(key);
      if (!catMap.has(keyStr)) {
        catMap.set(keyStr, { cidr: rawIp, original: rawIp, source: 'openproxydb', version });
      }
    }
  }

  // Build a CollectorResult per category.
  const results = new Map();
  for (const key of CATEGORY_KEYS) {
    const catMap = buckets.get(key) || new Map();
    results.set(key, new CollectorResult({
      sourceId: 'openproxydb',
      category: key,
      version: 'mixed',
      entries: [...catMap.values()],
      invalid: [],
      meta: {
        provider: 'NetworkCats OpenProxyDB',
        url: CSV_URL,
        license: 'CC0-1.0',
        fetched: [{
          url: CSV_URL,
          status: result.status,
          bytes: result.bytes,
          etag: result.etag,
          lastModified: result.lastModified,
          retries: result.retries,
          validCount: catMap.size,
          invalidCount: invalid,
          fetchedAt: new Date().toISOString(),
        }],
      },
    }));
  }

  return results;
}

export default collectOpenProxyDb;
