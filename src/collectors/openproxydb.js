/**
 * SecurityX IPData v2 — OpenProxyDB collector.
 *
 * Fetches https://github.com/NetworkCats/OpenProxyDB/releases/latest/download/proxy_blocks.csv
 * and categorizes rows into proxy, vpn, tor, webhost, cdn buckets.
 */

import { fetchWithRetry, CollectorResult } from './base.js';
import { validateIp } from '../validators/ip.js';

const CSV_URL =
  'https://github.com/NetworkCats/OpenProxyDB/releases/latest/download/proxy_blocks.csv';

const TRUTHY = new Set(['true', '1', 'yes', 'y']);

const CATEGORY_KEYS = ['proxy', 'vpn', 'tor', 'webhost', 'cdn'];

/**
 * Collector for OpenProxyDB.
 *
 * Output: CollectorResult per category. The caller decides how to merge.
 *
 * @param {Object} opts - options
 * @param {Function} [opts.fetchFn] - optional fetch function for testing (defaults to fetchWithRetry)
 */
export async function collectOpenProxyDb({ fetchFn = fetchWithRetry } = {}) {
  const result = await fetchFn(CSV_URL);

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

    // Detect IP version using the shared validator (handles CIDR notation).
    const validation = validateIp(rawIp, { allowReserved: true });
    if (!validation.valid) {
      invalid += 1;
      continue;
    }
    const version = validation.version;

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
