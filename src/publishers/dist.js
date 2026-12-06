/**
 * SecurityX IPData v2 — Dist publisher.
 *
 * Writes categorized IPv4/IPv6 files to dist/ and generates legacy-format
 * files for Guard SecurityX compatibility (flat names like vpn-ipv4.txt at
 * repo root level for the release channel).
 *
 * Always creates empty placeholder files for every expected category/version
 * combination, so downstream workflows never fail due to missing files
 * when a provider is temporarily unavailable.
 */

import { writeFile, readFile, mkdir, access } from 'node:fs/promises';
import { join } from 'node:path';

/**
 * Legacy file name mapping for Guard SecurityX compatibility.
 * Guard SecurityX consumes: vpn-ipv4.txt, vpn-ipv6.txt, datacenter-ipv4.txt,
 * datacenter-ipv6.txt, proxy-ipv4.txt, proxy-ipv6.txt, tor-ipv4.txt,
 * tor-ipv6.txt, webhost-ipv4.txt, webhost-ipv6.txt, cdn-ipv4.txt, cdn-ipv6.txt
 */
const LEGACY_MAP = {
  vpn: ['vpn-ipv4.txt', 'vpn-ipv6.txt'],
  datacenter: ['datacenter-ipv4.txt', 'datacenter-ipv6.txt'],
  proxy: ['proxy-ipv4.txt', 'proxy-ipv6.txt'],
  tor: ['tor-ipv4.txt', 'tor-ipv6.txt'],
  hosting: ['webhost-ipv4.txt', 'webhost-ipv6.txt'],
  webhost: ['webhost-ipv4.txt', 'webhost-ipv6.txt'],
  cdn: ['cdn-ipv4.txt', 'cdn-ipv6.txt'],
};

/**
 * All expected category/version combinations that must exist on disk.
 */
const EXPECTED_FILES = [
  { category: 'vpn', version: 'ipv4' },
  { category: 'vpn', version: 'ipv6' },
  { category: 'datacenter', version: 'ipv4' },
  { category: 'datacenter', version: 'ipv6' },
  { category: 'proxy', version: 'ipv4' },
  { category: 'proxy', version: 'ipv6' },
  { category: 'tor', version: 'ipv4' },
  { category: 'tor', version: 'ipv6' },
  { category: 'hosting', version: 'ipv4' },
  { category: 'hosting', version: 'ipv6' },
  { category: 'cdn', version: 'ipv4' },
  { category: 'cdn', version: 'ipv6' },
  { category: 'residential', version: 'ipv4' },
  { category: 'residential', version: 'ipv6' },
  { category: 'relay', version: 'ipv4' },
  { category: 'relay', version: 'ipv6' },
  { category: 'threat-intelligence', version: 'ipv4' },
  { category: 'threat-intelligence', version: 'ipv6' },
];

/**
 * Publish categorized entries to dist/<category>/ipv4.txt and ipv6.txt,
 * plus legacy flat files for Guard SecurityX compatibility.
 */
export async function publishDist({
  distDir = 'dist',
  entriesByCategory, // Map<category, { ipv4: string[], ipv6: string[] }>
  writeLegacy = true,
  legacyDir = '.',
}) {
  const published = [];

  for (const [category, versions] of entriesByCategory) {
    for (const [version, rawEntries] of Object.entries(versions)) {
      if (!rawEntries || rawEntries.length === 0) continue;
      // Dedupe across contributing sources before writing.
      const entries = [...new Set(rawEntries)];

      const catDir = join(distDir, category);
      await mkdir(catDir, { recursive: true });

      const fileName = `${version}.txt`;
      const filePath = join(catDir, fileName);
      const content = entries.join('\n') + '\n';

      await writeFile(filePath, content);

      published.push({
        path: filePath,
        category,
        ipVersion: version,
        lines: entries.length,
        sourceId: entries[0]?.sourceId || null,
      });

      // Legacy flat file for Guard SecurityX compatibility.
      if (writeLegacy && LEGACY_MAP[category]) {
        const legacyName = LEGACY_MAP[category].find((n) => n.endsWith(`-${version}.txt`));
        if (legacyName) {
          // Append to legacy file (union across categories if needed).
          const legacyPath = join(legacyDir, legacyName);
          // Read existing if present to avoid duplicates (union semantics).
          let existing = new Set();
          try {
            const existingText = await readFile(legacyPath, 'utf8');
            for (const line of existingText.split(/\r?\n/)) {
              const t = line.trim();
              if (t && !t.startsWith('#')) existing.add(t);
            }
          } catch {
            // File doesn't exist yet — start fresh.
          }

          const combined = new Set([...existing, ...entries]);
          await writeFile(legacyPath, [...combined].sort().join('\n') + '\n');

          published.push({
            path: legacyPath,
            category,
            ipVersion: version,
            lines: combined.size,
            sourceId: 'legacy-union',
            legacy: true,
          });
        }
      }
    }
  }

  // Ensure every expected category/version file exists on disk, even if empty.
  // This prevents downstream workflows from failing when a provider is
  // temporarily unavailable.
  for (const { category, version } of EXPECTED_FILES) {
    const catDir = join(distDir, category);
    await mkdir(catDir, { recursive: true });
    const filePath = join(catDir, `${version}.txt`);
    try {
      await access(filePath);
      // File already exists, skip.
    } catch {
      // File does not exist — create an empty placeholder with a comment.
      const content = `# Empty: no data for ${category}/${version} in this run.\n`;
      await writeFile(filePath, content);
      published.push({
        path: filePath,
        category,
        ipVersion: version,
        lines: 0,
        sourceId: null,
        empty: true,
      });
    }
  }

  return published;
}

export default { publishDist, LEGACY_MAP, EXPECTED_FILES };
