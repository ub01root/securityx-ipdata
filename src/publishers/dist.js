/**
 * SecurityX IPData v2 — Dist publisher.
 *
 * Writes categorized IPv4/IPv6 files to dist/ and generates legacy-format
 * files for Guard SecurityX compatibility (flat names like vpn-ipv4.txt at
 * repo root level for the release channel).
 */

import { writeFile, mkdir } from 'node:fs/promises';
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
  cdn: ['cdn-ipv4.txt', 'cdn-ipv6.txt'],
};

/**
 * Publish categorized entries to dist/<category>/ipv4.txt and ipv6.txt,
 * plus legacy flat files for Guard SecurityX.
 */
export async function publishDist({
  distDir = 'dist',
  entriesByCategory, // Map<category, { ipv4: string[], ipv6: string[] }>
  writeLegacy = true,
  legacyDir = '.',
}) {
  const published = [];

  for (const [category, versions] of entriesByCategory) {
    for (const [version, entries] of Object.entries(versions)) {
      if (!entries || entries.length === 0) continue;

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
            const { readFile } = await import('node:fs/promises');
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

  return published;
}

export default { publishDist, LEGACY_MAP };
