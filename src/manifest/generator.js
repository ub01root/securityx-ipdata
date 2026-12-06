/**
 * SecurityX IPData v2 — Manifest generator.
 *
 * Produces manifest.json with version, timestamps, counts, sources,
 * source status, checksums, and attribution.
 */

import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';

/**
 * Build the manifest object.
 */
export function buildManifest({
  version = '2.0.0',
  generatedAt = new Date().toISOString(),
  lastSuccessfulSync = null,
  files = [],        // Array of { path, content (string or Buffer), category, ipVersion, sourceId }
  sources = [],      // Array of source registry entries (JSON)
  license = 'MIT',
  attribution = 'SecurityX IPData',
}) {
  const fileInfos = {};
  let totalIpv4 = 0;
  let totalIpv6 = 0;
  let totalPrefixes = 0;
  const categories = {};
  const sourceStatus = {};

  for (const file of files) {
    const content = file.content;
    const bytes = typeof content === 'string' ? Buffer.byteLength(content, 'utf8') : content.length;
    const sha256 = createHash('sha256')
      .update(typeof content === 'string' ? content : content)
      .digest('hex');

    // Count lines (non-empty, non-comment).
    const text = typeof content === 'string' ? content : content.toString('utf8');
    const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.startsWith('#') && !l.startsWith(';'));

    const ipVersion = file.ipVersion || 'mixed';
    if (ipVersion === 'ipv4' || ipVersion === 'mixed') totalIpv4 += lines.length;
    if (ipVersion === 'ipv6' || ipVersion === 'mixed') totalIpv6 += lines.length;
    totalPrefixes += lines.length;

    const cat = file.category || 'unknown';
    if (!categories[cat]) categories[cat] = { ipv4: 0, ipv6: 0, total: 0, sources: [] };
    categories[cat].total += lines.length;
    if (ipVersion === 'ipv4') categories[cat].ipv4 += lines.length;
    if (ipVersion === 'ipv6') categories[cat].ipv6 += lines.length;
    if (file.sourceId && !categories[cat].sources.includes(file.sourceId)) {
      categories[cat].sources.push(file.sourceId);
    }

    fileInfos[file.path] = {
      lines: lines.length,
      bytes,
      sha256,
      category: cat,
      ipVersion,
      sourceId: file.sourceId || null,
    };

    if (file.sourceId) {
      sourceStatus[file.sourceId] = sourceStatus[file.sourceId] || {
        lastSync: generatedAt,
        count: 0,
        countV4: 0,
        countV6: 0,
      };
      sourceStatus[file.sourceId].count += lines.length;
      if (ipVersion === 'ipv4') sourceStatus[file.sourceId].countV4 += lines.length;
      if (ipVersion === 'ipv6') sourceStatus[file.sourceId].countV6 += lines.length;
    }
  }

  // Merge source registry info.
  for (const src of sources) {
    if (!sourceStatus[src.id]) {
      sourceStatus[src.id] = {
        lastSync: src.lastSync || null,
        count: src.count || 0,
        countV4: src.countV4 || 0,
        countV6: src.countV6 || 0,
      };
    }
  }

  return {
    version,
    generatedAt,
    lastSuccessfulSync,
    total_ipv4: totalIpv4,
    total_ipv6: totalIpv6,
    total_prefixes: totalPrefixes,
    categories,
    sources: sources.map((s) => ({
      id: s.id,
      name: s.name,
      category: s.category,
      status: s.status,
      lastSync: s.lastSync,
      count: s.count,
      countV4: s.countV4,
      countV6: s.countV6,
      license: s.license,
      attribution: s.attribution,
    })),
    sourceStatus,
    license,
    attribution,
    files: fileInfos,
  };
}

/**
 * Write manifest.json to a directory.
 */
export async function writeManifest(manifest, dir) {
  const { writeFile } = await import('node:fs/promises');
  const { join } = await import('node:path');
  const content = JSON.stringify(manifest, null, 2);
  await writeFile(join(dir, 'manifest.json'), `${content}\n`);
  return content;
}

export default { buildManifest, writeManifest };
