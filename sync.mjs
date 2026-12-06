#!/usr/bin/env node
/**
 * SecurityX IPData v2 — Sync orchestrator.
 *
 * Modular entry point: collects from all registered sources, validates,
 * normalizes, classifies, and publishes to dist/ + manifest.json.
 *
 *   node sync.mjs            # write to ./dist
 *   node sync.mjs --out=dist # custom output dir
 *
 * Runs on stock Node 20+. No dependencies.
 */

import { mkdir, writeFile, readFile } from 'node:fs/promises';
import { join } from 'node:path';

import { fetchWithRetry, CollectorResult } from './src/collectors/base.js';
import { normalizeList } from './src/normalizers/list.js';
import { SourceRegistry, SOURCE_STATUS } from './src/provenance/registry.js';
import { buildManifest, writeManifest } from './src/manifest/generator.js';
import { publishDist } from './src/publishers/dist.js';
import { collectX4BNet } from './src/collectors/x4bnet.js';
import { collectOpenProxyDb } from './src/collectors/openproxydb.js';
import {
  collectNordvpn,
  collectPia,
  collectMullvad,
  collectProtonvpn,
} from './src/collectors/vendors.js';
import {
  collectTorBulk,
  collectTorOnionoo,
} from './src/collectors/tor.js';

const OUT_DIR = (() => {
  const arg = process.argv.find((a) => a.startsWith('--out='));
  return arg ? arg.slice('--out='.length) : 'dist';
})();

const USER_AGENT = 'SecurityX-IPData/2.0 (+https://github.com/ub01root/securityx-ipdata)';

// ---------------------------------------------------------------------------
// Source registry (v2)
// ---------------------------------------------------------------------------

const registry = new SourceRegistry();

// Mandatory sources (failure does not abort the whole run, but is logged).
registry.register({
  id: 'x4bnet-vpn',
  name: 'X4BNet lists_vpn (VPN)',
  category: 'vpn',
  url: 'https://github.com/X4BNet/lists_vpn',
  format: 'txt',
  license: 'MIT',
  attribution: 'X4BNet',
  mandatory: true,
  ipFamily: 'mixed',
});
registry.register({
  id: 'x4bnet-datacenter',
  name: 'X4BNet lists_vpn (Datacenter)',
  category: 'datacenter',
  url: 'https://github.com/X4BNet/lists_vpn',
  format: 'txt',
  license: 'MIT',
  attribution: 'X4BNet',
  mandatory: true,
  ipFamily: 'mixed',
});
registry.register({
  id: 'openproxydb',
  name: 'NetworkCats OpenProxyDB',
  category: 'proxy',
  url: 'https://github.com/NetworkCats/OpenProxyDB',
  format: 'csv',
  license: 'CC0-1.0',
  attribution: 'NetworkCats',
  mandatory: true,
  ipFamily: 'mixed',
});

// Optional vendor feeds (failure is tolerated).
registry.register({
  id: 'nordvpn',
  name: 'NordVPN',
  category: 'vpn',
  url: 'https://api.nordvpn.com/v1/servers',
  format: 'json-array',
  license: 'public API',
  attribution: 'NordVPN',
  mandatory: false,
  ipFamily: 'mixed',
});
registry.register({
  id: 'pia',
  name: 'Private Internet Access',
  category: 'vpn',
  url: 'https://serverlist.piaservers.net/vpninfo/servers/v6',
  format: 'json-array',
  license: 'public API',
  attribution: 'PIA',
  mandatory: false,
  ipFamily: 'ipv4',
});
registry.register({
  id: 'mullvad',
  name: 'Mullvad',
  category: 'vpn',
  url: 'https://api.mullvad.net/www/relays/all/',
  format: 'json',
  license: 'public API',
  attribution: 'Mullvad',
  mandatory: false,
  ipFamily: 'mixed',
});
registry.register({
  id: 'protonvpn',
  name: 'ProtonVPN',
  category: 'vpn',
  url: 'https://api.protonvpn.ch/vpn/logicals',
  format: 'json',
  license: 'public API',
  attribution: 'ProtonVPN',
  mandatory: false,
  ipFamily: 'mixed',
});
registry.register({
  id: 'tor-bulk',
  name: 'Tor Project bulk exit list',
  category: 'tor',
  url: 'https://check.torproject.org/torbulkexitlist',
  format: 'txt',
  license: 'public',
  attribution: 'Tor Project',
  mandatory: true,
  ipFamily: 'mixed',
});
registry.register({
  id: 'tor-onionoo',
  name: 'Tor Project Onionoo',
  category: 'tor',
  url: 'https://onionoo.torproject.org/',
  format: 'json',
  license: 'public',
  attribution: 'Tor Project',
  mandatory: false,
  ipFamily: 'mixed',
});

// ---------------------------------------------------------------------------
// Main orchestration
// ---------------------------------------------------------------------------

async function main() {
  await mkdir(OUT_DIR, { recursive: true });

  const now = new Date().toISOString();
  const allFiles = []; // { path, content, category, ipVersion, sourceId }
  const sourceInfos = []; // for manifest sources array
  let hadMandatoryFailure = false;

  // ---- X4BNet ----
  for (const category of ['vpn', 'datacenter']) {
    try {
      const result = await collectX4BNet({ category });
      const entry = registry.get('x4bnet-' + category);
      if (entry) {
        entry.lastSync = now;
        entry.count = result.entries.length;
        entry.status = SOURCE_STATUS.ACTIVE;
      }

      // Split by IP version.
      const byVersion = { ipv4: [], ipv6: [] };
      for (const e of result.entries) {
        byVersion[e.version === 4 ? 'ipv4' : 'ipv6'].push(e.cidr);
      }

      for (const version of ['ipv4', 'ipv6']) {
        if (byVersion[version].length > 0) {
          const fileName = `${category}-${version}.txt`;
          allFiles.push({
            path: join(OUT_DIR, fileName),
            content: byVersion[version].join('\n') + '\n',
            category,
            ipVersion: version,
            sourceId: 'x4bnet-' + category,
          });
        }
      }

      sourceInfos.push({
        id: result.sourceId,
        name: entry?.name || 'X4BNet',
        category,
        status: entry?.status || SOURCE_STATUS.ACTIVE,
        lastSync: now,
        count: result.entries.length,
        countV4: byVersion.ipv4.length,
        countV6: byVersion.ipv6.length,
        license: 'MIT',
        attribution: 'X4BNet',
      });
      console.log(`[x4bnet:${category}] ${result.entries.length} entries`);
    } catch (err) {
      const entry = registry.get('x4bnet-' + category);
      if (entry) {
        entry.status = SOURCE_STATUS.DEGRADED;
        entry.error = err.message;
      }
      if (registry.get('x4bnet-' + category)?.mandatory) hadMandatoryFailure = true;
      console.error(`[x4bnet:${category}] FAILED: ${err.message}`);
    }
  }

  // ---- OpenProxyDB ----
  try {
    const results = await collectOpenProxyDb();
    for (const [category, result] of results) {
      const entry = registry.get('openproxydb');
      if (entry) {
        entry.lastSync = now;
        entry.count = result.entries.length;
        entry.status = SOURCE_STATUS.ACTIVE;
      }

      const byVersion = { ipv4: [], ipv6: [] };
      for (const e of result.entries) {
        byVersion[e.version === 4 ? 'ipv4' : 'ipv6'].push(e.cidr);
      }

      for (const version of ['ipv4', 'ipv6']) {
        if (byVersion[version].length > 0) {
          const fileName = `${category}-${version}.txt`;
          allFiles.push({
            path: join(OUT_DIR, fileName),
            content: byVersion[version].join('\n') + '\n',
            category,
            ipVersion: version,
            sourceId: 'openproxydb',
          });
        }
      }

      sourceInfos.push({
        id: result.sourceId,
        name: entry?.name || 'OpenProxyDB',
        category,
        status: entry?.status || SOURCE_STATUS.ACTIVE,
        lastSync: now,
        count: result.entries.length,
        countV4: byVersion.ipv4.length,
        countV6: byVersion.ipv6.length,
        license: 'CC0-1.0',
        attribution: 'NetworkCats',
      });
      console.log(`[openproxydb:${category}] ${result.entries.length} entries`);
    }
  } catch (err) {
    const entry = registry.get('openproxydb');
    if (entry) {
      entry.status = SOURCE_STATUS.DEGRADED;
      entry.error = err.message;
    }
    hadMandatoryFailure = true;
    console.error(`[openproxydb] FAILED: ${err.message}`);
  }

  // ---- Vendor feeds ----
  const vendorCollectors = [
    { id: 'nordvpn', fn: collectNordvpn, category: 'vpn' },
    { id: 'pia', fn: collectPia, category: 'vpn' },
    { id: 'mullvad', fn: collectMullvad, category: 'vpn' },
    { id: 'protonvpn', fn: collectProtonvpn, category: 'vpn' },
  ];

  for (const { id, fn, category } of vendorCollectors) {
    try {
      const result = await fn();
      const entry = registry.get(id);
      if (entry) {
        entry.lastSync = now;
        entry.count = result.entries.length;
        entry.status = SOURCE_STATUS.ACTIVE;
      }

      const byVersion = { ipv4: [], ipv6: [] };
      for (const e of result.entries) {
        byVersion[e.version === 4 ? 'ipv4' : 'ipv6'].push(e.cidr);
      }

      for (const version of ['ipv4', 'ipv6']) {
        if (byVersion[version].length > 0) {
          const fileName = `${category}-${id}-${version}.txt`;
          allFiles.push({
            path: join(OUT_DIR, fileName),
            content: byVersion[version].join('\n') + '\n',
            category,
            ipVersion: version,
            sourceId: id,
          });
        }
      }

      sourceInfos.push({
        id: result.sourceId,
        name: entry?.name || id,
        category,
        status: entry?.status || SOURCE_STATUS.ACTIVE,
        lastSync: now,
        count: result.entries.length,
        countV4: byVersion.ipv4.length,
        countV6: byVersion.ipv6.length,
        license: result.meta.license || 'public API',
        attribution: result.meta.attribution || id,
      });
      console.log(`[${id}] ${result.entries.length} entries`);
    } catch (err) {
      const entry = registry.get(id);
      if (entry) {
        entry.status = SOURCE_STATUS.DEGRADED;
        entry.error = err.message;
      }
      console.error(`[${id}] FAILED: ${err.message}`);
    }
  }

  // ---- Tor ----
  try {
    const bulk = await collectTorBulk();
    const entry = registry.get('tor-bulk');
    if (entry) {
      entry.lastSync = now;
      entry.count = bulk.entries.length;
      entry.status = SOURCE_STATUS.ACTIVE;
    }

    const byVersion = { ipv4: [], ipv6: [] };
    for (const e of bulk.entries) {
      byVersion[e.version === 4 ? 'ipv4' : 'ipv6'].push(e.cidr);
    }

    for (const version of ['ipv4', 'ipv6']) {
      if (byVersion[version].length > 0) {
        const fileName = `tor-${version}.txt`;
        allFiles.push({
          path: join(OUT_DIR, fileName),
          content: byVersion[version].join('\n') + '\n',
          category: 'tor',
          ipVersion: version,
          sourceId: 'tor-bulk',
        });
      }
    }

    sourceInfos.push({
      id: bulk.sourceId,
      name: entry?.name || 'Tor bulk',
      category: 'tor',
      status: entry?.status || SOURCE_STATUS.ACTIVE,
      lastSync: now,
      count: bulk.entries.length,
      countV4: byVersion.ipv4.length,
      countV6: byVersion.ipv6.length,
      license: 'public',
      attribution: 'Tor Project',
    });
    console.log(`[tor-bulk] ${bulk.entries.length} entries`);
  } catch (err) {
    const entry = registry.get('tor-bulk');
    if (entry) {
      entry.status = SOURCE_STATUS.DEGRADED;
      entry.error = err.message;
    }
    hadMandatoryFailure = true;
    console.error(`[tor-bulk] FAILED: ${err.message}`);
  }

  try {
    const onionoo = await collectTorOnionoo();
    const entry = registry.get('tor-onionoo');
    if (entry) {
      entry.lastSync = now;
      entry.count = onionoo.entries.length;
      entry.status = SOURCE_STATUS.ACTIVE;
    }

    const byVersion = { ipv4: [], ipv6: [] };
    for (const e of onionoo.entries) {
      byVersion[e.version === 4 ? 'ipv4' : 'ipv6'].push(e.cidr);
    }

    for (const version of ['ipv4', 'ipv6']) {
      if (byVersion[version].length > 0) {
        const fileName = `tor-${version}.txt`;
        allFiles.push({
          path: join(OUT_DIR, fileName),
          content: byVersion[version].join('\n') + '\n',
          category: 'tor',
          ipVersion: version,
          sourceId: 'tor-onionoo',
        });
      }
    }

    sourceInfos.push({
      id: onionoo.sourceId,
      name: entry?.name || 'Tor Onionoo',
      category: 'tor',
      status: entry?.status || SOURCE_STATUS.ACTIVE,
      lastSync: now,
      count: onionoo.entries.length,
      countV4: byVersion.ipv4.length,
      countV6: byVersion.ipv6.length,
      license: 'public',
      attribution: 'Tor Project',
    });
    console.log(`[tor-onionoo] ${onionoo.entries.length} entries`);
  } catch (err) {
    const entry = registry.get('tor-onionoo');
    if (entry) {
      entry.status = SOURCE_STATUS.DEGRADED;
      entry.error = err.message;
    }
    console.error(`[tor-onionoo] FAILED: ${err.message}`);
  }

  // ---- Publish to dist/ ----
  // Group files by category for the publisher.
  const entriesByCategory = new Map();
  for (const file of allFiles) {
    if (!entriesByCategory.has(file.category)) {
      entriesByCategory.set(file.category, { ipv4: [], ipv6: [] });
    }
    // We need to extract individual CIDR lines from content for the publisher.
    // The publisher expects string arrays, so parse them back.
    const lines = file.content.split(/\r?\n/).filter((l) => l.trim() && !l.startsWith('#'));
    const key = file.ipVersion === 'ipv4' ? 'ipv4' : 'ipv6';
    entriesByCategory.get(file.category)[key].push(...lines);
  }

  const published = await publishDist({
    distDir: OUT_DIR,
    entriesByCategory,
    writeLegacy: true,
    legacyDir: OUT_DIR,
  });

  // Per-vendor files (vpn-nordvpn-ipv4.txt, vpn-pia-ipv4.txt,
  // vpn-mullvad-ipv*.txt, ...): Guard SecurityX registers attributed
  // providers against these exact release asset names, so write them
  // as flat files in the output dir alongside the category unions.
  const VENDOR_SOURCE_IDS = new Set(['nordvpn', 'pia', 'mullvad', 'protonvpn']);
  for (const file of allFiles) {
    if (!VENDOR_SOURCE_IDS.has(file.sourceId)) continue;
    const baseName = file.path.split(/[\\/]/).pop();
    await writeFile(join(OUT_DIR, baseName), file.content);
  }
  // Some vendors expose no IPv6 (PIA) or no IPv4: write comment placeholders
  // so Guard's per-version sources never 404.
  for (const id of VENDOR_SOURCE_IDS) {
    for (const version of ['ipv4', 'ipv6']) {
      const name = `vpn-${id}-${version}.txt`;
      const exists = allFiles.some(
        (f) => f.sourceId === id && f.ipVersion === version,
      );
      if (!exists) {
        await writeFile(
          join(OUT_DIR, name),
          `# intentionally empty: ${id} exposes no IPv${version === 'ipv4' ? '4' : '6'} addresses\n`,
        );
      }
    }
  }

  // ---- Manifest ----
  // Build the manifest from the actual published (unioned) dist files,
  // not from per-source fragments: several sources contribute to the same
  // category file, and per-source entries would overwrite each other.
  const outPosix = OUT_DIR.split('\\').join('/').replace(/\/$/, '');
  const manifestFiles = [];
  const seenPaths = new Set();
  for (const p of published) {
    if (p.legacy) continue;
    const posixPath = p.path.split('\\').join('/');
    const relPath = posixPath.startsWith(`${outPosix}/`)
      ? posixPath.slice(outPosix.length + 1)
      : posixPath;
    if (seenPaths.has(relPath)) continue;
    seenPaths.add(relPath);
    let content = '';
    try {
      content = await readFile(p.path, 'utf8');
    } catch {
      continue;
    }
    manifestFiles.push({
      path: relPath,
      content,
      category: p.category,
      ipVersion: p.ipVersion,
      sourceId: p.sourceId,
    });
  }

  const manifest = buildManifest({
    version: '2.0.0',
    generatedAt: now,
    lastSuccessfulSync: now,
    files: manifestFiles,
    sources: sourceInfos,
    license: 'MIT',
    attribution: 'SecurityX IPData',
  });

  await writeManifest(manifest, OUT_DIR);
  console.log(`\nWrote ${allFiles.length} files + manifest.json to ${OUT_DIR}/`);

  if (hadMandatoryFailure) {
    console.warn('WARNING: one or more mandatory sources failed. Review manifest sourceStatus.');
    process.exit(0); // Don't abort: optional sources may still have succeeded.
  }

  console.log('Sync complete.');
}

main().catch((err) => {
  console.error(`sync failed: ${err.message}`);
  process.exit(1);
});
