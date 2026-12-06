/**
 * SecurityX IPData v2 — VPN vendor collectors.
 *
 * Fetches authoritative exit-IP data from each vendor's public API and
 * normalizes into per-vendor CIDR lists.
 */

import { fetchWithRetry, CollectorResult } from './base.js';
import { validateIp } from '../validators/ip.js';

const NORD_URL = 'https://api.nordvpn.com/v1/servers?limit=99999';
const PIA_URL = 'https://serverlist.piaservers.net/vpninfo/servers/v6?format=json';
const MULLVAD_URL = 'https://api.mullvad.net/www/relays/all/';
const PROTON_URL = 'https://api.protonvpn.ch/vpn/logicals';

/**
 * Extract IPv4/IPv6 from a NordVPN server object.
 */
function parseNordServer(server) {
  const ipv4 = [];
  const ipv6 = [];
  const station = (server?.station ?? '').trim();
  const v6 = (server?.ipv6_station ?? '').trim();

  if (station) {
    const v = validateIp(station);
    if (v.valid && v.version === 4) ipv4.push(station);
  }
  if (v6) {
    const v = validateIp(v6);
    if (v.valid && v.version === 6) ipv6.push(v6);
  }

  return { ipv4, ipv6 };
}

/**
 * Extract IPv4 from a PIA server object (PIA appends an RSA signature block
 * after the JSON payload; caller strips it).
 */
function parsePiaServer(server) {
  const ipv4 = [];
  const ip = (server?.ip ?? '').trim();
  if (ip) {
    const v = validateIp(ip);
    if (v.valid && v.version === 4) ipv4.push(ip);
  }
  return { ipv4, ipv6: [] };
}

/**
 * Extract IPv4/IPv6 from a Mullvad relay object.
 */
/**
 * Extract IPv4/IPv6 from a Mullvad relay object.
 * Mullvad API v1 returns fields: ipv4_addr_in, ipv6_addr_in, active, type.
 * Only active WireGuard relays are included (skip bridges, inactive).
 */
function parseMullvadRelay(relay) {
  const ipv4 = [];
  const ipv6 = [];

  // Only include active WireGuard relays (skip bridges, inactive).
  if (relay?.active !== true || relay?.type !== 'wireguard') {
    return { ipv4, ipv6 };
  }

  const v4 = (relay?.ipv4_addr_in ?? '').trim();
  const v6 = (relay?.ipv6_addr_in ?? '').trim();

  if (v4) {
    const v = validateIp(v4);
    if (v.valid && v.version === 4) ipv4.push(v4);
  }
  if (v6) {
    const v = validateIp(v6);
    if (v.valid && v.version === 6) ipv6.push(v6);
  }
  return { ipv4, ipv6 };
}

/**
 * Extract IPv4/IPv6 from a ProtonVPN logical server object.
 */
function parseProtonServer(server) {
  const ipv4 = [];
  const ipv6 = [];
  // ProtonVPN logicals have an array of "servers" each with "ip".
  const servers = server?.servers ?? [];
  for (const s of servers) {
    const ip = (s?.ip ?? '').trim();
    if (ip) {
      const v = validateIp(ip);
      if (v.valid && v.version === 4) ipv4.push(ip);
      if (v.valid && v.version === 6) ipv6.push(ip);
    }
  }
  return { ipv4, ipv6 };
}

/**
 * Collect from NordVPN API.
 */
async function collectNordvpn() {
  const result = await fetchWithRetry(NORD_URL);
  const arr = JSON.parse(result.text);
  if (!Array.isArray(arr)) {
    throw new Error('nordvpn: expected a JSON array');
  }

  const ipv4 = new Set();
  const ipv6 = new Set();
  let invalid = 0;

  for (const server of arr) {
    const { ipv4: v4, ipv6: v6 } = parseNordServer(server);
    for (const ip of v4) ipv4.add(ip);
    for (const ip of v6) ipv6.add(ip);
    if (v4.length === 0 && v6.length === 0) invalid += 1;
  }

  return new CollectorResult({
    sourceId: 'nordvpn',
    category: 'vpn',
    version: 'mixed',
    entries: [
      ...[...ipv4].map((ip) => ({ cidr: ip, original: ip, source: 'nordvpn', version: 4 })),
      ...[...ipv6].map((ip) => ({ cidr: ip, original: ip, source: 'nordvpn', version: 6 })),
    ],
    invalid: [],
    meta: {
      provider: 'NordVPN',
      url: NORD_URL,
      license: 'public API',
      fetched: [{
        url: NORD_URL,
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
 * Collect from PIA API (strip RSA signature block if present).
 */
async function collectPia() {
  const result = await fetchWithRetry(PIA_URL);
  const text = result.text;
  const cut = text.indexOf('\n\n');
  const jsonPart = cut >= 0 ? text.slice(0, cut) : text;
  const signature = cut >= 0 ? 'present' : 'missing';

  const data = JSON.parse(jsonPart);
  const ipv4 = new Set();
  let invalid = 0;

  const regions = data?.regions ?? [];
  for (const region of regions) {
    const groups = region?.servers ?? {};
    for (const group of Object.values(groups)) {
      for (const server of group) {
        const { ipv4: v4 } = parsePiaServer(server);
        for (const ip of v4) ipv4.add(ip);
        if (v4.length === 0) invalid += 1;
      }
    }
  }

  return new CollectorResult({
    sourceId: 'pia',
    category: 'vpn',
    version: 4,
    entries: [...ipv4].map((ip) => ({ cidr: ip, original: ip, source: 'pia', version: 4 })),
    invalid: [],
    meta: {
      provider: 'Private Internet Access',
      url: PIA_URL,
      license: 'public API',
      signature,
      fetched: [{
        url: PIA_URL,
        status: result.status,
        bytes: result.bytes,
        etag: result.etag,
        lastModified: result.lastModified,
        retries: result.retries,
        validCount: ipv4.size,
        invalidCount: invalid,
        fetchedAt: new Date().toISOString(),
      }],
    },
  });
}

/**
 * Collect from Mullvad API.
 */
async function collectMullvad() {
  const result = await fetchWithRetry(MULLVAD_URL);
  const data = JSON.parse(result.text);

  const ipv4 = new Set();
  const ipv6 = new Set();
  let invalid = 0;

  // Mullvad API returns a JSON array of relay objects.
  const relays = Array.isArray(data) ? data : [];
  for (const relay of relays) {
    const { ipv4: v4, ipv6: v6 } = parseMullvadRelay(relay);
    for (const ip of v4) ipv4.add(ip);
    for (const ip of v6) ipv6.add(ip);
    if (v4.length === 0 && v6.length === 0) invalid += 1;
  }

  return new CollectorResult({
    sourceId: 'mullvad',
    category: 'vpn',
    version: 'mixed',
    entries: [
      ...[...ipv4].map((ip) => ({ cidr: ip, original: ip, source: 'mullvad', version: 4 })),
      ...[...ipv6].map((ip) => ({ cidr: ip, original: ip, source: 'mullvad', version: 6 })),
    ],
    invalid: [],
    meta: {
      provider: 'Mullvad',
      url: MULLVAD_URL,
      license: 'public API',
      fetched: [{
        url: MULLVAD_URL,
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
 * Collect from ProtonVPN API.
 */
async function collectProtonvpn() {
  const result = await fetchWithRetry(PROTON_URL);
  const data = JSON.parse(result.text);

  const ipv4 = new Set();
  const ipv6 = new Set();
  let invalid = 0;

  const logicals = data?.LogicalServers ?? data?.logicals ?? [];
  for (const srv of logicals) {
    const { ipv4: v4, ipv6: v6 } = parseProtonServer(srv);
    for (const ip of v4) ipv4.add(ip);
    for (const ip of v6) ipv6.add(ip);
    if (v4.length === 0 && v6.length === 0) invalid += 1;
  }

  return new CollectorResult({
    sourceId: 'protonvpn',
    category: 'vpn',
    version: 'mixed',
    entries: [
      ...[...ipv4].map((ip) => ({ cidr: ip, original: ip, source: 'protonvpn', version: 4 })),
      ...[...ipv6].map((ip) => ({ cidr: ip, original: ip, source: 'protonvpn', version: 6 })),
    ],
    invalid: [],
    meta: {
      provider: 'ProtonVPN',
      url: PROTON_URL,
      license: 'public API',
      fetched: [{
        url: PROTON_URL,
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

export { collectNordvpn, collectPia, collectMullvad, collectProtonvpn };
