/**
 * SecurityX IPData v2 — IP address validators (IPv4, IPv6, CIDR).
 *
 * Zero dependencies. Pure Node.js / ES Modules.
 */

// ---------------------------------------------------------------------------
// IPv4 helpers
// ---------------------------------------------------------------------------

const IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/;

function parseOctet(s) {
  if (!IPV4_OCTET_RE.test(s)) return null;
  const n = Number(s);
  if (n < 0 || n > 255) return null;
  return n;
}

/**
 * Always returns an object. prefix is null when no slash or when invalid.
 */
function splitCidr(token, maxPrefix) {
  const slash = token.indexOf('/');
  if (slash === -1) return { ip: token, prefix: null };
  const ip = token.slice(0, slash).trim();
  const prefixStr = token.slice(slash + 1).trim();
  const prefixNum = Number(prefixStr);
  const prefix =
    Number.isInteger(prefixNum) && prefixNum >= 0 && prefixNum <= maxPrefix
      ? prefixNum
      : null;
  return { ip, prefix };
}

function validateIpv4(token, { allowReserved = false } = {}) {
  const trimmed = token.trim();
  const { ip, prefix } = splitCidr(trimmed, 32);

  const parts = ip.split('.');
  if (parts.length !== 4) {
    return { valid: false, reason: 'not an IPv4 address' };
  }

  const octets = parts.map(parseOctet);
  if (octets.some((o) => o === null)) {
    return { valid: false, reason: 'invalid IPv4 octet' };
  }

  if (prefix !== null) {
    const hostBits = 32 - prefix;
    // hostMask has 1s in the host bit positions (right side).
    const hostMask = hostBits === 0 ? 0 : (1 << hostBits) - 1;
    const ipInt =
      (octets[0] << 24) >>> 0 |
      (octets[1] << 16) >>> 0 |
      (octets[2] << 8) >>> 0 |
      octets[3];
    if ((ipInt & hostMask) !== 0) {
      return { valid: false, reason: 'IPv4 host bits set' };
    }
  }

  if (trimmed.includes('/') && prefix === null) {
    return { valid: false, reason: 'invalid IPv4 prefix length' };
  }

  if (!allowReserved && isReservedIpv4(octets)) {
    return { valid: false, reason: 'reserved IPv4 address' };
  }

  return {
    valid: true,
    ip,
    prefix: prefix ?? 32,
    octets,
  };
}

function isReservedIpv4(octets) {
  const [a, b, c, d] = octets;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && b >= 18 && b <= 19) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224 && a <= 239) return true;
  if (a >= 240) return true;
  if (a === 255 && b === 255 && c === 255 && d === 255) return true;
  return false;
}

// ---------------------------------------------------------------------------
// IPv6 helpers
// ---------------------------------------------------------------------------

const IPV6_HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;

function parseHextet(s) {
  if (!IPV6_HEXTET_RE.test(s)) return null;
  const n = parseInt(s, 16);
  if (n < 0 || n > 0xffff) return null;
  return n;
}

function expandIpv6(ip) {
  if (ip === '::') return new Array(8).fill(0);

  const hasDoubleColon = ip.includes('::');
  let parts;

  if (hasDoubleColon) {
    const [left, right] = ip.split('::');
    const leftParts = left ? left.split(':').filter(Boolean) : [];
    const rightParts = right ? right.split(':').filter(Boolean) : [];
    const missing = 8 - leftParts.length - rightParts.length;
    if (missing < 0) return null;
    parts = [...leftParts, ...new Array(missing).fill('0000'), ...rightParts];
  } else {
    parts = ip.split(':');
    if (parts.length !== 8) return null;
  }

  const hextets = parts.map(parseHextet);
  if (hextets.some((h) => h === null)) return null;
  return hextets;
}

function validateIpv6(token, { allowReserved = false } = {}) {
  const trimmed = token.trim();
  const { ip, prefix } = splitCidr(trimmed, 128);

  if (prefix !== null) {
    if (prefix < 0 || prefix > 128) {
      return { valid: false, reason: 'invalid IPv6 prefix length' };
    }
  }

  if (trimmed.includes('/') && prefix === null) {
    return { valid: false, reason: 'invalid IPv6 prefix length' };
  }

  const hextets = expandIpv6(ip);
  if (!hextets) {
    return { valid: false, reason: 'not an IPv6 address' };
  }

  if (!allowReserved && isReservedIpv6(hextets)) {
    return { valid: false, reason: 'reserved IPv6 address' };
  }

  return {
    valid: true,
    ip,
    prefix: prefix ?? 128,
    hextets,
  };
}

function isReservedIpv6(hextets) {
  const [a] = hextets;
  if (hextets.every((h) => h === 0)) return true;
  if (
    hextets[0] === 0 && hextets[1] === 0 && hextets[2] === 0 &&
    hextets[3] === 0 && hextets[4] === 0 && hextets[5] === 0 &&
    hextets[6] === 0 && hextets[7] === 1
  ) return true;
  if (
    hextets[0] === 0 && hextets[1] === 0 && hextets[2] === 0 &&
    hextets[3] === 0 && hextets[4] === 0 && hextets[5] === 0xffff
  ) return true;
  if (a === 0x100 && hextets[1] === 0 && hextets[2] === 0 && hextets[3] === 0) return true;
  if (a === 0x2001 && hextets[1] === 0x0db8) return true;
  if (a === 0x2001 && (hextets[1] & 0xfff0) === 0x0010) return true;
  if ((a & 0xfe00) === 0xfc00) return true;
  if ((a & 0xffc0) === 0xfe80) return true;
  if ((a & 0xff00) === 0xff00) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Generic entry point
// ---------------------------------------------------------------------------

function validateIp(token, { allowReserved = false } = {}) {
  const trimmed = token.trim();
  if (!trimmed) return { valid: false, reason: 'empty string' };

  if (trimmed.includes('.')) {
    const result = validateIpv4(trimmed, { allowReserved });
    if (result.valid) {
      return { valid: true, version: 4, ...result };
    }
    return { valid: false, reason: result.reason };
  }

  if (trimmed.includes(':')) {
    const result = validateIpv6(trimmed, { allowReserved });
    if (result.valid) {
      return { valid: true, version: 6, ...result };
    }
    return { valid: false, reason: result.reason };
  }

  return { valid: false, reason: 'not an IP address' };
}

function validateCidrLine(line, { allowReserved = false } = {}) {
  return validateIp(line, { allowReserved });
}

export {
  validateIp,
  validateIpv4,
  validateIpv6,
  validateCidrLine,
  expandIpv6,
  parseOctet,
  parseHextet,
  isReservedIpv4,
  isReservedIpv6,
};
