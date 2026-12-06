/**
 * SecurityX IPData v2 — List normalizer.
 *
 * Cleans raw source text into a deduplicated, sorted set of valid IP/CIDR
 * lines. Tracks invalid lines separately so they can be reported in the
 * manifest without contaminating the published lists.
 */

import { validateCidrLine } from '../validators/ip.js';

/**
 * Result of normalizing a block of text.
 */
export class NormalizationResult {
  constructor() {
    this.valid = new Set();      // Set of canonical CIDR strings
    this.invalid = [];           // Array of { line, reason, lineNumber }
    this.empty = 0;              // Blank / comment lines skipped
    this.totalLines = 0;         // Total lines seen (including blanks/comments)
  }

  get count() {
    return this.valid.size;
  }

  toArray() {
    return [...this.valid].sort();
  }
}

/**
 * Normalizes raw text into a NormalizationResult.
 *
 * Options:
 *   allowReserved  - if true, reserved/private ranges are kept (default false)
 *   skipComments   - if true, lines starting with # or ; are skipped (default true)
 */
export function normalizeList(text, { allowReserved = false, skipComments = true } = {}) {
  const result = new NormalizationResult();

  // Empty string → no lines at all.
  if (!text) {
    return result;
  }

  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const line = raw.trim();
    const lineNumber = i + 1;

    result.totalLines += 1;

    // Skip blank lines.
    if (!line) {
      result.empty += 1;
      continue;
    }

    // Skip comment lines.
    if (skipComments && (line.startsWith('#') || line.startsWith(';') || line.startsWith('//'))) {
      result.empty += 1;
      continue;
    }

    // Strip inline comments (everything after first # or ;).
    const cleanLine = stripInlineComment(line);

    // Validate.
    const validation = validateCidrLine(cleanLine, { allowReserved });
    if (validation.valid) {
      result.valid.add(cleanLine);
    } else {
      result.invalid.push({ line: raw, reason: validation.reason, lineNumber });
    }
  }

  return result;
}

/**
 * Strips an inline comment from a CIDR line.
 */
function stripInlineComment(line) {
  const hashIdx = line.indexOf('#');
  const semiIdx = line.indexOf(';');

  let cut = -1;
  if (hashIdx !== -1 && (cut === -1 || hashIdx < cut)) cut = hashIdx;
  if (semiIdx !== -1 && (cut === -1 || semiIdx < cut)) cut = semiIdx;

  if (cut === -1) return line;
  return line.slice(0, cut).trim();
}

export default NormalizationResult;
