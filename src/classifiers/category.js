/**
 * SecurityX IPData v2 — Category classifier.
 *
 * Assigns a confidence level to each entry based on its source category.
 * Categories are kept independent (VPN is not Proxy, CDN is not VPN, etc.)
 * as required by the mini-prompt §4.
 */

/**
 * Classification confidence levels.
 */
export const CONFIDENCE = {
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
};

/**
 * Categories that come from direct, verified sources.
 */
const DIRECT_SOURCE_CATEGORIES = new Set([
  'vpn',
  'proxy',
  'tor',
  'datacenter',
  'hosting',
  'residential',
  'relay',
  'cdn',
  'threat-intelligence',
]);

/**
 * Classifies a single entry.
 *
 * Returns { category, confidence, reason }.
 */
export function classifyEntry({ category, source, cidr }) {
  if (!category) {
    return { category: 'unknown', confidence: CONFIDENCE.LOW, reason: 'no category' };
  }

  const cat = category.toLowerCase();

  if (!DIRECT_SOURCE_CATEGORIES.has(cat)) {
    return { category: cat, confidence: CONFIDENCE.LOW, reason: 'unknown category' };
  }

  // Direct source categories get high confidence.
  return { category: cat, confidence: CONFIDENCE.HIGH, reason: 'direct source' };
}