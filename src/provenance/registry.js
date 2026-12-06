/**
 * SecurityX IPData v2 — Source Registry.
 *
 * Centralized registry of all IP data sources. Each source tracks:
 *   id, name, category, url, format, license, attribution,
 *   lastSync, count, ipFamily, status, validationResult
 *
 * Statuses: active | degraded | unavailable | disabled
 */

const SOURCE_STATUS = {
  ACTIVE: 'active',
  DEGRADED: 'degraded',
  UNAVAILABLE: 'unavailable',
  DISABLED: 'disabled',
};

/**
 * A source entry in the registry.
 */
export class SourceEntry {
  constructor({
    id,
    name,
    category,
    url,
    format = 'txt',
    license,
    attribution,
    mandatory = false,
    ipFamily = 'mixed', // 'ipv4' | 'ipv6' | 'mixed'
  } = {}) {
    this.id = id;
    this.name = name;
    this.category = category;
    this.url = url;
    this.format = format;
    this.license = license;
    this.attribution = attribution;
    this.mandatory = mandatory;
    this.ipFamily = ipFamily;
    this.status = SOURCE_STATUS.ACTIVE;
    this.lastSync = null;
    this.count = 0;
    this.countV4 = 0;
    this.countV6 = 0;
    this.validationResult = null; // { ok, reason, checkedAt }
    this.error = null;
  }

  toJSON() {
    return {
      id: this.id,
      name: this.name,
      category: this.category,
      url: this.url,
      format: this.format,
      license: this.license,
      attribution: this.attribution,
      mandatory: this.mandatory,
      ipFamily: this.ipFamily,
      status: this.status,
      lastSync: this.lastSync,
      count: this.count,
      countV4: this.countV4,
      countV6: this.countV6,
      validationResult: this.validationResult,
      error: this.error,
    };
  }
}

/**
 * The registry holds all sources in a Map keyed by id.
 */
class SourceRegistry {
  constructor() {
    this.sources = new Map();
  }

  register(source) {
    const entry = new SourceEntry(source);
    this.sources.set(entry.id, entry);
    return entry;
  }

  get(id) {
    return this.sources.get(id);
  }

  has(id) {
    return this.sources.has(id);
  }

  list() {
    return [...this.sources.values()];
  }

  listByCategory(category) {
    return this.list().filter((s) => s.category === category);
  }

  listMandatory() {
    return this.list().filter((s) => s.mandatory);
  }

  listOptional() {
    return this.list().filter((s) => !s.mandatory);
  }

  listActive() {
    return this.list().filter((s) => s.status === SOURCE_STATUS.ACTIVE);
  }

  updateStatus(id, status, { error, count, countV4, countV6, lastSync } = {}) {
    const entry = this.sources.get(id);
    if (!entry) return false;
    entry.status = status;
    if (error !== undefined) entry.error = error;
    if (count !== undefined) entry.count = count;
    if (countV4 !== undefined) entry.countV4 = countV4;
    if (countV6 !== undefined) entry.countV6 = countV6;
    if (lastSync !== undefined) entry.lastSync = lastSync;
    return true;
  }

  updateValidation(id, { ok, reason }) {
    const entry = this.sources.get(id);
    if (!entry) return false;
    entry.validationResult = {
      ok,
      reason,
      checkedAt: new Date().toISOString(),
    };
    return true;
  }

  toJSON() {
    return {
      total: this.sources.length,
      active: this.listActive().length,
      sources: this.list().map((s) => s.toJSON()),
    };
  }
}

export { SOURCE_STATUS, SourceRegistry };
