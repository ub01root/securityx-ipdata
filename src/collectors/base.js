/**
 * SecurityX IPData v2 — Base collector.
 *
 * Provides fetch with timeout, retry-with-backoff, size limits, and user-agent.
 * All concrete collectors extend or use this.
 */

const DEFAULT_USER_AGENT = 'SecurityX-IPData/2.0 (+https://github.com/ub01root/securityx-ipdata)';
const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_MAX_BYTES = 64 * 1024 * 1024;
const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_BACKOFF_BASE_MS = 1000;

/**
 * Fetch result shape.
 */
export class FetchResult {
  constructor({ text, url, status, bytes, etag, lastModified, retries }) {
    this.text = text;
    this.url = url;
    this.status = status;
    this.bytes = bytes;
    this.etag = etag;
    this.lastModified = lastModified;
    this.retries = retries;
  }
}

/**
 * Fetch a URL with retries and exponential backoff.
 *
 * Options:
 *   signal       - AbortSignal
 *   userAgent    - custom User-Agent header
 *   timeoutMs    - request timeout
 *   maxBytes     - max response body size
 *   maxRetries   - max number of retries on transient failures
 *   backoffBase  - base delay in ms for exponential backoff
 *   accept       - Accept header value
 */
export async function fetchWithRetry(url, {
  signal,
  userAgent = DEFAULT_USER_AGENT,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBytes = DEFAULT_MAX_BYTES,
  maxRetries = DEFAULT_MAX_RETRIES,
  backoffBase = DEFAULT_BACKOFF_BASE_MS,
  accept = 'text/plain,text/csv,application/json,*/*',
} = {}) {
  let lastError = null;

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    if (signal?.aborted) {
      throw new Error('fetch aborted');
    }

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);

    const combinedSignal = signal
      ? new AbortController()
      : ctrl;

    if (signal) {
      const onAbort = () => combinedSignal.abort();
      signal.addEventListener('abort', onAbort, { once: true });
    }

    try {
      const res = await fetch(url, {
        headers: {
          'User-Agent': userAgent,
          Accept: accept,
        },
        signal: combinedSignal.signal,
        redirect: 'follow',
      });

      if (!res.ok) {
        // Retry on 429 (rate limit) and 5xx (server errors).
        const shouldRetry =
          (attempt < maxRetries) &&
          (res.status === 429 || res.status >= 500);

        if (shouldRetry) {
          const retryAfter = res.headers.get('retry-after');
          const delay = retryAfter
            ? Number(retryAfter) * 1000
            : backoffBase * Math.pow(2, attempt);
          await sleep(Math.min(delay, 30_000));
          continue;
        }

        throw new Error(`HTTP ${res.status}`);
      }

      const len = Number(res.headers.get('content-length') ?? '0');
      if (len > maxBytes) {
        throw new Error(`too large: ${len} bytes`);
      }

      const body = await res.text();
      if (body.length > maxBytes) {
        throw new Error(`too large: ${body.length} bytes`);
      }

      return new FetchResult({
        text: body,
        url,
        status: res.status,
        bytes: body.length,
        etag: res.headers.get('etag'),
        lastModified: res.headers.get('last-modified'),
        retries: attempt,
      });
    } catch (err) {
      lastError = err;

      // Don't retry on AbortError or non-transient errors.
      if (err.name === 'AbortError') {
        throw err;
      }

      if (attempt < maxRetries) {
        const delay = backoffBase * Math.pow(2, attempt);
        await sleep(Math.min(delay, 30_000));
      }
    } finally {
      clearTimeout(timer);
      if (signal) {
        signal.removeEventListener('abort', () => combinedSignal.abort());
      }
    }
  }

  throw lastError || new Error(`fetch failed after ${maxRetries + 1} attempts`);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Collector result shape.
 */
export class CollectorResult {
  constructor({ sourceId, category, version, entries, invalid, meta }) {
    this.sourceId = sourceId;
    this.category = category;
    this.version = version; // 4 | 6 | 'mixed'
    this.entries = entries; // Array of { cidr, original, meta? }
    this.invalid = invalid; // Array of { line, reason, lineNumber }
    this.meta = meta;       // { url, status, bytes, etag, lastModified, retries, fetchedAt }
  }
}

export default CollectorResult;
