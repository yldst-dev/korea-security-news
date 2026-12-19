const DEFAULT_USER_AGENT =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_RETRIES = 2;
const BASE_RETRY_DELAY_MS = 1200;

export interface SafeFetchOptions {
  readonly etag?: string | null;
  readonly lastModified?: string | null;
  readonly timeoutMs?: number;
  readonly accept?: string;
  readonly retries?: number;
  readonly retryDelayMs?: number;
  readonly fetchFn?: typeof fetch;
}

export interface SafeFetchResponse {
  readonly status: number;
  readonly notModified: boolean;
  readonly finalUrl: string;
  readonly text: string;
  readonly etag: string | null;
  readonly lastModified: string | null;
  readonly contentType: string;
}

function isBlockedHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    lower === 'localhost' ||
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('fe80:') ||
    lower.startsWith('::ffff:') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }

  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
  if (!ipv4Match) {
    return false;
  }

  const a = Number(ipv4Match[1]);
  const b = Number(ipv4Match[2]);
  if (a === 10 || a === 127 || a === 0) {
    return true;
  }
  if (a === 169 && b === 254) {
    return true;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  if (a === 192 && b === 168) {
    return true;
  }
  return false;
}

export function assertSafeExternalUrl(rawUrl: string): URL {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol: ${parsed.protocol}`);
  }
  if (isBlockedHost(parsed.hostname)) {
    throw new Error(`Blocked internal host: ${parsed.hostname}`);
  }
  return parsed;
}

function detectCharset(contentType: string, bytes: Uint8Array): string {
  const ctMatch = /charset=([a-zA-Z0-9_-]+)/i.exec(contentType);
  if (ctMatch?.[1]) {
    return ctMatch[1].toLowerCase();
  }

  const headAscii = Buffer.from(bytes.subarray(0, 1024)).toString('latin1');
  const metaMatch = /charset=["']?([a-zA-Z0-9_-]+)/i.exec(headAscii);
  if (metaMatch?.[1]) {
    return metaMatch[1].toLowerCase();
  }

  return 'utf-8';
}

function decodeBytes(bytes: Uint8Array, contentType: string): string {
  const charset = detectCharset(contentType, bytes);
  if (charset === 'euc-kr' || charset === 'ks_c_5601-1987' || charset === 'cp949') {
    return new TextDecoder('euc-kr').decode(bytes);
  }
  try {
    return new TextDecoder(charset).decode(bytes);
  } catch {
    return new TextDecoder('utf-8').decode(bytes);
  }
}

function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 429 || status === 500 || status === 502 || status === 503 || status === 504;
}

function parseRetryAfterMs(headerVal: string | null, fallbackMs: number): number {
  if (!headerVal) {
    return fallbackMs;
  }
  const seconds = Number(headerVal);
  if (Number.isFinite(seconds) && seconds > 0) {
    return Math.min(seconds * 1000, 10_000);
  }
  return fallbackMs;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function safeFetchText(
  rawUrl: string,
  options: SafeFetchOptions = {},
): Promise<SafeFetchResponse> {
  const parsed = assertSafeExternalUrl(rawUrl);
  const fetchFn = options.fetchFn ?? fetch;
  const maxRetries = options.retries ?? DEFAULT_RETRIES;
  const baseDelayMs = options.retryDelayMs ?? BASE_RETRY_DELAY_MS;

  const headers: Record<string, string> = {
    'User-Agent': DEFAULT_USER_AGENT,
    'Accept-Language': 'ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7',
    Accept: options.accept ?? 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  };

  if (options.etag) {
    headers['If-None-Match'] = options.etag;
  }
  if (options.lastModified) {
    headers['If-Modified-Since'] = options.lastModified;
  }

  let lastError: Error | null = null;

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    try {
      const response = await fetchFn(parsed.toString(), {
        method: 'GET',
        headers,
        redirect: 'follow',
        signal: AbortSignal.timeout(options.timeoutMs ?? DEFAULT_TIMEOUT_MS),
      });

      if (response.url) {
        assertSafeExternalUrl(response.url);
      }

      const etag = response.headers.get('etag');
      const lastModified = response.headers.get('last-modified');
      const contentType = response.headers.get('content-type') ?? '';

      if (response.status === 304) {
        return {
          status: 304,
          notModified: true,
          finalUrl: response.url || parsed.toString(),
          text: '',
          etag,
          lastModified,
          contentType,
        };
      }

      if (!response.ok) {
        const err = new Error(`HTTP ${response.status} for ${parsed.hostname}`);
        if (attempt < maxRetries && isRetryableStatus(response.status)) {
          lastError = err;
          const waitMs = parseRetryAfterMs(
            response.headers.get('retry-after'),
            baseDelayMs * (attempt + 1),
          );
          await sleep(waitMs);
          continue;
        }
        throw err;
      }

      const contentLength = Number(response.headers.get('content-length') ?? '0');
      if (contentLength > MAX_RESPONSE_BYTES) {
        throw new Error(`Response exceeded size limit for ${parsed.hostname}`);
      }

      const arrayBuffer = await response.arrayBuffer();
      if (arrayBuffer.byteLength > MAX_RESPONSE_BYTES) {
        throw new Error(`Response body exceeded size limit for ${parsed.hostname}`);
      }

      const text = decodeBytes(new Uint8Array(arrayBuffer), contentType);

      return {
        status: response.status,
        notModified: false,
        finalUrl: response.url || parsed.toString(),
        text,
        etag,
        lastModified,
        contentType,
      };
    } catch (err) {
      const normalized = err instanceof Error ? err : new Error(String(err));
      if (normalized.message.startsWith('HTTP ') || normalized.message.startsWith('Blocked ') || normalized.message.startsWith('Unsupported ') || normalized.message.startsWith('Response ')) {
        throw normalized;
      }
      lastError = normalized;
      if (attempt < maxRetries) {
        await sleep(baseDelayMs * (attempt + 1));
        continue;
      }
      throw normalized;
    }
  }

  throw lastError ?? new Error(`Failed to fetch ${parsed.hostname}`);
}
