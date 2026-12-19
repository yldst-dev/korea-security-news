import assert from 'node:assert/strict';
import test from 'node:test';
import { SyncNewsUseCase } from '../src/application/sync-news.usecase.js';
import type { SecurityAnalysis, SourceConfig } from '../src/domain/entities.js';
import type {
  BodyExtractor,
  LlmAnalyzer,
  Logger,
  Notifier,
  SourceFetcher,
} from '../src/domain/ports.js';
import { JsonFeedSourceFetcher } from '../src/infrastructure/crawlers/json-feed-fetcher.js';
import { safeFetchText } from '../src/infrastructure/http/safe-fetch.js';
import { SqliteNewsRepository } from '../src/infrastructure/persistence/sqlite-news.repository.js';

const silentLogger: Logger = {
  info: () => {},
  warn: () => {},
  error: () => {},
};

test('safeFetchText automatically retries transient 502 and 429 responses', async () => {
  let attempts = 0;
  const fakeFetch: typeof fetch = async () => {
    attempts += 1;
    if (attempts === 1) {
      return new Response('Bad Gateway', { status: 502 });
    }
    if (attempts === 2) {
      return new Response('Too Many Requests', { status: 429, headers: { 'retry-after': '0' } });
    }
    return new Response('{"ok":true}', {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  const res = await safeFetchText('https://api.ransomware.live/v2/countryvictims/KR', {
    fetchFn: fakeFetch,
    retries: 2,
    retryDelayMs: 5,
  });

  assert.equal(attempts, 3);
  assert.equal(res.status, 200);
  assert.equal(res.text, '{"ok":true}');
});

test('JsonFeedSourceFetcher falls back to recentvictims and filters KR entries when primary fails', async () => {
  const nowIso = new Date().toISOString();
  const fakeFetch: typeof fetch = async (input) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (url.includes('countryvictims/KR')) {
      return new Response('Service Unavailable', { status: 503 });
    }
    return new Response(
      JSON.stringify([
        { victim: 'US Corp', group: 'lockbit', country: 'US', discovered: nowIso },
        { victim: 'Korea Corp', group: 'lockbit', country: 'KR', discovered: nowIso },
      ]),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };

  const source: SourceConfig = {
    id: 'ransomware-kr-json',
    name: 'Ransomware.live KR',
    kind: 'ransomware-kr',
    tier: 'darkweb',
    region: 'KR',
    url: 'https://api.ransomware.live/v2/countryvictims/KR',
    fallbackUrl: 'https://api.ransomware.live/v2/recentvictims',
    pollEveryTicks: 6,
    keywordFilterRequired: false,
    fetchBody: false,
  };

  const fetcher = new JsonFeedSourceFetcher(24, fakeFetch);
  const result = await fetcher.fetch(source, null);
  assert.equal(result.items.length, 1);
  assert.match(result.items[0]?.title ?? '', /Korea Corp/);
});

test('SyncNewsUseCase applies cooldown backoff and suppresses duplicate failure alerts for 24 hours', async () => {
  const repo = new SqliteNewsRepository(':memory:');
  const alerts: string[] = [];
  let shouldFail = true;
  let fetchCalls = 0;

  const source: SourceConfig = {
    id: 'ransomware-kr-json',
    name: 'Ransomware.live KR',
    kind: 'ransomware-kr',
    tier: 'darkweb',
    region: 'KR',
    url: 'https://api.ransomware.live/v2/countryvictims/KR',
    pollEveryTicks: 1,
    keywordFilterRequired: false,
    fetchBody: false,
  };

  const fetcher: SourceFetcher = {
    canHandle: () => true,
    fetch: async () => {
      fetchCalls += 1;
      if (shouldFail) {
        throw new Error('HTTP 502 for api.ransomware.live');
      }
      return { items: [], etag: null, lastModified: null, notModified: false };
    },
  };

  const extractor: BodyExtractor = {
    extract: async (item) => ({ canonicalUrl: item.url, title: item.title, body: item.snippet }),
  };

  const analyzer: LlmAnalyzer = {
    healthCheck: async () => ({ ok: true, oauth: true }),
    analyze: async (): Promise<SecurityAnalysis> => {
      throw new Error('Unexpected analyze');
    },
  };

  const notifier: Notifier = {
    publishIncident: async () => ({ messageId: 1 }),
    sendOperationalAlert: async (msg) => {
      alerts.push(msg);
    },
  };

  const useCaseWithCooldown = new SyncNewsUseCase({
    repository: repo,
    fetchers: [fetcher],
    bodyExtractor: extractor,
    llmAnalyzer: analyzer,
    notifier,
    logger: silentLogger,
    options: { sources: [source] },
  });

  const useCaseNoCooldown = new SyncNewsUseCase({
    repository: repo,
    fetchers: [fetcher],
    bodyExtractor: extractor,
    llmAnalyzer: analyzer,
    notifier,
    logger: silentLogger,
    options: { sources: [source], disableSourceCooldown: true },
  });

  try {
    await useCaseWithCooldown.executeTick(0);
    await useCaseWithCooldown.executeTick(1);
    const stateAfterTwoFails = repo.getSourceState(source.id);
    assert.equal(stateAfterTwoFails?.failCount, 2);
    assert.ok(stateAfterTwoFails?.cooldownUntil);

    const callsBeforeCooldownSkip = fetchCalls;
    await useCaseWithCooldown.executeTick(2);
    assert.equal(fetchCalls, callsBeforeCooldownSkip);
    assert.equal(alerts.length, 0);

    await useCaseNoCooldown.executeTick(3);
    await useCaseNoCooldown.executeTick(4);
    assert.equal(alerts.length, 0);

    await useCaseNoCooldown.executeTick(5);
    assert.equal(alerts.length, 1);
    assert.match(alerts[0] ?? '', /HTTP 502/);

    await useCaseNoCooldown.executeTick(6);
    assert.equal(alerts.length, 1);

    shouldFail = false;
    await useCaseNoCooldown.executeTick(7);
    assert.equal(repo.getSourceState(source.id)?.failCount, 0);

    shouldFail = true;
    for (let t = 8; t <= 13; t += 1) {
      await useCaseNoCooldown.executeTick(t);
    }
    assert.equal(alerts.length, 1);
  } finally {
    repo.close();
  }
});
