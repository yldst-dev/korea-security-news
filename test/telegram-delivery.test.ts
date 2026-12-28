import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { AdminAgentUseCase } from '../src/application/admin-agent.usecase.js';
import { SyncNewsUseCase } from '../src/application/sync-news.usecase.js';
import type {
  NotificationPayload,
  RawFeedItem,
  SecurityAnalysis,
  SourceConfig,
} from '../src/domain/entities.js';
import { TelegramDeliveryError } from '../src/domain/errors.js';
import type {
  AgentLlmClient,
  BodyExtractor,
  LlmAnalyzer,
  Logger,
  Notifier,
  SourceFetcher,
} from '../src/domain/ports.js';
import { FileMemoryStore } from '../src/infrastructure/memory/file-memory.store.js';
import { SqliteNewsRepository } from '../src/infrastructure/persistence/sqlite-news.repository.js';
import {
  TelegramNotifier,
  formatTelegramMessage,
} from '../src/infrastructure/telegram/telegram.notifier.js';

const silentLogger: Logger = {
  info: () => {},
  warn: () => {},
  error: () => {},
};

const sampleSource: SourceConfig = {
  id: 'boannews-rss',
  name: '보안뉴스',
  kind: 'rss',
  tier: 'press',
  region: 'KR',
  url: 'https://www.boannews.com/rss/allArticle.xml',
  pollEveryTicks: 1,
  keywordFilterRequired: false,
  fetchBody: false,
};

function makePayload(overrides: Partial<NotificationPayload> = {}): NotificationPayload {
  return {
    incidentId: 1,
    headline: '호스팅케이알 고객정보 유출 사고 발생',
    summaryLines: ['호스팅케이알 고객 개인정보 일부가 외부로 유출된 정황이 확인됐습니다.'],
    region: 'KR',
    category: '유출/침해',
    severity: 8,
    verification: 'press',
    cves: [],
    tags: ['호스팅케이알', '개인정보유출'],
    sourceName: '보안뉴스',
    sourceUrl: 'https://www.boannews.com/news/articleView.html?idxno=150000',
    publishedAt: new Date().toISOString(),
    replyToMessageId: null,
    isUpdate: false,
    ...overrides,
  };
}

test('TelegramNotifier retries 429/502, falls back to plain text on 400 entity errors, and handles chat migration', async () => {
  const requests: Array<{ chatId: unknown; parseMode: unknown }> = [];
  let callCount = 0;

  const fakeFetch: typeof fetch = async (_input, init) => {
    callCount += 1;
    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    requests.push({ chatId: body.chat_id, parseMode: body.parse_mode });

    if (callCount === 1) {
      return new Response(
        JSON.stringify({
          ok: false,
          error_code: 400,
          description: 'Bad Request: group chat was upgraded to a supergroup chat',
          parameters: { migrate_to_chat_id: -100999888777 },
        }),
        { status: 400 },
      );
    }
    if (callCount === 2) {
      return new Response(
        JSON.stringify({
          ok: false,
          error_code: 400,
          description: "Bad Request: can't parse entities: Unsupported start tag",
        }),
        { status: 400 },
      );
    }
    if (callCount === 3) {
      return new Response(
        JSON.stringify({
          ok: false,
          error_code: 429,
          description: 'Too Many Requests: retry after 1',
          parameters: { retry_after: 0.01 },
        }),
        { status: 429 },
      );
    }
    if (callCount === 4) {
      return new Response(JSON.stringify({ ok: false, description: 'Bad Gateway' }), {
        status: 502,
      });
    }
    return new Response(JSON.stringify({ ok: true, result: { message_id: 4242 } }), {
      status: 200,
    });
  };

  const notifier = new TelegramNotifier({
    botToken: '123:token',
    chatId: '-12345',
    fetchFn: fakeFetch,
    minSendIntervalMs: 0,
    retryBaseDelayMs: 5,
  });

  const res = await notifier.publishIncident(makePayload());
  assert.equal(res.messageId, 4242);
  assert.equal(callCount, 5);
  assert.equal(requests[0]?.chatId, '-12345');
  assert.equal(requests[1]?.chatId, '-100999888777');
  assert.equal(requests[1]?.parseMode, 'HTML');
  assert.equal(requests[2]?.parseMode, undefined);
});

test('TelegramNotifier classifies 403 permission error without retry and diagnoses channel health accurately', async () => {
  let sendCalls = 0;
  const fakeFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.includes('/sendMessage')) {
      sendCalls += 1;
      return new Response(
        JSON.stringify({
          ok: false,
          error_code: 403,
          description: 'Forbidden: bot is not a member of the channel chat',
        }),
        { status: 403 },
      );
    }
    if (url.includes('/getMe')) {
      return new Response(JSON.stringify({ ok: true, result: { id: 999 } }), { status: 200 });
    }
    if (url.includes('/getChatMember')) {
      return new Response(
        JSON.stringify({
          ok: true,
          result: { status: 'administrator', can_post_messages: false },
        }),
        { status: 200 },
      );
    }
    if (url.includes('/getChat')) {
      return new Response(
        JSON.stringify({
          ok: true,
          result: { id: -1001, type: 'channel', title: '한시뉴스' },
        }),
        { status: 200 },
      );
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };

  const notifier = new TelegramNotifier({
    botToken: '123:token',
    chatId: '@hansinews',
    fetchFn: fakeFetch,
    minSendIntervalMs: 0,
    retryBaseDelayMs: 5,
  });

  await assert.rejects(
    () => notifier.publishIncident(makePayload()),
    (err: unknown) => {
      assert.ok(err instanceof TelegramDeliveryError);
      assert.equal(err.statusCode, 403);
      assert.equal(err.retryable, false);
      assert.equal(err.channelWide, true);
      assert.match(err.message, /bot is not a member/);
      return true;
    },
  );
  assert.equal(sendCalls, 1);

  const health = await notifier.checkChannelHealth();
  assert.equal(health.ok, false);
  assert.match(health.error ?? '', /can_post_messages/);

  const longMessage = formatTelegramMessage(
    makePayload({
      summaryLines: [`"따옴표&기호" `.repeat(600)],
      sourceUrl: 'javascript:alert(1)',
    }),
  );
  assert.ok(longMessage.length <= 4000);
  assert.equal(longMessage.includes('<a '), false);
  assert.equal(/&[a-z]*\.\.\./.test(longMessage), false);
});

test('SyncNewsUseCase queues rate-limited incidents, circuit-breaks failing channel, alerts once, and auto-recovers', async () => {
  const repo = new SqliteNewsRepository(':memory:');
  const alerts: string[] = [];
  const published: NotificationPayload[] = [];
  let channelBroken = true;
  let itemsForTick: RawFeedItem[] = [
    {
      sourceId: 'boannews-rss',
      sourceName: '보안뉴스',
      sourceTier: 'press',
      sourceRegion: 'KR',
      url: 'https://www.boannews.com/news/articleView.html?idxno=5001',
      title: '호스팅케이알 고객정보 유출 사고 발생',
      snippet: '호스팅케이알 고객정보 유출 사고가 확인됐습니다.',
      publishedAt: new Date().toISOString(),
    },
    {
      sourceId: 'boannews-rss',
      sourceName: '보안뉴스',
      sourceTier: 'press',
      sourceRegion: 'KR',
      url: 'https://www.boannews.com/news/articleView.html?idxno=5002',
      title: '업스테이지 이용자 정보 유출 사고 발생',
      snippet: '업스테이지 이용자 개인정보가 유출됐습니다.',
      publishedAt: new Date().toISOString(),
    },
  ];

  const fetcher: SourceFetcher = {
    canHandle: () => true,
    fetch: async () => ({
      items: itemsForTick,
      etag: null,
      lastModified: null,
      notModified: false,
    }),
  };

  const extractor: BodyExtractor = {
    extract: async (item) => ({
      canonicalUrl: item.url,
      title: item.title,
      body: item.snippet,
    }),
  };

  const analyzer: LlmAnalyzer = {
    healthCheck: async () => ({ ok: true, oauth: true }),
    analyze: async (article): Promise<SecurityAnalysis> => ({
      isSecurityIncident: true,
      duplicateOfIncidentId: null,
      region: 'KR',
      category: '유출/침해',
      severity: 8,
      verification: 'press',
      headline: article.title,
      summaryLines: [article.body],
      cves: [],
      tags: ['개인정보유출'],
    }),
  };

  let publishAttempts = 0;
  const notifier: Notifier = {
    publishIncident: async (payload) => {
      publishAttempts += 1;
      if (channelBroken) {
        throw new TelegramDeliveryError({
          message: 'Telegram HTTP 403: Forbidden: bot is not a member of the channel chat',
          statusCode: 403,
          description: 'Forbidden: bot is not a member of the channel chat',
          retryable: false,
          channelWide: true,
        });
      }
      published.push(payload);
      return { messageId: 700 + published.length };
    },
    sendOperationalAlert: async (msg) => {
      alerts.push(msg);
    },
    checkChannelHealth: async () =>
      channelBroken
        ? { ok: false, chatId: '@hansinews', error: '봇이 채널 관리자가 아닙니다.' }
        : { ok: true, chatId: '@hansinews', chatType: 'channel', chatTitle: '한시뉴스' },
  };

  const useCase = new SyncNewsUseCase({
    repository: repo,
    fetchers: [fetcher],
    bodyExtractor: extractor,
    llmAnalyzer: analyzer,
    notifier,
    logger: silentLogger,
    options: {
      sources: [sampleSource],
      maxMessagesPerHour: 1,
      disableDeliveryBackoff: true,
    },
  });

  try {
    const tick0 = await useCase.executeTick(0);
    assert.equal(tick0.deliveriesFailed, 1);
    assert.equal(tick0.deliveriesQueued, 1);
    assert.equal(publishAttempts, 1);
    assert.equal(alerts.length, 1);
    assert.match(alerts[0] ?? '', /Telegram HTTP 403/);

    itemsForTick = [];
    const tick1 = await useCase.executeTick(1);
    assert.equal(tick1.deliveriesFailed, 1);
    assert.equal(alerts.length, 1);

    const diagBeforeFix = repo.getDeliveryDiagnostics(10);
    assert.equal(diagBeforeFix.countsByState.failed, 1);
    assert.equal(diagBeforeFix.countsByState.queued, 1);
    assert.equal(diagBeforeFix.lastSuccessfulDeliveryAt, null);
    assert.match(diagBeforeFix.recentFailures[0]?.errorMessage ?? '', /403/);

    channelBroken = false;
    const tick2 = await useCase.executeTick(2);
    assert.equal(tick2.deliveriesRetried, 1);
    assert.equal(tick2.messagesSent, 1);
    assert.equal(published.length, 1);

    const diagAfterOne = repo.getDeliveryDiagnostics(10);
    assert.equal(diagAfterOne.countsByState.sent, 1);
    assert.equal(diagAfterOne.countsByState.queued, 1);
    assert.ok(diagAfterOne.lastSuccessfulDeliveryAt !== null);

    const retryBlockedByHourlyCap = await useCase.retryPendingDeliveries();
    assert.equal(retryBlockedByHourlyCap.ok, false);
    assert.match(retryBlockedByHourlyCap.lastError ?? '', /한도/);
  } finally {
    repo.close();
  }
});

test('Legacy SQLite DB migrates cleanly and AdminAgent diagnoses & retries failed deliveries', async () => {
  const tempDir = mkdtempSync(join(tmpdir(), 'ksn-mig-'));
  const dbPath = join(tempDir, 'legacy.db');

  const rawDb = new DatabaseSync(dbPath);
  rawDb.exec(`
    CREATE TABLE sources (
      source_id TEXT PRIMARY KEY,
      etag TEXT,
      last_modified TEXT,
      last_polled_at TEXT,
      fail_count INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE raw_articles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source_id TEXT NOT NULL,
      source_name TEXT NOT NULL,
      source_tier TEXT NOT NULL,
      source_region TEXT NOT NULL,
      canonical_url TEXT NOT NULL UNIQUE,
      title TEXT NOT NULL,
      normalized_title TEXT NOT NULL,
      body_text TEXT NOT NULL,
      content_hash TEXT NOT NULL,
      published_at TEXT NOT NULL,
      fetched_at TEXT NOT NULL,
      extracted_cves_json TEXT NOT NULL,
      tokens_json TEXT NOT NULL,
      status TEXT NOT NULL
    );
    CREATE TABLE incidents (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      headline TEXT NOT NULL,
      summary_lines_json TEXT NOT NULL,
      region TEXT NOT NULL,
      category TEXT NOT NULL,
      severity INTEGER NOT NULL,
      verification TEXT NOT NULL,
      primary_cve TEXT,
      cves_json TEXT NOT NULL,
      tokens_json TEXT NOT NULL,
      telegram_message_id INTEGER,
      dispatch_state TEXT NOT NULL,
      first_seen_at TEXT NOT NULL,
      last_updated_at TEXT NOT NULL
    );
    CREATE TABLE incident_articles (
      incident_id INTEGER NOT NULL,
      article_id INTEGER NOT NULL,
      similarity REAL NOT NULL,
      linked_at TEXT NOT NULL,
      PRIMARY KEY (incident_id, article_id)
    );
    CREATE TABLE delivery_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      incident_id INTEGER NOT NULL,
      telegram_message_id INTEGER,
      is_reply INTEGER NOT NULL,
      status TEXT NOT NULL,
      error_message TEXT,
      sent_at TEXT NOT NULL
    );
  `);

  const nowIso = new Date().toISOString();
  rawDb
    .prepare(
      `INSERT INTO raw_articles (
         source_id, source_name, source_tier, source_region, canonical_url,
         title, normalized_title, body_text, content_hash, published_at,
         fetched_at, extracted_cves_json, tokens_json, status
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      'boannews-rss',
      '보안뉴스',
      'press',
      'KR',
      'https://www.boannews.com/news/articleView.html?idxno=88888',
      '호스팅케이알 고객정보 유출',
      '호스팅케이알 고객정보 유출',
      '고객정보 유출 본문',
      'hash1',
      nowIso,
      nowIso,
      '[]',
      '["호스팅케이알","유출"]',
      'summarized',
    );
  rawDb
    .prepare(
      `INSERT INTO incidents (
         headline, summary_lines_json, region, category, severity,
         verification, primary_cve, cves_json, tokens_json,
         telegram_message_id, dispatch_state, first_seen_at, last_updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'failed', ?, ?)`,
    )
    .run(
      '호스팅케이알 고객정보 유출',
      JSON.stringify(['호스팅케이알 고객정보 유출이 확인됐습니다.']),
      'KR',
      '유출/침해',
      8,
      'press',
      null,
      '[]',
      '["호스팅케이알","유출"]',
      nowIso,
      nowIso,
    );
  rawDb
    .prepare(
      `INSERT INTO incident_articles (incident_id, article_id, similarity, linked_at)
       VALUES (1, 1, 1.0, ?)`,
    )
    .run(nowIso);
  rawDb
    .prepare(
      `INSERT INTO delivery_logs (incident_id, telegram_message_id, is_reply, status, error_message, sent_at)
       VALUES (1, NULL, 0, 'failed', 'Telegram sendMessage failed with HTTP 400', ?)`,
    )
    .run(nowIso);
  rawDb.close();

  const repo = new SqliteNewsRepository(dbPath);
  const memoryStore = new FileMemoryStore(join(tempDir, 'memory'));
  const sentPayloads: NotificationPayload[] = [];

  const notifier: Notifier = {
    publishIncident: async (payload) => {
      sentPayloads.push(payload);
      return { messageId: 9090 };
    },
    sendOperationalAlert: async () => {},
    checkChannelHealth: async () => ({
      ok: true,
      chatId: '@hansinews',
      chatType: 'channel',
      chatTitle: '한시뉴스',
    }),
  };

  const syncUseCase = new SyncNewsUseCase({
    repository: repo,
    fetchers: [],
    bodyExtractor: { extract: async (i) => ({ canonicalUrl: i.url, title: i.title, body: i.snippet }) },
    llmAnalyzer: {
      healthCheck: async () => ({ ok: true, oauth: true }),
      analyze: async () => {
        throw new Error('unused');
      },
    },
    notifier,
    logger: silentLogger,
    options: { sources: [sampleSource] },
  });

  const fakeAgentLlm: AgentLlmClient = {
    healthCheck: async () => ({ ok: true, oauth: true }),
    runAgentTurn: async () => ({ text: 'ok', toolCalls: [] }),
  };

  const adminAgent = new AdminAgentUseCase({
    repository: repo,
    syncNewsUseCase: syncUseCase,
    agentLlm: fakeAgentLlm,
    memoryStore,
    notifier,
    sources: [sampleSource],
    logger: silentLogger,
  });

  try {
    const failedReport = await adminAgent.handleMessage('admin:1', '/failed');
    assert.match(failedReport, /호스팅케이알 고객정보 유출/);
    assert.match(failedReport, /Telegram sendMessage failed with HTTP 400/);

    const statusReport = await adminAgent.handleMessage('admin:1', '/status');
    assert.match(statusReport, /Telegram 공개 채널: 정상 \(한시뉴스\)/);
    assert.match(statusReport, /실패 1건/);

    const detail = repo.getIncidentDetail(1);
    assert.equal(detail?.deliveryLogs.length, 1);
    assert.match(detail?.lastDeliveryError ?? '', /HTTP 400/);

    const retryReport = await adminAgent.handleMessage('admin:1', '/retry');
    assert.match(retryReport, /성공: 1건/);
    assert.equal(sentPayloads.length, 1);
    assert.equal(repo.getIncidentById(1)?.dispatchState, 'sent');
    assert.equal(repo.getIncidentById(1)?.telegramMessageId, 9090);
  } finally {
    repo.close();
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Stale or exhausted failed deliveries auto-expire out of /failed, hourly-cap queue logs clear reason, and network cause is preserved', async () => {
  const tempDir = mkdtempSync(join(tmpdir(), 'ksn-exp-'));
  const dbPath = join(tempDir, 'expire.db');
  const repo = new SqliteNewsRepository(dbPath);
  const memoryStore = new FileMemoryStore(join(tempDir, 'memory'));

  try {
    const oldIso = new Date(Date.now() - 6 * 86400 * 1000).toISOString();
    const freshIso = new Date().toISOString();

    for (let i = 1; i <= 3; i += 1) {
      const artId = repo.insertArticle(
        {
          sourceId: 'boannews-rss',
          sourceName: '보안뉴스',
          sourceTier: 'press',
          sourceRegion: 'KR',
          canonicalUrl: `https://www.boannews.com/news/articleView.html?idxno=${1000 + i}`,
          title: `6일 전 실패 사건 ${i}`,
          normalizedTitle: `6일 전 실패 사건 ${i}`,
          body: `과거 실패 본문 ${i}`,
          contentHash: `oldhash-${i}`,
          publishedAt: oldIso,
          extractedCves: [],
          tokens: ['실패', `사건${i}`],
        },
        'summarized',
      );
      const incId = repo.createIncident(
        {
          isSecurityIncident: true,
          duplicateOfIncidentId: null,
          region: 'KR',
          category: '유출/침해',
          severity: 8,
          verification: 'press',
          headline: `6일 전 실패 사건 ${i}`,
          summaryLines: [`과거 실패 요약 ${i}`],
          cves: [],
          tags: ['유출'],
        },
        {
          sourceId: 'boannews-rss',
          sourceName: '보안뉴스',
          sourceTier: 'press',
          sourceRegion: 'KR',
          canonicalUrl: `https://www.boannews.com/news/articleView.html?idxno=${1000 + i}`,
          title: `6일 전 실패 사건 ${i}`,
          normalizedTitle: `6일 전 실패 사건 ${i}`,
          body: `과거 실패 본문 ${i}`,
          contentHash: `oldhash-${i}`,
          publishedAt: oldIso,
          extractedCves: [],
          tokens: ['실패', `사건${i}`],
        },
        artId,
        'failed',
      );
      repo.updateIncidentDeliveryFailure(incId, 0, null, 'Telegram sendMessage failed with HTTP 400', 'failed');
    }

    const exhaustedArtId = repo.insertArticle(
      {
        sourceId: 'boannews-rss',
        sourceName: '보안뉴스',
        sourceTier: 'press',
        sourceRegion: 'KR',
        canonicalUrl: 'https://www.boannews.com/news/articleView.html?idxno=2001',
        title: '재시도 소진 사건',
        normalizedTitle: '재시도 소진 사건',
        body: '재시도 8회 초과 본문',
        contentHash: 'exhausthash',
        publishedAt: freshIso,
        extractedCves: [],
        tokens: ['재시도', '소진'],
      },
      'summarized',
    );
    const exhaustedId = repo.createIncident(
      {
        isSecurityIncident: true,
        duplicateOfIncidentId: null,
        region: 'KR',
        category: '유출/침해',
        severity: 8,
        verification: 'press',
        headline: '재시도 소진 사건',
        summaryLines: ['8회 재시도를 모두 소진했습니다.'],
        cves: [],
        tags: ['유출'],
      },
      {
        sourceId: 'boannews-rss',
        sourceName: '보안뉴스',
        sourceTier: 'press',
        sourceRegion: 'KR',
        canonicalUrl: 'https://www.boannews.com/news/articleView.html?idxno=2001',
        title: '재시도 소진 사건',
        normalizedTitle: '재시도 소진 사건',
        body: '재시도 8회 초과 본문',
        contentHash: 'exhausthash',
        publishedAt: freshIso,
        extractedCves: [],
        tokens: ['재시도', '소진'],
      },
      exhaustedArtId,
      'failed',
    );
    repo.updateIncidentDeliveryFailure(exhaustedId, 8, null, 'fetch failed', 'failed');

    const sentArtId = repo.insertArticle(
      {
        sourceId: 'boannews-rss',
        sourceName: '보안뉴스',
        sourceTier: 'press',
        sourceRegion: 'KR',
        canonicalUrl: 'https://www.boannews.com/news/articleView.html?idxno=3001',
        title: '이미 발송된 사건',
        normalizedTitle: '이미 발송된 사건',
        body: '이미 발송됨',
        contentHash: 'senthash',
        publishedAt: freshIso,
        extractedCves: [],
        tokens: ['발송'],
      },
      'summarized',
    );
    const sentId = repo.createIncident(
      {
        isSecurityIncident: true,
        duplicateOfIncidentId: null,
        region: 'KR',
        category: '유출/침해',
        severity: 8,
        verification: 'press',
        headline: '이미 발송된 사건',
        summaryLines: ['이미 발송됐습니다.'],
        cves: [],
        tags: ['유출'],
      },
      {
        sourceId: 'boannews-rss',
        sourceName: '보안뉴스',
        sourceTier: 'press',
        sourceRegion: 'KR',
        canonicalUrl: 'https://www.boannews.com/news/articleView.html?idxno=3001',
        title: '이미 발송된 사건',
        normalizedTitle: '이미 발송된 사건',
        body: '이미 발송됨',
        contentHash: 'senthash',
        publishedAt: freshIso,
        extractedCves: [],
        tokens: ['발송'],
      },
      sentArtId,
      'sent',
    );
    repo.updateIncidentAfterDispatch(sentId, 'sent', 100);
    repo.recordDelivery(sentId, 100, false, 'sent', null);

    const notifier: Notifier = {
      publishIncident: async () => ({ messageId: 101 }),
      sendOperationalAlert: async () => {},
      checkChannelHealth: async () => ({
        ok: true,
        chatId: '@hansinews',
        chatType: 'channel',
        chatTitle: '한시뉴스',
      }),
    };

    const syncUseCase = new SyncNewsUseCase({
      repository: repo,
      fetchers: [
        {
          canHandle: () => true,
          fetch: async () => ({
            items: [
              {
                sourceId: 'boannews-rss',
                sourceName: '보안뉴스',
                sourceTier: 'press',
                sourceRegion: 'KR',
                url: 'https://www.boannews.com/news/articleView.html?idxno=4001',
                title: '한도 초과로 대기할 신규 보안 사건',
                snippet: '신규 국내 기업 개인정보 유출 사고가 확인됐습니다.',
                publishedAt: freshIso,
              },
            ],
            etag: null,
            lastModified: null,
            notModified: false,
          }),
        },
      ],
      bodyExtractor: {
        extract: async (item) => ({ canonicalUrl: item.url, title: item.title, body: item.snippet }),
      },
      llmAnalyzer: {
        healthCheck: async () => ({ ok: true, oauth: true }),
        analyze: async (article): Promise<SecurityAnalysis> => ({
          isSecurityIncident: true,
          duplicateOfIncidentId: null,
          region: 'KR',
          category: '유출/침해',
          severity: 8,
          verification: 'press',
          headline: article.title,
          summaryLines: [article.body],
          cves: [],
          tags: ['개인정보유출'],
        }),
      },
      notifier,
      logger: silentLogger,
      options: { sources: [sampleSource], maxMessagesPerHour: 1 },
    });

    const adminAgent = new AdminAgentUseCase({
      repository: repo,
      syncNewsUseCase: syncUseCase,
      agentLlm: {
        healthCheck: async () => ({ ok: true, oauth: true }),
        runAgentTurn: async () => ({ text: 'ok', toolCalls: [] }),
      },
      memoryStore,
      notifier,
      sources: [sampleSource],
      logger: silentLogger,
    });

    await syncUseCase.executeTick(0);

    const failedText = await adminAgent.handleMessage('admin:1', '/failed');
    assert.match(failedText, /실패 0건 \/ 대기 1건/);
    assert.match(failedText, /만료 제외 4건/);
    assert.match(failedText, /시간당 발송 한도\(1건\) 도달로 대기/);
    assert.equal(failedText.includes('6일 전 실패 사건'), false);

    const retryExpired = await adminAgent.handleMessage('admin:1', '/retry 1');
    assert.match(retryExpired, /만료되었습니다/);

    let netAttempts = 0;
    const failingNotifier = new TelegramNotifier({
      botToken: '123:token',
      chatId: '@hansinews',
      minSendIntervalMs: 0,
      retryBaseDelayMs: 1,
      fetchFn: async () => {
        netAttempts += 1;
        const err = new TypeError('fetch failed') as TypeError & { cause?: unknown };
        err.cause = { code: 'ECONNRESET', message: 'socket hang up' };
        throw err;
      },
    });
    await assert.rejects(
      () => failingNotifier.publishIncident(makePayload()),
      (err: unknown) => {
        assert.ok(err instanceof TelegramDeliveryError);
        assert.equal(err.channelWide, false);
        assert.match(err.message, /ECONNRESET/);
        return true;
      },
    );
    assert.equal(netAttempts, 4);
  } finally {
    repo.close();
    rmSync(tempDir, { recursive: true, force: true });
  }
});
