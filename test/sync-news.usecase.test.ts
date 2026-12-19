import assert from 'node:assert/strict';
import test from 'node:test';
import { SyncNewsUseCase } from '../src/application/sync-news.usecase.js';
import type {
  NotificationPayload,
  RawFeedItem,
  SecurityAnalysis,
  SourceConfig,
} from '../src/domain/entities.js';
import { GatewayAuthError } from '../src/domain/errors.js';
import type {
  BodyExtractor,
  LlmAnalyzer,
  Logger,
  Notifier,
  SourceFetcher,
} from '../src/domain/ports.js';
import { SqliteNewsRepository } from '../src/infrastructure/persistence/sqlite-news.repository.js';

const silentLogger: Logger = {
  info: () => {},
  warn: () => {},
  error: () => {},
};

const krPressSource: SourceConfig = {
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

const officialSource: SourceConfig = {
  id: 'kisa-official',
  name: 'KISA 보안공지',
  kind: 'rss',
  tier: 'official',
  region: 'KR',
  url: 'https://knvd.krcert.or.kr/rss/security/notice',
  pollEveryTicks: 1,
  keywordFilterRequired: false,
  fetchBody: false,
};

test('SyncNewsUseCase publishes once, deduplicates repeat press, and replies on official upgrade', async () => {
  const repo = new SqliteNewsRepository(':memory:');
  const published: NotificationPayload[] = [];
  let analyzeCalls = 0;

  let currentItems: Record<string, RawFeedItem[]> = {
    'boannews-rss': [
      {
        sourceId: 'boannews-rss',
        sourceName: '보안뉴스',
        sourceTier: 'press',
        sourceRegion: 'KR',
        url: 'https://www.boannews.com/news/articleView.html?idxno=1001',
        title: '국내 클라우드 서비스 CVE-2026-77777 취약점 악용 정황 포착',
        snippet: '국내 주요 클라우드 장비에서 CVE-2026-77777 취약점이 악용되고 있다.',
        publishedAt: new Date().toISOString(),
      },
      {
        sourceId: 'boannews-rss',
        sourceName: '보안뉴스',
        sourceTier: 'press',
        sourceRegion: 'KR',
        url: 'https://www.boannews.com/news/articleView.html?idxno=1002',
        title: '[속보] 국내 클라우드 CVE-2026-77777 취약점 공격 주의',
        snippet: '같은 CVE-2026-77777 취약점 관련 후속 언론 보도다.',
        publishedAt: new Date().toISOString(),
      },
    ],
    'kisa-official': [],
  };

  const fetcher: SourceFetcher = {
    canHandle: () => true,
    fetch: async (source) => ({
      items: currentItems[source.id] ?? [],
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
    analyze: async (article): Promise<SecurityAnalysis> => {
      analyzeCalls += 1;
      return {
        isSecurityIncident: true,
        duplicateOfIncidentId: null,
        region: 'KR',
        category: '취약점/제로데이',
        severity: article.sourceTier === 'official' ? 9 : 7,
        verification: article.sourceTier === 'official' ? 'official' : 'press',
        headline: '국내 클라우드 장비 CVE-2026-77777 긴급 보안 권고',
        summaryLines: [
          '국내 클라우드 장비에서 치명적 취약점 CVE-2026-77777이 확인됐습니다.',
          '인터넷에 노출된 미패치 장비가 원격 침해 위험에 노출돼 있습니다.',
          '제조사 최신 보안 업데이트를 즉시 적용해야 합니다.',
        ],
        cves: ['CVE-2026-77777'],
        tags: ['취약점', '긴급패치'],
      };
    },
  };

  const notifier: Notifier = {
    publishIncident: async (payload) => {
      published.push(payload);
      return { messageId: 100 + published.length };
    },
    sendOperationalAlert: async () => {},
  };

  const useCase = new SyncNewsUseCase({
    repository: repo,
    fetchers: [fetcher],
    bodyExtractor: extractor,
    llmAnalyzer: analyzer,
    notifier,
    logger: silentLogger,
    options: { sources: [krPressSource, officialSource] },
  });

  try {
    const tick0 = await useCase.executeTick(0);
    assert.equal(tick0.messagesSent, 1);
    assert.equal(published.length, 1);
    assert.equal(published[0]?.replyToMessageId, null);

    currentItems = {
      'boannews-rss': [],
      'kisa-official': [
        {
          sourceId: 'kisa-official',
          sourceName: 'KISA 보안공지',
          sourceTier: 'official',
          sourceRegion: 'KR',
          url: 'https://knvd.krcert.or.kr/notice/77777',
          title: '[보안공지] 클라우드 장비 CVE-2026-77777 긴급 업데이트 권고',
          snippet: 'KISA가 CVE-2026-77777에 대한 공식 긴급 보안공지를 발표했다.',
          publishedAt: new Date().toISOString(),
        },
      ],
    };

    const tick1 = await useCase.executeTick(1);
    assert.equal(tick1.messagesSent, 1);
    assert.equal(published.length, 2);
    assert.equal(published[1]?.replyToMessageId, 101);
    assert.equal(published[1]?.isUpdate, true);
    assert.equal(analyzeCalls, 2);
  } finally {
    repo.close();
  }
});

test('SyncNewsUseCase preserves pending articles and alerts once when gateway returns 503', async () => {
  const repo = new SqliteNewsRepository(':memory:');
  const alerts: string[] = [];

  const fetcher: SourceFetcher = {
    canHandle: () => true,
    fetch: async () => ({
      items: [
        {
          sourceId: 'boannews-rss',
          sourceName: '보안뉴스',
          sourceTier: 'press',
          sourceRegion: 'KR',
          url: 'https://www.boannews.com/news/articleView.html?idxno=2001',
          title: '국내 기업 랜섬웨어 감염 및 개인정보 유출 사고 발생',
          snippet: '랜섬웨어 공격으로 고객 개인정보 유출이 발생했다.',
          publishedAt: new Date().toISOString(),
        },
      ],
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
    analyze: async () => {
      throw new GatewayAuthError('reauth_required', 503);
    },
  };

  const notifier: Notifier = {
    publishIncident: async () => ({ messageId: 1 }),
    sendOperationalAlert: async (msg) => {
      alerts.push(msg);
    },
  };

  const useCase = new SyncNewsUseCase({
    repository: repo,
    fetchers: [fetcher],
    bodyExtractor: extractor,
    llmAnalyzer: analyzer,
    notifier,
    logger: silentLogger,
    options: { sources: [krPressSource] },
  });

  try {
    const stats = await useCase.executeTick(0);
    assert.equal(stats.authPaused, true);
    assert.equal(alerts.length, 1);
    assert.equal(repo.getPendingArticles(10).length, 1);
  } finally {
    repo.close();
  }
});

test('SyncNewsUseCase skips stale feed items and stale extracted articles outside maxArticleAgeHours', async () => {
  const repo = new SqliteNewsRepository(':memory:');
  let extractCalls = 0;
  let analyzeCalls = 0;
  const oldDateIso = new Date(Date.now() - 72 * 3600 * 1000).toISOString();
  const freshDateIso = new Date(Date.now() - 2 * 3600 * 1000).toISOString();

  const fetcher: SourceFetcher = {
    canHandle: () => true,
    fetch: async () => ({
      items: [
        {
          sourceId: 'boannews-rss',
          sourceName: '보안뉴스',
          sourceTier: 'press',
          sourceRegion: 'KR',
          url: 'https://www.boannews.com/news/articleView.html?idxno=3001',
          title: '3일 전 오래된 해킹 기사',
          snippet: '오래된 기사입니다.',
          publishedAt: oldDateIso,
        },
        {
          sourceId: 'boannews-rss',
          sourceName: '보안뉴스',
          sourceTier: 'press',
          sourceRegion: 'KR',
          url: 'https://n.news.naver.com/mnews/article/009/999999',
          title: '네이버 검색에서 날짜가 추출 후 오래된 것으로 확인되는 기사',
          snippet: '개인정보 유출 기사',
          publishedAt: freshDateIso,
        },
      ],
      etag: null,
      lastModified: null,
      notModified: false,
    }),
  };

  const extractor: BodyExtractor = {
    extract: async (item) => {
      extractCalls += 1;
      return {
        canonicalUrl: item.url,
        title: item.title,
        body: item.snippet,
        publishedAt: oldDateIso,
      };
    },
  };

  const analyzer: LlmAnalyzer = {
    healthCheck: async () => ({ ok: true, oauth: true }),
    analyze: async (): Promise<SecurityAnalysis> => {
      analyzeCalls += 1;
      throw new Error('Should not analyze stale articles');
    },
  };

  const notifier: Notifier = {
    publishIncident: async () => ({ messageId: 1 }),
    sendOperationalAlert: async () => {},
  };

  const useCase = new SyncNewsUseCase({
    repository: repo,
    fetchers: [fetcher],
    bodyExtractor: extractor,
    llmAnalyzer: analyzer,
    notifier,
    logger: silentLogger,
    options: { sources: [krPressSource], maxArticleAgeHours: 24 },
  });

  try {
    const stats = await useCase.executeTick(0);
    assert.equal(stats.staleSkipped, 2);
    assert.equal(stats.articlesQueued, 0);
    assert.equal(extractCalls, 1);
    assert.equal(analyzeCalls, 0);
    assert.equal(repo.hasCanonicalUrl('https://n.news.naver.com/mnews/article/009/999999'), true);
  } finally {
    repo.close();
  }
});

test('executeNow waits for an in-flight scheduled tick instead of skipping with skippedBusy', async () => {
  const repo = new SqliteNewsRepository(':memory:');
  let releaseScheduledFetch!: () => void;
  let fetchCalls = 0;

  const fetcher: SourceFetcher = {
    canHandle: () => true,
    fetch: async () => {
      fetchCalls += 1;
      if (fetchCalls === 1) {
        await new Promise<void>((resolve) => {
          releaseScheduledFetch = resolve;
        });
      }
      return {
        items: [],
        etag: null,
        lastModified: null,
        notModified: false,
      };
    },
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
    analyze: async (): Promise<SecurityAnalysis> => {
      throw new Error('Unexpected analyze call');
    },
  };

  const notifier: Notifier = {
    publishIncident: async () => ({ messageId: 1 }),
    sendOperationalAlert: async () => {},
  };

  const useCase = new SyncNewsUseCase({
    repository: repo,
    fetchers: [fetcher],
    bodyExtractor: extractor,
    llmAnalyzer: analyzer,
    notifier,
    logger: silentLogger,
    options: { sources: [krPressSource] },
  });

  try {
    const progressEvents: string[] = [];
    const scheduledPromise = useCase.executeTick(0);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(useCase.isBusy(), true);

    const skippedScheduled = await useCase.executeTick(1);
    assert.equal(skippedScheduled.skippedBusy, true);

    const manualPromise = useCase.executeNow(['boannews-rss'], (msg) => progressEvents.push(msg));
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(
      progressEvents.some((m) => m.includes('기다리는 중')),
      true,
    );

    releaseScheduledFetch();
    const [scheduledStats, manualStats] = await Promise.all([scheduledPromise, manualPromise]);
    assert.equal(scheduledStats.sourcesPolled, 1);
    assert.equal(manualStats.skippedBusy, undefined);
    assert.equal(manualStats.sourcesPolled, 1);
    assert.equal(fetchCalls, 2);
  } finally {
    repo.close();
  }
});

test('SyncNewsUseCase blocks cross-language same-tick duplicates via LLM recent SQLite incident digest', async () => {
  const repo = new SqliteNewsRepository(':memory:');
  const published: NotificationPayload[] = [];
  const seenRecentCounts: number[] = [];

  const fetcher: SourceFetcher = {
    canHandle: () => true,
    fetch: async () => ({
      items: [
        {
          sourceId: 'boannews-rss',
          sourceName: '데일리시큐',
          sourceTier: 'press',
          sourceRegion: 'KR',
          url: 'https://www.dailysecu.com/news/articleView.html?idxno=90001',
          title: '딜로이트 미국 법인 급여자료 침해, 38만여 명 영향',
          snippet: '딜로이트 미국 법인의 내부 급여 기록에 외부인이 무단 접근해 38만여 명이 영향을 받았다.',
          publishedAt: new Date().toISOString(),
        },
        {
          sourceId: 'boannews-rss',
          sourceName: 'DataBreaches.net',
          sourceTier: 'press',
          sourceRegion: 'GLOBAL',
          url: 'https://databreaches.net/2026/12/19/deloitte-payroll-breach/',
          title: 'Deloitte payroll breach impacts nearly 390,000 employees',
          snippet: 'Deloitte confirmed a September hack exposed payroll data for approximately 390,000 staff.',
          publishedAt: new Date().toISOString(),
        },
      ],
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
    analyze: async (article, context): Promise<SecurityAnalysis> => {
      const recent = context?.recentIncidents ?? [];
      seenRecentCounts.push(recent.length);
      const deloitteHit = recent.find((r) => r.headline.includes('딜로이트'));
      return {
        isSecurityIncident: true,
        duplicateOfIncidentId: deloitteHit ? deloitteHit.id : null,
        region: 'GLOBAL_HIGH_IMPACT',
        category: '유출/침해',
        severity: 8,
        verification: 'press',
        headline: article.title.includes('Deloitte')
          ? '딜로이트 침해사고로 직원 약 39만 명 급여정보 유출'
          : '딜로이트 미국 법인 급여자료 침해, 38만여 명 영향',
        summaryLines: [
          '딜로이트 미국 법인의 내부 급여 기록에 외부인이 무단 접근해 약 39만 명의 직원 정보가 유출됐을 가능성이 확인됐습니다.',
        ],
        cves: [],
        tags: ['딜로이트', '개인정보유출'],
      };
    },
  };

  const notifier: Notifier = {
    publishIncident: async (payload) => {
      published.push(payload);
      return { messageId: 900 + published.length };
    },
    sendOperationalAlert: async () => {},
  };

  const useCase = new SyncNewsUseCase({
    repository: repo,
    fetchers: [fetcher],
    bodyExtractor: extractor,
    llmAnalyzer: analyzer,
    notifier,
    logger: silentLogger,
    options: { sources: [krPressSource] },
  });

  try {
    const stats = await useCase.executeTick(0);
    assert.deepEqual(seenRecentCounts, [0, 1]);
    assert.equal(stats.messagesSent, 1);
    assert.equal(stats.duplicatesSkipped, 1);
    assert.equal(published.length, 1);
    assert.equal(repo.listRecentIncidents(10).length, 1);
    assert.equal(repo.listRecentIncidents(10)[0]?.sourceUrls.length, 2);
  } finally {
    repo.close();
  }
});
