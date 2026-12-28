import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  buildDedupCandidateShortlist,
  findMatchingIncident,
  findMatchingIncidentAfterAnalysis,
  shouldSendFollowUp,
} from '../src/application/dedup-policy.js';
import { SyncNewsUseCase } from '../src/application/sync-news.usecase.js';
import type {
  ExtractedArticle,
  NotificationPayload,
  RawFeedItem,
  SecurityAnalysis,
  SourceConfig,
} from '../src/domain/entities.js';
import {
  computeContentHash,
  computeSimHash64,
  extractCves,
  extractEntities,
  hammingDistance64,
  normalizeTitle,
  stripKoreanParticleAdditive,
  tokenizeForSimilarity,
} from '../src/domain/keywords.js';
import type {
  BodyExtractor,
  LlmAnalyzer,
  Logger,
  Notifier,
  SourceFetcher,
} from '../src/domain/ports.js';
import { extractPublishedAtFromHtml } from '../src/infrastructure/crawlers/body-extractor.js';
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

function makeArticle(
  url: string,
  title: string,
  body: string,
  overrides: Partial<ExtractedArticle> = {},
): ExtractedArticle {
  const normalizedTitle = normalizeTitle(title);
  const extractedCves = extractCves(`${title} ${body}`);
  return {
    sourceId: 'boannews-rss',
    sourceName: '보안뉴스',
    sourceTier: 'press',
    sourceRegion: 'KR',
    canonicalUrl: url,
    title,
    normalizedTitle,
    body,
    contentHash: computeContentHash(normalizedTitle, body),
    publishedAt: new Date().toISOString(),
    extractedCves,
    tokens: tokenizeForSimilarity(title, body, extractedCves),
    ...overrides,
  };
}

function makeAnalysis(overrides: Partial<SecurityAnalysis> = {}): SecurityAnalysis {
  return {
    isSecurityIncident: true,
    duplicateOfIncidentId: null,
    region: 'KR',
    category: '유출/침해',
    severity: 8,
    verification: 'press',
    headline: '기본 테스트 보안 사건',
    summaryLines: ['테스트 요약 문장입니다.'],
    cves: [],
    tags: ['보안'],
    ...overrides,
  };
}

test('Long-horizon dedup catches 60-day-old duplicates buried under 45 newer incidents via entity, FTS5, SimHash, and RAG shortlist', () => {
  const tempDir = mkdtempSync(join(tmpdir(), 'ksn-long-'));
  const dbPath = join(tempDir, 'long.db');
  const repo = new SqliteNewsRepository(dbPath);

  try {
    const targetArticle = makeArticle(
      'https://www.boannews.com/news/articleView.html?idxno=10001',
      '호스팅케이알 고객 개인정보 유출 사고 확인, CVE-2026-88888 악용',
      '호스팅케이알 웹서버에서 CVE-2026-88888 원격코드실행 취약점이 악용돼 고객 개인정보가 유출됐다.',
    );
    const targetArticleId = repo.insertArticle(targetArticle, 'summarized');
    const targetIncidentId = repo.createIncident(
      makeAnalysis({
        headline: '호스팅케이알 웹서버 침해로 고객 개인정보 유출 확인',
        summaryLines: ['호스팅케이알 웹서버에서 CVE-2026-88888 취약점 악용으로 고객 개인정보가 유출됐습니다.'],
        cves: ['CVE-2026-88888'],
      }),
      targetArticle,
      targetArticleId,
      'sent',
    );
    repo.updateIncidentAfterDispatch(targetIncidentId, 'sent', 501);

    const sixtyDaysAgoIso = new Date(Date.now() - 60 * 86400 * 1000).toISOString();
    const raw = new DatabaseSync(dbPath);
    raw
      .prepare('UPDATE incidents SET first_seen_at = ?, last_updated_at = ? WHERE id = ?')
      .run(sixtyDaysAgoIso, sixtyDaysAgoIso, targetIncidentId);
    raw
      .prepare('UPDATE raw_articles SET fetched_at = ? WHERE id = ?')
      .run(sixtyDaysAgoIso, targetArticleId);
    raw.close();

    for (let i = 1; i <= 45; i += 1) {
      const filler = makeArticle(
        `https://www.dailysecu.com/news/articleView.html?idxno=${20000 + i}`,
        `무관기업${i} 사내 메일서버 피싱 공격 탐지 안내`,
        `무관기업${i} 사내 임직원 대상 피싱 이메일 유포 정황이 탐지돼 주의가 요구된다.`,
      );
      const artId = repo.insertArticle(filler, 'summarized');
      const state = i % 2 === 0 ? 'low_severity' : 'sent';
      const incId = repo.createIncident(
        makeAnalysis({
          headline: `무관기업${i} 임직원 대상 피싱 공격 주의`,
          summaryLines: [`무관기업${i} 대상 피싱 메일이 유포됐습니다.`],
          severity: state === 'sent' ? 7 : 3,
        }),
        filler,
        artId,
        state,
      );
      if (state === 'sent') {
        repo.updateIncidentAfterDispatch(incId, 'sent', 600 + i);
      }
    }

    assert.equal(repo.hasContentHash(targetArticle.contentHash), true);

    const lateCveArticle = makeArticle(
      'https://therecord.media/late-hostingkr-report',
      'Belated writeup on HostingKR breach exploiting CVE-2026-88888',
      'A retrospective analysis of CVE-2026-88888 exploitation against HostingKR servers.',
      { sourceRegion: 'GLOBAL' },
    );
    const cveHit = findMatchingIncident(repo, lateCveArticle);
    assert.ok(cveHit);
    assert.equal(cveHit.incident.id, targetIncidentId);
    assert.equal(cveHit.matchedBy, 'cve');

    const lateKoreanRehash = makeArticle(
      'https://n.news.naver.com/mnews/article/009/0009999999',
      '[뒷북] 호스팅케이알 웹서버 침해사고 고객 개인정보 유출 정리',
      '호스팅케이알 웹서버 해킹으로 고객 개인정보가 외부로 유출된 사고를 정리한다.',
    );
    const similarHit = findMatchingIncident(repo, lateKoreanRehash);
    assert.ok(similarHit);
    assert.equal(similarHit.incident.id, targetIncidentId);

    const shortlist = buildDedupCandidateShortlist(repo, lateKoreanRehash);
    assert.ok(shortlist.length <= 18);
    assert.equal(
      shortlist.some((item) => item.id === targetIncidentId),
      true,
    );
  } finally {
    repo.close();
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Distinct ransomware victims and distinct CVE template advisories are never falsely auto-dropped', () => {
  const repo = new SqliteNewsRepository(':memory:');
  try {
    const victimA = makeArticle(
      'https://www.ransomware.live/id/qilin-hanbit',
      '[다크웹 주장] Qilin 랜섬웨어, 한국 한빛전자 공격 주장',
      'Qilin 랜섬웨어 조직이 한국 한빛전자 내부 데이터 유출을 주장했다.',
    );
    const idA = repo.insertArticle(victimA, 'summarized');
    repo.createIncident(
      makeAnalysis({
        category: '랜섬웨어',
        headline: 'Qilin 랜섬웨어, 한국 한빛전자 내부 데이터 유출 주장',
        summaryLines: ['Qilin 랜섬웨어 조직이 한빛전자 공격을 주장했습니다.'],
      }),
      victimA,
      idA,
      'sent',
    );

    const victimB = makeArticle(
      'https://www.ransomware.live/id/qilin-saebyeok',
      '[다크웹 주장] Qilin 랜섬웨어, 한국 새벽물산 공격 주장',
      'Qilin 랜섬웨어 조직이 한국 새벽물산 내부 데이터 유출을 주장했다.',
    );
    assert.equal(findMatchingIncident(repo, victimB), null);

    const cve1 = makeArticle(
      'https://knvd.krcert.or.kr/notice/101',
      '[보안공지] Cisco 방화벽 CVE-2026-1234 원격코드실행 취약점 보안 업데이트 권고',
      'Cisco 제품군에서 발견된 CVE-2026-1234 취약점 보안 업데이트를 적용해야 합니다.',
    );
    const cve1Id = repo.insertArticle(cve1, 'summarized');
    repo.createIncident(
      makeAnalysis({
        category: '취약점/제로데이',
        headline: 'Cisco 방화벽 CVE-2026-1234 긴급 보안 업데이트 권고',
        summaryLines: ['Cisco 방화벽 CVE-2026-1234 패치가 공개됐습니다.'],
        cves: ['CVE-2026-1234'],
      }),
      cve1,
      cve1Id,
      'sent',
    );

    const cve2 = makeArticle(
      'https://knvd.krcert.or.kr/notice/102',
      '[보안공지] Cisco 방화벽 CVE-2026-1235 원격코드실행 취약점 보안 업데이트 권고',
      'Cisco 제품군에서 발견된 CVE-2026-1235 취약점 보안 업데이트를 적용해야 합니다.',
    );
    assert.equal(findMatchingIncident(repo, cve2), null);
  } finally {
    repo.close();
  }
});

test('Korean particle handling is non-destructive and FTS5 handles adversarial syntax and incremental sync', () => {
  assert.ok(stripKoreanParticleAdditive('제로데이').includes('제로데이'));
  assert.ok(stripKoreanParticleAdditive('카카오페이').includes('카카오페이'));
  assert.ok(stripKoreanParticleAdditive('11번가').includes('11번가'));
  assert.ok(stripKoreanParticleAdditive('SK텔레콤이').includes('SK텔레콤'));

  const repo = new SqliteNewsRepository(':memory:');
  try {
    const enArticle = makeArticle(
      'https://therecord.media/fortinet-zero-day',
      'Fortinet patches critical CVE-2025-1234 vulnerability exploited in the wild',
      'Fortinet released emergency fixes for CVE-2025-1234 affecting FortiOS appliances.',
      { sourceRegion: 'GLOBAL' },
    );
    const enId = repo.insertArticle(enArticle, 'summarized');
    const incId = repo.createIncident(
      makeAnalysis({
        headline: 'Fortinet FortiOS 치명적 CVE-2025-1234 긴급 패치',
        summaryLines: ['Fortinet이 실제 악용 중인 CVE-2025-1234 패치를 배포했습니다.'],
        cves: ['CVE-2025-1234'],
      }),
      enArticle,
      enId,
      'sent',
    );

    const krFollowUp = makeArticle(
      'https://www.boannews.com/news/articleView.html?idxno=77777',
      '포티넷 방화벽 긴급패치 권고, 국내 공공기관 적용 필요',
      'KISA는 포티넷 장비 운영 기관에 즉시 보안 패치를 적용하라고 권고했다.',
    );
    const krId = repo.insertArticle(krFollowUp, 'duplicate');
    repo.linkArticleToIncident(incId, krId, 0.95);

    const byCve = repo.searchIncidents('CVE-2025-1234', 10);
    assert.equal(byCve.length, 1);
    assert.equal(byCve[0]?.id, incId);

    const byKoreanFollowUp = repo.searchIncidents('공공기관', 10);
    assert.equal(byKoreanFollowUp.length, 1);
    assert.equal(byKoreanFollowUp[0]?.id, incId);

    const adversarialQueries = [
      'C++',
      '1.2.3.4',
      'evil.example.com',
      '"unclosed quote',
      '(unclosed paren',
      'AND OR NOT NEAR',
      '-leading-dash',
      '유출.',
      '   ',
      'CVE-2025-9999',
    ];
    for (const q of adversarialQueries) {
      const hits = repo.searchIncidents(q, 5);
      assert.equal(Array.isArray(hits), true);
    }
    assert.equal(repo.searchIncidents('CVE-2025-9999', 5).length, 0);

    const h1 = computeSimHash64(
      '동성제약 파일서버 랜섬웨어 감염 및 고객 개인정보 유출',
      '동성제약 사내 파일서버에서 랜섬웨어 감염과 개인정보 유출이 확인됐다.',
      extractEntities('동성제약 파일서버 랜섬웨어 감염 및 고객 개인정보 유출', '', []),
    );
    const h2 = computeSimHash64(
      '[단독] 동성제약 파일서버 랜섬웨어 감염, 고객 개인정보 유출 확인',
      '동성제약 사내 파일서버에서 랜섬웨어 감염 및 개인정보 유출이 드러났다.',
      extractEntities('동성제약 파일서버 랜섬웨어 감염 고객 개인정보 유출 확인', '', []),
    );
    const h3 = computeSimHash64(
      '국회 인공지능 기본법 개인정보 보호 기준 개정 논의',
      '국회에서 인공지능 서비스 규제 기준을 논의하고 있다.',
      extractEntities('국회 인공지능 기본법 개인정보 보호 기준 개정 논의', '', []),
    );
    assert.ok(hammingDistance64(h1, h2) <= 10);
    assert.ok(hammingDistance64(h1, h3) > hammingDistance64(h1, h2));
  } finally {
    repo.close();
  }
});

test('Legacy v0.4.2 SQLite DB migrates and backfills idempotently with index usage and full CVE recall', () => {
  const tempDir = mkdtempSync(join(tmpdir(), 'ksn-v2mig-'));
  const dbPath = join(tempDir, 'legacy-v042.db');

  const raw = new DatabaseSync(dbPath);
  raw.exec(`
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
    CREATE VIRTUAL TABLE incidents_fts USING fts5(
      incident_id UNINDEXED,
      search_text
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

  const oldIso = new Date(Date.now() - 45 * 86400 * 1000).toISOString();
  raw
    .prepare(
      `INSERT INTO raw_articles (
         source_id, source_name, source_tier, source_region, canonical_url,
         title, normalized_title, body_text, content_hash, published_at,
         fetched_at, extracted_cves_json, tokens_json, status
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      'knvd-notice-rss',
      'KISA',
      'official',
      'KR',
      'https://knvd.krcert.or.kr/notice/old-1',
      'Ivanti VPN CVE-2026-33333 원격코드실행 긴급 패치',
      'ivanti vpn cve-2026-33333 원격코드실행 긴급 패치',
      '',
      'legacyhash1',
      oldIso,
      oldIso,
      '["CVE-2026-33333"]',
      '["ivanti","vpn"]',
      'summarized',
    );
  raw
    .prepare(
      `INSERT INTO incidents (
         headline, summary_lines_json, region, category, severity,
         verification, primary_cve, cves_json, tokens_json,
         telegram_message_id, dispatch_state, first_seen_at, last_updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1001, 'sent', ?, ?)`,
    )
    .run(
      'Ivanti VPN CVE-2026-33333 원격코드실행 긴급 패치',
      JSON.stringify(['Ivanti VPN 장비에서 치명적 취약점이 확인됐습니다.']),
      'GLOBAL_KR_RELATED',
      '취약점/제로데이',
      9,
      'official',
      'CVE-2026-33333',
      '["CVE-2026-33333"]',
      '["ivanti","vpn"]',
      oldIso,
      oldIso,
    );
  raw
    .prepare('INSERT INTO incident_articles VALUES (1, 1, 1.0, ?)')
    .run(oldIso);
  raw.close();

  const repo1 = new SqliteNewsRepository(dbPath);
  repo1.close();

  const repo2 = new SqliteNewsRepository(dbPath);
  try {
    const byCve = repo2.findRecentIncidentByCve('CVE-2026-33333');
    assert.ok(byCve);
    assert.equal(typeof byCve.id, 'number');
    assert.equal(byCve.id, 1);
    assert.equal(byCve.sourcePublishedAt, oldIso);
    assert.ok(byCve.simhashHi !== null && byCve.simhashHi !== undefined);

    const ftsHits = repo2.searchIncidents('CVE-2026-33333', 5);
    assert.equal(ftsHits.length, 1);
    assert.equal(ftsHits[0]?.id, 1);

    const checkDb = new DatabaseSync(dbPath);
    const ftsCount = checkDb.prepare('SELECT COUNT(*) AS c FROM incidents_fts').get() as { c: number };
    assert.equal(ftsCount.c, 1);
    const plan = checkDb
      .prepare("EXPLAIN QUERY PLAN SELECT 1 FROM raw_articles WHERE content_hash = 'legacyhash1'")
      .all() as Array<{ detail: string }>;
    assert.equal(
      plan.some((p) => p.detail.includes('idx_raw_articles_hash')),
      true,
    );
    checkDb.close();
  } finally {
    repo2.close();
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test('SyncNewsUseCase blocks undated items, expires stale pending backlog, drops LLM stale rehash, and preserves official verification', async () => {
  const repo = new SqliteNewsRepository(':memory:');
  const published: NotificationPayload[] = [];
  let analyzeCalls = 0;

  const oldIso = new Date(Date.now() - 48 * 3600 * 1000).toISOString();
  const freshIso = new Date(Date.now() - 1 * 3600 * 1000).toISOString();

  for (let i = 1; i <= 12; i += 1) {
    repo.insertArticle(
      makeArticle(
        `https://www.boannews.com/news/articleView.html?idxno=${80000 + i}`,
        `오래된 대기 기사 ${i}`,
        `이미 48시간 지난 기사 ${i}`,
        { publishedAt: oldIso },
      ),
      'pending',
    );
  }

  const items: RawFeedItem[] = [
    {
      sourceId: 'boannews-rss',
      sourceName: '보안뉴스',
      sourceTier: 'press',
      sourceRegion: 'KR',
      url: 'https://www.boannews.com/news/articleView.html?idxno=90001',
      title: '날짜 없는 수상한 오래된 기사',
      snippet: '발행 시각이 없는 기사 본문',
      publishedAt: '',
    },
    {
      sourceId: 'boannews-rss',
      sourceName: '보안뉴스',
      sourceTier: 'press',
      sourceRegion: 'KR',
      url: 'https://www.boannews.com/news/articleView.html?idxno=90002',
      title: '[기획] 지난해 대형 해킹 사건 교훈 총정리',
      snippet: '작년에 발생했던 해킹 사고를 되돌아본다.',
      publishedAt: freshIso,
    },
    {
      sourceId: 'boannews-rss',
      sourceName: '보안뉴스',
      sourceTier: 'press',
      sourceRegion: 'KR',
      url: 'https://www.boannews.com/news/articleView.html?idxno=90003',
      title: '신규 국내 금융사 아라뱅크 고객정보 유출 긴급 확인',
      snippet: '아라뱅크에서 오늘 고객 개인정보 유출 침해사고가 공식 확인됐다.',
      publishedAt: freshIso,
    },
  ];

  const fetcher: SourceFetcher = {
    canHandle: () => true,
    fetch: async () => ({ items, etag: null, lastModified: null, notModified: false }),
  };

  const extractor: BodyExtractor = {
    extract: async (item) => ({ canonicalUrl: item.url, title: item.title, body: item.snippet }),
  };

  const analyzer: LlmAnalyzer = {
    healthCheck: async () => ({ ok: true, oauth: true }),
    analyze: async (article): Promise<SecurityAnalysis> => {
      analyzeCalls += 1;
      if (article.title.includes('[기획]')) {
        return makeAnalysis({
          isStaleRehash: true,
          headline: '지난해 해킹 사건 교훈 정리',
        });
      }
      return makeAnalysis({
        headline: '아라뱅크 고객정보 유출 침해사고 확인',
        summaryLines: ['아라뱅크에서 신규 고객정보 유출 사고가 확인됐습니다.'],
      });
    },
  };

  const notifier: Notifier = {
    publishIncident: async (payload) => {
      published.push(payload);
      return { messageId: 300 + published.length };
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
    options: { sources: [krPressSource], maxAnalyzePerTick: 10, maxArticleAgeHours: 24 },
  });

  try {
    const stats = await useCase.executeTick(0);
    assert.equal(analyzeCalls, 2);
    assert.equal(stats.messagesSent, 1);
    assert.ok(stats.staleSkipped >= 14);
    assert.equal(published.length, 1);
    assert.match(published[0]?.headline ?? '', /아라뱅크/);

    const sentIncident = repo.listRecentIncidents(5, 'sent')[0];
    assert.ok(sentIncident);
    repo.updateIncidentAfterDispatch(sentIncident.id, 'sent', sentIncident.telegramMessageId, 9, 'official');
    assert.equal(repo.getIncidentById(sentIncident.id)?.verification, 'official');

    repo.updateIncidentAfterDispatch(sentIncident.id, 'sent', sentIncident.telegramMessageId, 9, 'press');
    assert.equal(repo.getIncidentById(sentIncident.id)?.verification, 'official');

    assert.equal(
      shouldSendFollowUp(
        repo.getIncidentById(sentIncident.id)!,
        makeAnalysis({ updateType: 'none', severity: 10, verification: 'official' }),
      ),
      false,
    );
    assert.equal(
      shouldSendFollowUp(
        repo.getIncidentById(sentIncident.id)!,
        makeAnalysis({ updateType: 'impact_escalation', severity: 9 }),
      ),
      true,
    );
  } finally {
    repo.close();
  }
});

test('Post-LLM cross-lingual lookup catches translated Korean headline against older stored incident', () => {
  const repo = new SqliteNewsRepository(':memory:');
  try {
    const first = makeArticle(
      'https://www.boannews.com/news/articleView.html?idxno=55551',
      '넥슨코리아 내부 개발서버 침해로 소스코드 일부 유출 확인',
      '넥슨코리아 내부 개발서버가 외부 공격자에게 침해돼 소스코드 일부가 유출된 사실이 확인됐다.',
    );
    const firstId = repo.insertArticle(first, 'summarized');
    const incId = repo.createIncident(
      makeAnalysis({
        headline: '넥슨코리아 내부 개발서버 침해로 소스코드 일부 유출 확인',
        summaryLines: ['넥슨코리아 내부 개발서버 침해 사고로 소스코드 일부가 유출됐습니다.'],
      }),
      first,
      firstId,
      'sent',
    );

    const englishLate = makeArticle(
      'https://databreaches.net/nexon-source-code-leak/',
      'Gaming giant suffers internal repository intrusion exposing proprietary files',
      'Threat actors breached an internal development server and stole proprietary source code.',
      { sourceRegion: 'GLOBAL' },
    );

    const postMatch = findMatchingIncidentAfterAnalysis(
      repo,
      englishLate,
      makeAnalysis({
        duplicateOfIncidentId: null,
        headline: '넥슨코리아 내부 개발서버 침해로 소스코드 유출',
        summaryLines: ['넥슨코리아 내부 개발서버가 침해돼 소스코드가 유출됐습니다.'],
      }),
    );
    assert.ok(postMatch);
    assert.equal(postMatch.incident.id, incId);
  } finally {
    repo.close();
  }
});

test('extractPublishedAtFromHtml parses JSON-LD @graph datePublished and ignores malformed JSON-LD', () => {
  const html = `
    <html>
      <head>
        <script type="application/ld+json">{ invalid json </script>
        <script type="application/ld+json">
          {"@context":"https://schema.org","@graph":[{"@type":"NewsArticle","datePublished":"2026-12-20T09:30:00Z","dateModified":"2026-12-29T01:00:00Z"}]}
        </script>
      </head>
      <body><p>article body</p></body>
    </html>
  `;
  const extracted = extractPublishedAtFromHtml(html, 'UTC');
  assert.equal(extracted, '2026-12-20T09:30:00.000Z');
});

test('Auto-drain suppresses queued duplicate of already-sent incident and drops stale source_published_at', async () => {
  const repo = new SqliteNewsRepository(':memory:');
  const published: NotificationPayload[] = [];
  const freshIso = new Date().toISOString();
  const staleIso = new Date(Date.now() - 96 * 3600 * 1000).toISOString();

  const sentArt = makeArticle(
    'https://www.boannews.com/news/articleView.html?idxno=61001',
    '아파치 톰캣 CVE-2026-55555 원격코드실행 취약점 긴급 패치',
    '아파치 톰캣에서 CVE-2026-55555 원격코드실행 취약점이 공개됐다.',
    { publishedAt: freshIso },
  );
  const sentArtId = repo.insertArticle(sentArt, 'summarized');
  const sentIncId = repo.createIncident(
    makeAnalysis({
      category: '취약점/제로데이',
      headline: '아파치 톰캣 CVE-2026-55555 긴급 보안 패치 공개',
      summaryLines: ['아파치 톰캣 CVE-2026-55555 긴급 패치가 배포됐습니다.'],
      cves: ['CVE-2026-55555'],
    }),
    sentArt,
    sentArtId,
    'sent',
  );
  repo.updateIncidentAfterDispatch(sentIncId, 'sent', 777);

  const dupQueuedArt = makeArticle(
    'https://www.dailysecu.com/news/articleView.html?idxno=61002',
    '아파치 톰캣 CVE-2026-55555 치명적 보안 업데이트 권고',
    '아파치 톰캣 CVE-2026-55555 취약점 패치가 필요하다.',
    { publishedAt: freshIso },
  );
  const dupQueuedArtId = repo.insertArticle(dupQueuedArt, 'summarized');
  const dupQueuedIncId = repo.createIncident(
    makeAnalysis({
      category: '취약점/제로데이',
      headline: '아파치 톰캣 CVE-2026-55555 업데이트 권고',
      summaryLines: ['아파치 톰캣 CVE-2026-55555 취약점 대응이 필요합니다.'],
      cves: ['CVE-2026-55555'],
    }),
    dupQueuedArt,
    dupQueuedArtId,
    'queued',
  );

  const staleQueuedArt = makeArticle(
    'https://www.dailysecu.com/news/articleView.html?idxno=61003',
    '오래된 원문 날짜를 가진 대기 사건',
    '원문 발행일이 96시간 전인 기사입니다.',
    { publishedAt: staleIso },
  );
  const staleArtId = repo.insertArticle(staleQueuedArt, 'summarized');
  repo.createIncident(
    makeAnalysis({
      headline: '오래된 원문 날짜를 가진 대기 사건',
      summaryLines: ['96시간 전 기사로 자동 재발송에서 제외돼야 합니다.'],
    }),
    staleQueuedArt,
    staleArtId,
    'queued',
  );

  const useCase = new SyncNewsUseCase({
    repository: repo,
    fetchers: [
      {
        canHandle: () => true,
        fetch: async () => ({ items: [], etag: null, lastModified: null, notModified: false }),
      },
    ],
    bodyExtractor: {
      extract: async (item) => ({ canonicalUrl: item.url, title: item.title, body: item.snippet }),
    },
    llmAnalyzer: {
      healthCheck: async () => ({ ok: true, oauth: true }),
      analyze: async () => {
        throw new Error('should not analyze');
      },
    },
    notifier: {
      publishIncident: async (payload) => {
        published.push(payload);
        return { messageId: 999 };
      },
      sendOperationalAlert: async () => {},
    },
    logger: silentLogger,
    options: { sources: [krPressSource], maxArticleAgeHours: 24 },
  });

  try {
    const stats = await useCase.executeTick(0);
    assert.equal(stats.messagesSent, 0);
    assert.equal(published.length, 0);
    assert.equal(repo.getIncidentById(dupQueuedIncId)?.dispatchState, 'low_severity');
  } finally {
    repo.close();
  }
});
