import assert from 'node:assert/strict';
import test from 'node:test';
import { findMatchingIncident } from '../src/application/dedup-policy.js';
import type { ExtractedArticle, SecurityAnalysis } from '../src/domain/entities.js';
import {
  computeContentHash,
  extractCves,
  normalizeTitle,
  tokenizeForSimilarity,
} from '../src/domain/keywords.js';
import { SqliteNewsRepository } from '../src/infrastructure/persistence/sqlite-news.repository.js';

function makeArticle(url: string, title: string, body: string): ExtractedArticle {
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
  };
}

const sampleAnalysis: SecurityAnalysis = {
  isSecurityIncident: true,
  duplicateOfIncidentId: null,
  region: 'KR',
  category: '유출/침해',
  severity: 8,
  verification: 'press',
  headline: '동성제약 랜섬웨어 감염 및 고객 개인정보 유출 확인',
  summaryLines: [
    '동성제약 사내 파일서버에서 랜섬웨어 감염과 고객 개인정보 유출이 확인됐습니다.',
    '8개월 전 무단 접속을 통해 개인정보 파일이 내려받아진 정황이 조사 과정에서 드러났습니다.',
    '회사는 피해자에게 유출 사실을 공지하고 관계 기관 신고 및 보안 점검을 진행 중입니다.',
  ],
  cves: [],
  tags: ['개인정보유출', '랜섬웨어'],
};

test('SqliteNewsRepository deduplicates by URL, hash, CVE, and 72h FTS5 similarity', () => {
  const repo = new SqliteNewsRepository(':memory:');
  try {
    const first = makeArticle(
      'https://www.boannews.com/news/articleView.html?idxno=1',
      '동성제약, 개인정보 유출... 랜섬웨어 감염 조사하다 8개월 전 유출도 확인',
      '동성제약에서 고객 개인정보가 유출됐다. 사내 파일서버 랜섬웨어 감염 사고를 조사하는 과정에서 8개월 전 무단 접속 사실이 드러났다.',
    );
    const firstId = repo.insertArticle(first, 'summarized');
    const incidentId = repo.createIncident(sampleAnalysis, first, firstId, 'sent');

    assert.equal(repo.hasCanonicalUrl(first.canonicalUrl), true);
    assert.equal(repo.hasContentHash(first.contentHash, 72), true);

    const similarPress = makeArticle(
      'https://n.news.naver.com/mnews/article/009/0005780039',
      '[단독] 동성제약 파일서버 랜섬웨어 감염 조사 중 고객 개인정보 유출 확인',
      '동성제약 고객 개인정보 유출 사고가 확인됐다. 사내 파일서버 랜섬웨어 감염 사고 조사 과정에서 8개월 전 외부 무단 접속이 확인됐다.',
    );
    const matchedSimilar = findMatchingIncident(repo, similarPress);
    assert.ok(matchedSimilar);
    assert.equal(matchedSimilar.incident.id, incidentId);
    assert.equal(matchedSimilar.matchedBy, 'similarity');

    const unrelated = makeArticle(
      'https://www.dailysecu.com/news/articleView.html?idxno=999',
      '국회, 인공지능 기본법 개인정보 보호 기준 개정 논의 "C++" (특수문자)',
      '국회에서 인공지능 서비스의 개인정보 처리 기준 개정안을 논의하고 있다.',
    );
    assert.equal(findMatchingIncident(repo, unrelated), null);

    const cveFirst = makeArticle(
      'https://knvd.krcert.or.kr/notice/1',
      'Apache HTTP Server CVE-2026-44555 원격코드실행 긴급 보안 업데이트',
      'CVE-2026-44555 취약점에 대한 긴급 보안 패치가 공개됐다.',
    );
    const cveFirstId = repo.insertArticle(cveFirst, 'summarized');
    const cveIncidentId = repo.createIncident(
      { ...sampleAnalysis, category: '취약점/제로데이', cves: ['CVE-2026-44555'] },
      cveFirst,
      cveFirstId,
      'sent',
    );

    const cveSecond = makeArticle(
      'https://therecord.media/apache-zero-day',
      'Active exploitation observed against Apache web servers',
      'Security researchers confirmed active attacks leveraging CVE-2026-44555.',
    );
    const matchedCve = findMatchingIncident(repo, cveSecond);
    assert.ok(matchedCve);
    assert.equal(matchedCve.incident.id, cveIncidentId);
    assert.equal(matchedCve.matchedBy, 'cve');
  } finally {
    repo.close();
  }
});
