import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canonicalizeUrl,
  extractCves,
  normalizeTitle,
  passesKeywordPreFilter,
} from '../src/domain/keywords.js';
import { assertSafeExternalUrl } from '../src/infrastructure/http/safe-fetch.js';

test('canonicalizeUrl removes tracking query parameters, hash, and trailing slash', () => {
  const actual = canonicalizeUrl(
    'https://www.boannews.com/news/articleView.html/?b=2&utm_source=rss&idxno=148110&fbclid=xyz#top',
  );
  assert.equal(actual, 'https://www.boannews.com/news/articleView.html?b=2&idxno=148110');

  assert.equal(
    canonicalizeUrl('http://m.boannews.com/news/articleView.html?idxno=148110&kind=1&mc_cid=abc'),
    'https://www.boannews.com/news/articleView.html?idxno=148110',
  );
  assert.equal(
    canonicalizeUrl('https://news.naver.com/main/read.naver?mode=LSD&sid1=105&oid=009&aid=0005780039'),
    'https://n.news.naver.com/mnews/article/009/0005780039',
  );
  assert.notEqual(
    canonicalizeUrl('https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&nttId=10&menuNo=205020'),
    canonicalizeUrl('https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000134&nttId=10&menuNo=205020'),
  );
});

test('normalizeTitle strips press prefixes and publisher suffixes', () => {
  const actual = normalizeTitle('[단독] 동성제약, 고객 개인정보 유출 확인 - 보안뉴스');
  assert.equal(actual, '동성제약 고객 개인정보 유출 확인');
});

test('extractCves extracts deduplicated uppercase CVE identifiers', () => {
  const cves = extractCves('cve-2026-12345 and CVE-2026-0001 and CVE-2026-12345');
  assert.deepEqual(cves, ['CVE-2026-0001', 'CVE-2026-12345']);
});

test('passesKeywordPreFilter drops PR noise but passes real Korean security incidents', () => {
  assert.equal(
    passesKeywordPreFilter(
      'A보안기업, B사와 사이버보안 MOU 체결 및 웨비나 개최',
      '양사는 협력하기로 했다.',
      'KR',
      true,
    ),
    false,
  );
  assert.equal(
    passesKeywordPreFilter(
      '동성제약, 랜섬웨어 감염 조사 중 고객 개인정보 유출 확인',
      '사내 파일서버 접속 흔적이 발견됐다.',
      'KR',
      true,
    ),
    true,
  );
  assert.equal(
    passesKeywordPreFilter(
      'Critical zero-day RCE in Fortinet actively exploited',
      'CISA added CVE-2026-9999 to KEV catalog.',
      'GLOBAL',
      true,
    ),
    true,
  );
});

test('assertSafeExternalUrl blocks loopback, metadata IP, and non-HTTP protocols', () => {
  assert.throws(() => assertSafeExternalUrl('http://127.0.0.1:8080/health'));
  assert.throws(() => assertSafeExternalUrl('http://169.254.169.254/latest/meta-data/'));
  assert.throws(() => assertSafeExternalUrl('http://[::1]:8080/'));
  assert.throws(() => assertSafeExternalUrl('file:///etc/passwd'));
  assert.equal(
    assertSafeExternalUrl('https://www.boannews.com/rss/allArticle.xml').hostname,
    'www.boannews.com',
  );
});
