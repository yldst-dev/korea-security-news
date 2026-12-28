import assert from 'node:assert/strict';
import test from 'node:test';
import {
  extractDateFromText,
  extractDateFromUrl,
  isWithinFreshnessWindow,
  parseKoreanOrIsoDate,
} from '../src/domain/dates.js';

test('parseKoreanOrIsoDate parses Naver KST datetime, ZDNet AM/PM, and date-only KST strings', () => {
  const nowMs = Date.parse('2026-12-19T01:50:00.000Z');

  assert.equal(
    parseKoreanOrIsoDate('2026-12-19 08:29:10', nowMs),
    '2026-12-18T23:29:10.000Z',
  );

  assert.equal(
    parseKoreanOrIsoDate('2026.12.01 AM 11:01', nowMs),
    '2026-12-01T02:01:00.000Z',
  );

  assert.equal(
    parseKoreanOrIsoDate('2026.12.18 PM 03:30', nowMs),
    '2026-12-18T06:30:00.000Z',
  );

  assert.equal(
    parseKoreanOrIsoDate('2026-12-18', nowMs),
    '2026-12-18T14:59:59.000Z',
  );

  assert.equal(
    parseKoreanOrIsoDate('2026-12-19', nowMs),
    '2026-12-19T01:50:00.000Z',
  );
});

test('extractDateFromText extracts dates from Korean board rows and enforces 24h freshness', () => {
  const nowMs = Date.parse('2026-12-19T01:50:00.000Z');

  const bohoOld = extractDateFromText('공지 최근 침해사고 급증에 따른 기업 보안점검 권고 57,435 2026-12-14', nowMs);
  assert.ok(bohoOld);
  assert.equal(isWithinFreshnessWindow(bohoOld, 24, nowMs), false);

  const pipcYesterday = extractDateFromText('1378 「스마트 글래스 개인정보 보호 안내서」 공개 2026-12-18 2016', nowMs);
  assert.ok(pipcYesterday);
  assert.equal(isWithinFreshnessWindow(pipcYesterday, 24, nowMs), true);

  const zdnetOld = extractDateFromText('기사 제목 요약 2026.12.01 AM 11:01 홍길동 기자', nowMs);
  assert.ok(zdnetOld);
  assert.equal(isWithinFreshnessWindow(zdnetOld, 24, nowMs), false);
});

test('dates module supports Korean/relative/UTC/URL dates and fails closed on invalid or empty timestamps', () => {
  const nowMs = Date.parse('2026-12-29T02:00:00.000Z');

  assert.equal(
    parseKoreanOrIsoDate('2026년 12월 28일 오후 2:30', nowMs, 'KST'),
    '2026-12-28T05:30:00.000Z',
  );
  assert.equal(
    parseKoreanOrIsoDate('입력 : 2026-12-28 14:20', nowMs, 'KST'),
    '2026-12-28T05:20:00.000Z',
  );
  assert.equal(
    parseKoreanOrIsoDate('2026-12-28 14:20:00', nowMs, 'UTC'),
    '2026-12-28T14:20:00.000Z',
  );
  assert.equal(parseKoreanOrIsoDate('2시간 전', nowMs), '2026-12-29T00:00:00.000Z');
  assert.equal(parseKoreanOrIsoDate('3 days ago', nowMs), '2026-12-26T02:00:00.000Z');
  assert.equal(parseKoreanOrIsoDate('2026-02-30 12:00:00', nowMs), null);
  assert.equal(parseKoreanOrIsoDate('2026-13-01', nowMs), null);

  assert.equal(
    extractDateFromUrl('https://databreaches.net/2024/03/15/old-breach/', nowMs, 'UTC'),
    '2024-03-15T23:59:59.000Z',
  );
  assert.equal(extractDateFromUrl('https://example.com/articles/20251299/', nowMs, 'UTC'), null);

  assert.equal(isWithinFreshnessWindow('', 24, nowMs), false);
  assert.equal(isWithinFreshnessWindow(null, 24, nowMs), false);
  assert.equal(isWithinFreshnessWindow('not-a-date', 24, nowMs), false);
  assert.equal(isWithinFreshnessWindow('2027-02-01T00:00:00.000Z', 24, nowMs), false);
});
