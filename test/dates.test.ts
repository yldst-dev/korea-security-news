import assert from 'node:assert/strict';
import test from 'node:test';
import {
  extractDateFromText,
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
