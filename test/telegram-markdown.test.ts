import assert from 'node:assert/strict';
import test from 'node:test';
import {
  markdownToTelegramHtml,
  splitMarkdownForTelegram,
} from '../src/infrastructure/telegram/telegram-markdown.js';
import { formatTelegramMessage } from '../src/infrastructure/telegram/telegram.notifier.js';

test('markdownToTelegramHtml renders LLM bold, links, bullets, and inline code cleanly', () => {
  const input = [
    '**1. 상상인플러스저축은행 — 계좌 비밀번호 유출 가능성**',
    '- **고객은 계좌 비밀번호를 변경**하고 `CVE-2026-1234` 패치를 확인하세요.',
    '[보안뉴스 원문](https://www.boannews.com/news/articleView.html?idxno=148100)',
  ].join('\n');

  const html = markdownToTelegramHtml(input);
  assert.equal(
    html,
    [
      '<b>1. 상상인플러스저축은행 — 계좌 비밀번호 유출 가능성</b>',
      '• <b>고객은 계좌 비밀번호를 변경</b>하고 <code>CVE-2026-1234</code> 패치를 확인하세요.',
      '<a href="https://www.boannews.com/news/articleView.html?idxno=148100">보안뉴스 원문</a>',
    ].join('\n'),
  );
});

test('markdownToTelegramHtml safely handles unclosed mid-stream tokens, code blocks, and HTML escaping', () => {
  const midStream = '**아직 닫히지 않은 제목과 <script>alert(1)</script> 태그';
  const htmlMid = markdownToTelegramHtml(midStream);
  assert.equal(htmlMid.includes('<b>'), false);
  assert.equal(htmlMid.includes('<script>'), false);
  assert.match(htmlMid, /&lt;script&gt;/);

  const fenced = '### 확인 명령\n```bash\ncurl -s https://example.com?a=1&b=2\n```\n> 주의 문구';
  const htmlFenced = markdownToTelegramHtml(fenced);
  assert.match(htmlFenced, /<b>확인 명령<\/b>/);
  assert.match(
    htmlFenced,
    /<pre><code class="language-bash">curl -s https:\/\/example\.com\?a=1&amp;b=2<\/code><\/pre>/,
  );
  assert.match(htmlFenced, /<blockquote>주의 문구<\/blockquote>/);
});

test('markdownToTelegramHtml blocks unsafe non-HTTP links and splits long replies cleanly', () => {
  const unsafe = '[click](javascript:alert(1))';
  const html = markdownToTelegramHtml(unsafe);
  assert.equal(html.includes('<a '), false);

  const longText = Array.from({ length: 40 }, (_, i) => `문단 ${i + 1}: ${'가'.repeat(120)}`).join('\n\n');
  const chunks = splitMarkdownForTelegram(longText, 1000);
  assert.ok(chunks.length >= 5);
  assert.equal(chunks.every((c) => c.length <= 1000), true);
});

test('formatTelegramMessage renders concise emoji header, unnumbered 3-line paragraph, and compact source footer', () => {
  const formatted = formatTelegramMessage({
    incidentId: 1,
    headline: '딜로이트 미국 법인 급여자료 침해, 38만여 명 영향',
    summaryLines: [
      '1. 딜로이트 미국 법인의 내부 급여 기록에 외부인이 무단 접근한 사실이 확인됐습니다.',
      '2. 38만 9,450명이 영향을 받았으며 사회보장번호와 계좌정보 유출 가능성이 제기됐습니다.',
      '3. 회사는 접근을 차단하고 대상자에게 개별 통지했습니다.',
    ],
    region: 'GLOBAL_HIGH_IMPACT',
    category: '유출/침해',
    severity: 8,
    verification: 'press',
    cves: [],
    tags: ['딜로이트', '개인정보유출'],
    sourceName: '데일리시큐',
    sourceUrl: 'https://www.dailysecu.com/news/articleView.html?idxno=1',
    publishedAt: new Date().toISOString(),
    replyToMessageId: null,
    isUpdate: false,
  });

  assert.match(formatted, /^<b>\[🚨 해외 · 유출\] 딜로이트 미국 법인 급여자료 침해, 38만여 명 영향<\/b>/);
  assert.equal(formatted.includes('1. '), false);
  assert.equal(formatted.includes('2. '), false);
  assert.equal(formatted.includes('3. '), false);
  assert.match(formatted, /확인됐습니다\. 38만 9,450명이/);
  assert.equal(formatted.includes('출처:'), false);
  assert.match(
    formatted,
    /데일리시큐 · <a href="https:\/\/www\.dailysecu\.com\/news\/articleView\.html\?idxno=1">원문보기<\/a>$/,
  );

  const domesticNonUrgent = formatTelegramMessage({
    incidentId: 2,
    headline: '웹젠 운영관리 서버 해킹 의심',
    summaryLines: ['웹젠 서버 해킹 의심 보도가 나왔습니다.'],
    region: 'KR',
    category: '유출/침해',
    severity: 6,
    verification: 'press',
    cves: [],
    tags: ['웹젠'],
    sourceName: '보안뉴스',
    sourceUrl: 'https://www.boannews.com/news/articleView.html?idxno=2',
    publishedAt: new Date().toISOString(),
    replyToMessageId: null,
    isUpdate: false,
  });
  assert.match(domesticNonUrgent, /^<b>\[국내 · 유출\] 웹젠 운영관리 서버 해킹 의심<\/b>/);
});
