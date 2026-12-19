import assert from 'node:assert/strict';
import test from 'node:test';
import {
  markdownToTelegramHtml,
  splitMarkdownForTelegram,
} from '../src/infrastructure/telegram/telegram-markdown.js';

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
