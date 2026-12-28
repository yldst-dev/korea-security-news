import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { AdminAgentUseCase } from '../src/application/admin-agent.usecase.js';
import { SyncNewsUseCase } from '../src/application/sync-news.usecase.js';
import type { ExtractedArticle, SourceConfig } from '../src/domain/entities.js';
import { GatewayAuthError } from '../src/domain/errors.js';
import {
  CodexGatewayAnalyzer,
  extractCodexQuotaSnapshot,
  parseCodexSseStream,
} from '../src/infrastructure/llm/codex-gateway.analyzer.js';
import { FileMemoryStore } from '../src/infrastructure/memory/file-memory.store.js';
import { SqliteNewsRepository } from '../src/infrastructure/persistence/sqlite-news.repository.js';

function makeStream(chunks: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  });
}

const sampleArticle: ExtractedArticle = {
  sourceId: 'ransomware-kr-json',
  sourceName: 'Ransomware.live KR',
  sourceTier: 'darkweb',
  sourceRegion: 'KR',
  canonicalUrl: 'https://www.ransomware.live/id/test-kr',
  title: '[다크웹 주장] LockBit 랜섬웨어, 한국 샘플기업 공격 주장',
  normalizedTitle: 'lockbit 랜섬웨어 한국 샘플기업 공격 주장',
  body: '다크웹 유출 사이트에 한국 제조기업 데이터 탈취 주장이 올라왔다.',
  contentHash: 'abc123',
  publishedAt: new Date().toISOString(),
  extractedCves: [],
  tokens: ['lockbit', '랜섬웨어', '한국', '샘플기업'],
};

test('parseCodexSseStream concatenates split delta events', async () => {
  const stream = makeStream([
    'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"{\\"ok\\":"}\n\n',
    'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"true}"}\n\n',
    'event: response.completed\ndata: {"type":"response.completed"}\n\n',
  ]);
  const text = await parseCodexSseStream(stream);
  assert.equal(text, '{"ok":true}');
});

test('CodexGatewayAnalyzer adheres to codex2api protocol and enforces darkweb unverified status', async () => {
  let capturedRequestBody: Record<string, unknown> | null = null;
  let capturedAuthHeader: string | null = null;

  const fakeFetch: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    const headers = init?.headers as Record<string, string> | undefined;

    if (url.endsWith('/health')) {
      return new Response(JSON.stringify({ status: 'ok', oauth: true }), { status: 200 });
    }

    if (url.endsWith('/v1/models')) {
      assert.equal(headers?.Authorization, 'Bearer cg_test_key');
      return new Response(
        JSON.stringify({
          data: [
            { id: 'gpt-4o-mini-transcribe' },
            { id: 'gpt-live-1.1-codex' },
            { id: 'gpt-5.3-codex' },
          ],
        }),
        { status: 200 },
      );
    }

    if (url.endsWith('/v1/responses')) {
      capturedAuthHeader = headers?.Authorization ?? null;
      capturedRequestBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      const jsonAnswer = JSON.stringify({
        isSecurityIncident: true,
        region: 'KR',
        category: '랜섬웨어',
        severity: 8,
        verification: 'official',
        headline: 'LockBit, 한국 제조기업 공격 주장 게시',
        summaryLines: [
          'LockBit 랜섬웨어 조직이 한국 제조기업 공격을 주장했습니다.',
          '실제 유출 규모와 피해 사실은 아직 공식 확인되지 않았습니다.',
          '공식 발표 전까지 미확인 주장 단계로 모니터링이 필요합니다.',
        ],
        cves: [],
        tags: ['랜섬웨어', '다크웹'],
      });
      const sseBody = `data: ${JSON.stringify({
        type: 'response.output_text.delta',
        delta: jsonAnswer,
      })}\n\ndata: {"type":"response.completed"}\n\n`;
      return new Response(makeStream([sseBody]), {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      });
    }

    throw new Error(`Unexpected URL: ${url}`);
  };

  const analyzer = new CodexGatewayAnalyzer({
    baseUrl: 'http://127.0.0.1:8080',
    apiKey: 'cg_test_key',
    preferredModel: null,
    fetchFn: fakeFetch,
  });

  const health = await analyzer.healthCheck();
  assert.deepEqual(health, { ok: true, oauth: true });

  const result = await analyzer.analyze(sampleArticle);
  assert.equal(capturedAuthHeader, 'Bearer cg_test_key');
  assert.ok(capturedRequestBody);
  const bodyObj = capturedRequestBody as Record<string, unknown>;
  assert.equal(bodyObj['model'], 'gpt-5.3-codex');
  assert.equal(bodyObj['store'], false);
  assert.equal(bodyObj['stream'], true);
  assert.equal(Array.isArray(bodyObj['input']), true);
  assert.equal(typeof bodyObj['instructions'], 'string');
  assert.equal('service_tier' in bodyObj, false);
  assert.equal(result.verification, 'unverified');
  assert.equal(result.summaryLines.length, 1);
  assert.equal(result.duplicateOfIncidentId, null);
});

test('CodexGatewayAnalyzer throws GatewayAuthError on HTTP 503 OAuth failure', async () => {
  const fakeFetch: typeof fetch = async (input) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (url.endsWith('/v1/models')) {
      return new Response(JSON.stringify({ data: [{ id: 'gpt-5.3-codex' }] }), { status: 200 });
    }
    return new Response('OAuth session is no longer valid', { status: 503 });
  };

  const analyzer = new CodexGatewayAnalyzer({
    baseUrl: 'http://127.0.0.1:8080',
    apiKey: 'cg_test_key',
    preferredModel: null,
    fetchFn: fakeFetch,
  });

  await assert.rejects(() => analyzer.analyze(sampleArticle), GatewayAuthError);
});

test('CodexGatewayAnalyzer uses explicit CODEX_MODEL and CODEX_REASONING_EFFORT directly', async () => {
  let modelsCalled = false;
  let capturedBody: Record<string, unknown> | null = null;

  const fakeFetch: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (url.endsWith('/v1/models')) {
      modelsCalled = true;
      return new Response(JSON.stringify({ data: [] }), { status: 200 });
    }
    capturedBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
    const jsonAnswer = JSON.stringify({
      isSecurityIncident: true,
      region: 'KR',
      category: '유출/침해',
      severity: 7,
      verification: 'press',
      headline: '국내 기업 침해사고 확인',
      summaryLines: ['1번 요약입니다.', '2번 요약입니다.', '3번 요약입니다.'],
      cves: [],
      tags: ['유출'],
    });
    const sseBody = `data: ${JSON.stringify({
      type: 'response.output_text.delta',
      delta: jsonAnswer,
    })}\n\ndata: {"type":"response.completed"}\n\n`;
    return new Response(makeStream([sseBody]), { status: 200 });
  };

  const analyzer = new CodexGatewayAnalyzer({
    baseUrl: 'http://192.168.0.10:8080',
    apiKey: 'cg_vm_key',
    preferredModel: 'gpt-5.4-codex',
    reasoningEffort: 'medium',
    requestTimeoutMs: 60000,
    fetchFn: fakeFetch,
  });

  await analyzer.analyze(sampleArticle);
  assert.equal(modelsCalled, false);
  assert.ok(capturedBody);
  const bodyObj = capturedBody as Record<string, unknown>;
  assert.equal(bodyObj['model'], 'gpt-5.4-codex');
  assert.deepEqual(bodyObj['reasoning'], { effort: 'medium' });
});

test('CodexGatewayAnalyzer includes compact recent SQLite incidents and returns duplicateOfIncidentId', async () => {
  let sentPrompt = '';

  const fakeFetch: typeof fetch = async (_input, init) => {
    const body = JSON.parse(String(init?.body)) as { input?: Array<{ content?: string }> };
    sentPrompt = body.input?.[0]?.content ?? '';
    const jsonAnswer = JSON.stringify({
      isSecurityIncident: true,
      duplicateOfIncidentId: 12,
      region: 'GLOBAL_HIGH_IMPACT',
      category: '유출/침해',
      severity: 8,
      verification: 'press',
      headline: '딜로이트 침해사고로 직원 약 39만 명 급여정보 유출',
      summary: '딜로이트 미국 법인 급여정보 침해 관련 중복 보도입니다.',
      cves: [],
      tags: ['딜로이트'],
    });
    const sseBody = `data: ${JSON.stringify({
      type: 'response.output_text.delta',
      delta: jsonAnswer,
    })}\n\ndata: {"type":"response.completed"}\n\n`;
    return new Response(makeStream([sseBody]), { status: 200 });
  };

  const analyzer = new CodexGatewayAnalyzer({
    baseUrl: 'http://192.168.0.10:8080',
    apiKey: 'cg_vm_key',
    preferredModel: 'gpt-5.4-codex',
    fetchFn: fakeFetch,
  });

  const result = await analyzer.analyze(sampleArticle, {
    recentIncidents: [
      {
        id: 12,
        headline: '딜로이트 미국 법인 급여자료 침해, 38만여 명 영향',
        primaryCve: null,
        firstSeenAt: new Date().toISOString(),
      },
    ],
  });

  assert.match(sentPrompt, /#12 \| 딜로이트 미국 법인 급여자료 침해/);
  assert.equal(result.duplicateOfIncidentId, 12);
  assert.equal(result.summaryLines[0], '딜로이트 미국 법인 급여정보 침해 관련 중복 보도입니다.');
});

test('CodexGatewayAnalyzer records token usage & x-codex quota headers and /usage reports them', async () => {
  const tempDir = mkdtempSync(join(tmpdir(), 'ksn-usage-'));
  const repo = new SqliteNewsRepository(':memory:');
  const memoryStore = new FileMemoryStore(tempDir);
  let probeCalls = 0;

  const fakeFetch: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (url.endsWith('/health')) {
      return new Response(JSON.stringify({ status: 'ok', oauth: true }), { status: 200 });
    }
    if (url.endsWith('/v1/responses')) {
      const reqBody = JSON.parse(String(init?.body)) as { input?: Array<{ content?: string }> };
      const isPing = reqBody.input?.[0]?.content === 'ping';
      if (isPing) {
        probeCalls += 1;
      }
      const completedEvent = {
        type: 'response.completed',
        response: {
          output: [
            {
              content: [
                {
                  type: 'output_text',
                  text: isPing
                    ? 'OK'
                    : JSON.stringify({
                        isSecurityIncident: true,
                        region: 'KR',
                        category: '랜섬웨어',
                        severity: 8,
                        verification: 'unverified',
                        headline: 'LockBit 한국 기업 공격 주장',
                        summary: 'LockBit 조직이 한국 기업 공격을 주장했습니다.',
                        cves: [],
                        tags: ['랜섬웨어'],
                      }),
                },
              ],
            },
          ],
          usage: {
            input_tokens: isPing ? 20 : 1200,
            output_tokens: isPing ? 5 : 180,
            total_tokens: isPing ? 25 : 1380,
            input_tokens_details: { cached_tokens: isPing ? 0 : 400 },
            output_tokens_details: { reasoning_tokens: isPing ? 0 : 60 },
          },
        },
      };
      const sseBody = `data: ${JSON.stringify(completedEvent)}\n\n`;
      return new Response(makeStream([sseBody]), {
        status: 200,
        headers: {
          'Content-Type': 'text/event-stream',
          'x-codex-plan-type': 'plus',
          'x-codex-primary-used-percent': isPing ? '18' : '15',
          'x-codex-primary-window-minutes': '300',
          'x-codex-primary-reset-after-seconds': '7200',
          'x-codex-secondary-used-percent': '42',
          'x-codex-secondary-window-minutes': '10080',
          'x-codex-secondary-reset-after-seconds': '172800',
        },
      });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const analyzer = new CodexGatewayAnalyzer({
    baseUrl: 'http://192.168.0.10:8080',
    apiKey: 'cg_vm_key',
    preferredModel: 'gpt-5.4-codex',
    fetchFn: fakeFetch,
    onUsage: (entry) => repo.recordGatewayUsage(entry),
    onQuotaSnapshot: (snapshot) => repo.saveGatewayQuotaSnapshot(snapshot),
  });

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

  const syncUseCase = new SyncNewsUseCase({
    repository: repo,
    fetchers: [],
    bodyExtractor: { extract: async (i) => ({ canonicalUrl: i.url, title: i.title, body: i.snippet }) },
    llmAnalyzer: analyzer,
    notifier: { publishIncident: async () => ({ messageId: 1 }), sendOperationalAlert: async () => {} },
    logger: { info: () => {}, warn: () => {}, error: () => {} },
    options: { sources: [sampleSource] },
  });

  const adminAgent = new AdminAgentUseCase({
    repository: repo,
    syncNewsUseCase: syncUseCase,
    agentLlm: analyzer,
    memoryStore,
    notifier: { publishIncident: async () => ({ messageId: 1 }), sendOperationalAlert: async () => {} },
    sources: [sampleSource],
    logger: { info: () => {}, warn: () => {}, error: () => {} },
  });

  try {
    const snapCheck = extractCodexQuotaSnapshot(
      new Headers({
        'x-codex-plan-type': 'pro',
        'x-codex-primary-used-percent': '25',
        'x-codex-primary-window-minutes': '300',
      }),
      'gpt-5.4-codex',
    );
    assert.equal(snapCheck?.planType, 'pro');
    assert.equal(snapCheck?.primary?.usedPercent, 25);

    await analyzer.analyze(sampleArticle);

    const report = await adminAgent.handleMessage('admin:1', '/usage');
    assert.match(report, /플랜 plus/);
    assert.match(report, /단기 창\(5시간\): 사용 15% \(잔여 85%\)/);
    assert.match(report, /주간 창\(7일\): 사용 42% \(잔여 58%\)/);
    assert.match(report, /1,380 tok/);
    assert.match(report, /기사 분석 1회/);

    const liveReport = await adminAgent.handleMessage('admin:1', '/usage live');
    assert.equal(probeCalls, 1);
    assert.match(liveReport, /사용 18% \(잔여 82%\)/);
    assert.match(liveReport, /1,405 tok/);
  } finally {
    repo.close();
    rmSync(tempDir, { recursive: true, force: true });
  }
});
