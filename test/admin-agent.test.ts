import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { AdminAgentUseCase } from '../src/application/admin-agent.usecase.js';
import { SyncNewsUseCase } from '../src/application/sync-news.usecase.js';
import type {
  AgentTurnResponse,
  ResponsesInputItem,
  ResponsesToolDefinition,
} from '../src/domain/agent-types.js';
import type {
  NotificationPayload,
  SecurityAnalysis,
  SourceConfig,
} from '../src/domain/entities.js';
import type {
  AgentLlmClient,
  BodyExtractor,
  LlmAnalyzer,
  Logger,
  Notifier,
  SourceFetcher,
} from '../src/domain/ports.js';
import { parseCodexSseResponse } from '../src/infrastructure/llm/codex-gateway.analyzer.js';
import { FileMemoryStore } from '../src/infrastructure/memory/file-memory.store.js';
import { SqliteNewsRepository } from '../src/infrastructure/persistence/sqlite-news.repository.js';
import { TelegramAdminPoller } from '../src/infrastructure/telegram/telegram-admin.poller.js';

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

test('parseCodexSseResponse extracts streamed Responses API function_call tool invocations', async () => {
  const stream = makeStream([
    'data: {"type":"response.output_item.added","output_index":0,"item":{"id":"fc_1","type":"function_call","call_id":"call_abc","name":"crawl_now","arguments":""}}\n\n',
    'data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{\\"sourceIds\\":["}\n\n',
    'data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"\\"boannews-rss\\"]}"}\n\n',
    'data: {"type":"response.completed","response":{"output":[]}}\n\n',
  ]);

  const parsed = await parseCodexSseResponse(stream);
  assert.equal(parsed.toolCalls.length, 1);
  assert.equal(parsed.toolCalls[0]?.callId, 'call_abc');
  assert.equal(parsed.toolCalls[0]?.name, 'crawl_now');
  assert.equal(parsed.toolCalls[0]?.argumentsJson, '{"sourceIds":["boannews-rss"]}');
});

test('AdminAgentUseCase supports /crawl, /approve, Hermes memory persistence, and multi-step tool loop', async () => {
  const tempDir = mkdtempSync(join(tmpdir(), 'ksn-mem-'));
  const repo = new SqliteNewsRepository(':memory:');
  const memoryStore = new FileMemoryStore(tempDir);
  const published: NotificationPayload[] = [];
  let lastPersonalizationSeen: string | undefined;

  const fetcher: SourceFetcher = {
    canHandle: () => true,
    fetch: async () => ({
      items: [
        {
          sourceId: 'boannews-rss',
          sourceName: '보안뉴스',
          sourceTier: 'darkweb',
          sourceRegion: 'KR',
          url: 'https://www.ransomware.live/id/demo-kr-corp',
          title: '[다크웹 주장] LockBit, 한국 테스트기업 침해 주장',
          snippet: '다크웹 유출 사이트에 한국 테스트기업 데이터가 올라왔다.',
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
    analyze: async (_article, personalization): Promise<SecurityAnalysis> => {
      lastPersonalizationSeen = personalization;
      return {
        isSecurityIncident: true,
        region: 'KR',
        category: '랜섬웨어',
        severity: 8,
        verification: 'unverified',
        headline: 'LockBit, 한국 테스트기업 데이터 유출 주장',
        summaryLines: [
          'LockBit 조직이 한국 테스트기업 침해를 주장했습니다.',
          '실제 피해 규모는 공식 확인되지 않았습니다.',
          '공식 발표 전까지 미확인 상태로 모니터링이 필요합니다.',
        ],
        cves: [],
        tags: ['랜섬웨어'],
      };
    },
  };

  const notifier: Notifier = {
    publishIncident: async (payload) => {
      published.push(payload);
      return { messageId: 500 + published.length };
    },
    sendOperationalAlert: async () => {},
  };

  const syncUseCase = new SyncNewsUseCase({
    repository: repo,
    fetchers: [fetcher],
    bodyExtractor: extractor,
    llmAnalyzer: analyzer,
    notifier,
    logger: silentLogger,
    memoryStore,
    options: { sources: [sampleSource] },
  });

  let turnCount = 0;
  const capturedInputs: Array<readonly ResponsesInputItem[]> = [];

  const fakeAgentLlm: AgentLlmClient = {
    healthCheck: async () => ({ ok: true, oauth: true }),
    runAgentTurn: async (params: {
      instructions: string;
      input: readonly ResponsesInputItem[];
      tools: readonly ResponsesToolDefinition[];
    }): Promise<AgentTurnResponse> => {
      turnCount += 1;
      capturedInputs.push([...params.input]);
      if (turnCount === 1) {
        return {
          text: '',
          toolCalls: [
            {
              callId: 'call_pref_1',
              name: 'update_user_profile',
              argumentsJson: JSON.stringify({
                mode: 'append',
                content: 'Kubernetes와 Spring 취약점을 최우선으로 추적한다.',
              }),
            },
            {
              callId: 'call_crawl_2',
              name: 'crawl_now',
              argumentsJson: JSON.stringify({ sourceIds: ['boannews-rss'] }),
            },
          ],
        };
      }
      return {
        text: 'USER.md에 Kubernetes와 Spring 관심사를 저장했고, 보안뉴스 즉시 크롤링을 완료했습니다.',
        toolCalls: [],
      };
    },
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
    const reply = await adminAgent.handleMessage(
      'admin:999',
      '앞으로 Kubernetes랑 Spring 취약점 중요하게 보고 지금 보안뉴스 크롤링해줘',
    );
    assert.match(reply, /USER\.md/);
    assert.equal(turnCount, 2);
    assert.match(memoryStore.read('USER'), /Kubernetes/);
    assert.match(lastPersonalizationSeen ?? '', /Kubernetes/);
    assert.equal(published.length, 0);

    const heldText = await adminAgent.handleMessage('admin:999', '/held');
    assert.match(heldText, /#1/);

    const approveText = await adminAgent.handleMessage('admin:999', '/approve 1');
    assert.match(approveText, /공개 Telegram 채널에 발행/);
    assert.equal(published.length, 1);

    assert.equal(repo.getRecentAgentMessages('admin:999', 10).length, 2);
    await adminAgent.handleMessage('admin:999', '/new');
    assert.equal(repo.getRecentAgentMessages('admin:999', 10).length, 0);
    assert.match(memoryStore.read('USER'), /Kubernetes/);
  } finally {
    repo.close();
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test('TelegramAdminPoller strictly ignores unauthorized chat IDs', async () => {
  const sentMessages: Array<Record<string, unknown>> = [];
  let handlerCalls = 0;

  const fakeAgent = {
    handleMessage: async () => {
      handlerCalls += 1;
      return 'ok';
    },
  } as unknown as AdminAgentUseCase;

  const fakeFetch: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (url.includes('sendMessage')) {
      sentMessages.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
    }
    return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
  };

  const poller = new TelegramAdminPoller({
    botToken: '123:secret',
    adminChatId: '777000111',
    adminAgent: fakeAgent,
    logger: silentLogger,
    fetchFn: fakeFetch,
  });

  await poller.processUpdate({
    update_id: 1,
    message: {
      message_id: 10,
      chat: { id: 999999999, type: 'private' },
      text: '/crawl',
    },
  });
  assert.equal(handlerCalls, 0);
  assert.equal(sentMessages.length, 0);

  await poller.processUpdate({
    update_id: 2,
    message: {
      message_id: 11,
      chat: { id: 777000111, type: 'private' },
      text: '/status',
    },
  });
  assert.equal(handlerCalls, 1);
  assert.equal(sentMessages.length, 1);
  assert.equal(sentMessages[0]?.chat_id, '777000111');
});
