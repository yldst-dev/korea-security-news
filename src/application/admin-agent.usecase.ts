import type {
  AgentProgressSink,
  MemoryFileKey,
  ResponsesInputItem,
  ResponsesToolDefinition,
} from '../domain/agent-types.js';
import type {
  DispatchState,
  IncidentCategory,
  IncidentRegion,
  SourceConfig,
  VerificationStatus,
} from '../domain/entities.js';
import { GatewayAuthError, GatewayTemporaryError } from '../domain/errors.js';
import type {
  AgentLlmClient,
  Logger,
  MemoryStore,
  NewsRepository,
  Notifier,
} from '../domain/ports.js';
import type { SyncNewsUseCase, SyncTickStats } from './sync-news.usecase.js';

const MAX_TOOL_ITERATIONS = 6;
const SESSION_HISTORY_LIMIT = 12;

const TOOL_LABELS: Record<string, string> = {
  crawl_now: '보안 뉴스 즉시 크롤링',
  search_incidents: '저장된 보안 사건 검색',
  get_recent_incidents: '최근 보안 사건 조회',
  get_incident_detail: '사건 원문 상세 조회',
  list_sources: '수집 출처 상태 확인',
  publish_incident_to_channel: '공개 채널에 사건 발행',
  read_memory: '장기 메모리 조회',
  update_user_profile: '개인화 프로필(USER.md) 갱신',
  update_memory: '운영 메모리(MEMORY.md) 기록',
};

const AGENT_TOOLS: readonly ResponsesToolDefinition[] = [
  {
    type: 'function',
    name: 'crawl_now',
    description:
      '보안 뉴스 출처를 지금 즉시 크롤링하고 중복 제거·분류·요약·발송 파이프라인을 실행합니다. sourceIds를 생략하면 전체 21개 출처를 즉시 수집합니다.',
    parameters: {
      type: 'object',
      properties: {
        sourceIds: {
          type: 'array',
          items: { type: 'string' },
          description: '특정 출처만 수집할 때 지정할 sourceId 목록 (생략 시 전체 출처)',
        },
      },
      additionalProperties: false,
    },
  },
  {
    type: 'function',
    name: 'search_incidents',
    description: 'SQLite FTS5에서 키워드, 기업명, CVE 번호로 저장된 보안 사건을 검색합니다.',
    parameters: {
      type: 'object',
      properties: {
        query: { type: 'string', description: '검색어 (예: 랜섬웨어, CVE-2026-, 카카오)' },
        limit: { type: 'integer', minimum: 1, maximum: 20 },
      },
      required: ['query'],
      additionalProperties: false,
    },
  },
  {
    type: 'function',
    name: 'get_recent_incidents',
    description: '최근 저장된 보안 사건 목록을 조회합니다. dispatchState로 보류 중인 다크웹 제보(held_unverified)나 저위험 건만 필터링할 수 있습니다.',
    parameters: {
      type: 'object',
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 20 },
        dispatchState: {
          type: 'string',
          enum: ['sent', 'held_unverified', 'low_severity', 'failed'],
        },
      },
      additionalProperties: false,
    },
  },
  {
    type: 'function',
    name: 'get_incident_detail',
    description: '특정 incidentId의 상세 정보와 연결된 원문 기사 본문 발췌, 출처 링크를 조회합니다.',
    parameters: {
      type: 'object',
      properties: {
        incidentId: { type: 'integer', minimum: 1 },
      },
      required: ['incidentId'],
      additionalProperties: false,
    },
  },
  {
    type: 'function',
    name: 'list_sources',
    description: '등록된 전체 수집 출처의 ID, 이름, 주기, 마지막 수집 시각, 연속 오류 횟수를 조회합니다.',
    parameters: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    type: 'function',
    name: 'publish_incident_to_channel',
    description:
      '보류(held_unverified) 또는 미발송(low_severity) 상태의 특정 보안 사건을 공개 Telegram 채널에 즉시 발행합니다. 관리자가 명시적으로 발행을 요청했을 때만 호출하세요.',
    parameters: {
      type: 'object',
      properties: {
        incidentId: { type: 'integer', minimum: 1 },
      },
      required: ['incidentId'],
      additionalProperties: false,
    },
  },
  {
    type: 'function',
    name: 'read_memory',
    description: '에이전트의 장기 메모리 파일(SOUL, USER, MEMORY)을 읽습니다.',
    parameters: {
      type: 'object',
      properties: {
        target: { type: 'string', enum: ['SOUL', 'USER', 'MEMORY'] },
      },
      required: ['target'],
      additionalProperties: false,
    },
  },
  {
    type: 'function',
    name: 'update_user_profile',
    description:
      '관리자의 개인화 선호(관심 기업, 기술 스택, 강조할 취약점, 브리핑 스타일 등)를 USER.md에 저장합니다. 여기 저장된 내용은 향후 5분 자동 뉴스 분류에도 반영됩니다.',
    parameters: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['append', 'replace'] },
        content: { type: 'string', description: '저장할 한국어 선호 사항 내용' },
      },
      required: ['mode', 'content'],
      additionalProperties: false,
    },
  },
  {
    type: 'function',
    name: 'update_memory',
    description:
      '지속적으로 추적할 보안 이슈, 출처 특이사항, 운영 메모를 MEMORY.md에 기록합니다.',
    parameters: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['append', 'replace'] },
        content: { type: 'string', description: '기록할 간결한 한국어 운영 메모' },
      },
      required: ['mode', 'content'],
      additionalProperties: false,
    },
  },
];

function formatCrawlStats(stats: SyncTickStats, scopeLabel: string): string {
  if (stats.skippedBusy) {
    return '이미 다른 크롤링 작업이 진행 중입니다. 잠시 후 다시 시도해 주세요.';
  }
  const lines = [
    `[즉시 크롤링 완료: ${scopeLabel}]`,
    `- 점검 출처: ${stats.sourcesPolled}개`,
    `- 수집 항목: ${stats.itemsFetched}건 (신규 대기열 ${stats.articlesQueued}건, 중복 제외 ${stats.duplicatesSkipped}건, 기간 경과 제외 ${stats.staleSkipped}건)`,
    `- LLM 분석: ${stats.articlesAnalyzed}건`,
    `- 공개 채널 발송: ${stats.messagesSent}건`,
    `- 미확인 다크웹 보류: ${stats.heldUnverified}건`,
  ];
  if (stats.authPaused) {
    lines.push('- 주의: codex-gateway OAuth 상태 오류로 분석이 일시 중단되었습니다.');
  }
  return lines.join('\n');
}

function formatHelpText(): string {
  return [
    '[관리자 보안 에이전트 명령어]',
    '/crawl - 전체 출처 지금 즉시 크롤링',
    '/crawl <sourceId> - 지정 출처만 즉시 크롤링',
    '/status - 게이트웨이, 대기열, 출처 오류 및 메모리 상태',
    '/recent [개수] - 최근 보안 사건 목록 (기본 5건)',
    '/held - 공개 보류 중인 다크웹 미확인 제보 목록',
    '/approve <사건ID> - 보류 사건을 공개 채널에 즉시 발행',
    '/sources - 등록된 전체 수집 출처 ID 목록',
    '/memory - 현재 개인화 프로필(USER.md) 및 메모리 확인',
    '/new - 대화 세션 초기화 (장기 메모리는 유지)',
    '',
    '자연어로도 지시할 수 있습니다:',
    '- "지금 네이버 뉴스랑 보안뉴스만 크롤링해서 유출 건 정리해줘"',
    '- "앞으로 Kubernetes, Spring, 국내 금융권 취약점을 더 중요하게 기억해줘"',
    '- "최근 랜섬웨어 사건 검색해서 3번 사건 상세히 브리핑해줘"',
  ].join('\n');
}

export class AdminAgentUseCase {
  private readonly repository: NewsRepository;
  private readonly syncNewsUseCase: SyncNewsUseCase;
  private readonly agentLlm: AgentLlmClient;
  private readonly memoryStore: MemoryStore;
  private readonly notifier: Notifier;
  private readonly sources: readonly SourceConfig[];
  private readonly logger: Logger;

  constructor(deps: {
    repository: NewsRepository;
    syncNewsUseCase: SyncNewsUseCase;
    agentLlm: AgentLlmClient;
    memoryStore: MemoryStore;
    notifier: Notifier;
    sources: readonly SourceConfig[];
    logger: Logger;
  }) {
    this.repository = deps.repository;
    this.syncNewsUseCase = deps.syncNewsUseCase;
    this.agentLlm = deps.agentLlm;
    this.memoryStore = deps.memoryStore;
    this.notifier = deps.notifier;
    this.sources = deps.sources;
    this.logger = deps.logger;
  }

  async handleMessage(
    sessionId: string,
    rawText: string,
    progress?: AgentProgressSink,
  ): Promise<string> {
    const text = rawText.trim();
    if (!text) {
      return '';
    }

    if (text.startsWith('/')) {
      return this.handleSlashCommand(sessionId, text, progress);
    }

    return this.handleAgentConversation(sessionId, text, progress);
  }

  private async handleSlashCommand(
    sessionId: string,
    text: string,
    progress?: AgentProgressSink,
  ): Promise<string> {
    const parts = text.split(/\s+/);
    const rawCmd = (parts[0] ?? '').toLowerCase();
    const cmd = rawCmd.includes('@') ? (rawCmd.split('@')[0] ?? rawCmd) : rawCmd;
    const args = parts.slice(1);

    if (cmd === '/start' || cmd === '/help') {
      return formatHelpText();
    }

    if (cmd === '/new' || cmd === '/reset') {
      this.repository.clearAgentSession(sessionId);
      return '대화 세션을 초기화했습니다. USER.md와 MEMORY.md의 장기 기억은 그대로 유지됩니다.';
    }

    if (cmd === '/memory') {
      const snap = this.memoryStore.getSnapshot();
      return `[USER.md]\n${snap.user}\n\n[MEMORY.md]\n${snap.memory}`;
    }

    if (cmd === '/sources') {
      const stateMap = new Map(
        this.repository.listSourceStates().map((s) => [s.sourceId, s]),
      );
      const lines = this.sources.map((s) => {
        const st = stateMap.get(s.id);
        const fail = st && st.failCount > 0 ? ` (오류 ${st.failCount}회)` : '';
        return `- ${s.id} | ${s.name} | ${s.pollEveryTicks * 5}분${fail}`;
      });
      return `[등록된 수집 출처 ${this.sources.length}개]\n${lines.join('\n')}`;
    }

    if (cmd === '/crawl' || cmd === '/now') {
      const onStatus = (statusText: string): void => {
        progress?.onStatus(statusText);
      };
      if (args.length > 0) {
        const validIds = new Set(this.sources.map((s) => s.id));
        const unknown = args.filter((id) => !validIds.has(id));
        if (unknown.length > 0) {
          return `알 수 없는 출처 ID입니다: ${unknown.join(', ')}\n/sources 명령으로 출처 ID를 확인해 주세요.`;
        }
        const stats = await this.syncNewsUseCase.executeNow(args, onStatus);
        return formatCrawlStats(stats, args.join(', '));
      }
      const stats = await this.syncNewsUseCase.executeNow(undefined, onStatus);
      return formatCrawlStats(stats, '전체 출처');
    }

    if (cmd === '/status') {
      progress?.onStatus('게이트웨이와 수집 출처 상태를 확인하고 있습니다...');
      const health = await this.agentLlm.healthCheck();
      const states = this.repository.listSourceStates();
      const failing = states.filter((s) => s.failCount > 0);
      const pendingCount = this.repository.getPendingCount();
      const sentLastHour = this.repository.countSentLastHour();
      const heldCount = this.repository.listRecentIncidents(30, 'held_unverified').length;
      const snap = this.memoryStore.getSnapshot();

      const lines = [
        '[시스템 상태]',
        `- codex-gateway: ${health.ok ? '정상' : '연결 실패'} / OAuth: ${health.oauth ? '정상' : '재로그인 필요'}`,
        `- 크롤러 상태: ${this.syncNewsUseCase.isBusy() ? '수집 진행 중' : '대기 중'}`,
        `- 분석 대기 기사: ${pendingCount}건 / 최근 1시간 발송: ${sentLastHour}건`,
        `- 미확인 다크웹 보류: ${heldCount}건`,
        `- 오류 발생 출처: ${failing.length}개${failing.length > 0 ? ` (${failing.map((f) => `${f.sourceId}:${f.failCount}회${f.lastError ? `/${f.lastError.slice(0, 40)}` : ''}`).join(', ')})` : ''}`,
        `- 메모리 크기: USER.md ${snap.user.length}자 / MEMORY.md ${snap.memory.length}자`,
      ];
      return lines.join('\n');
    }

    if (cmd === '/recent') {
      const limit = args[0] ? Math.max(1, Math.min(Number(args[0]) || 5, 15)) : 5;
      const list = this.repository.listRecentIncidents(limit);
      if (list.length === 0) {
        return '아직 저장된 보안 사건이 없습니다. /crawl 명령으로 즉시 수집해 보세요.';
      }
      const lines = list.map(
        (i) =>
          `#${i.id} [${i.region} · ${i.category} · 심각도 ${i.severity} · ${i.dispatchState}] ${i.headline}`,
      );
      return `[최근 보안 사건 ${list.length}건]\n${lines.join('\n')}`;
    }

    if (cmd === '/held') {
      const held = this.repository.listRecentIncidents(10, 'held_unverified');
      if (held.length === 0) {
        return '보류 중인 미확인 다크웹 제보가 없습니다.';
      }
      const lines = held.map(
        (i) => `#${i.id} [심각도 ${i.severity}] ${i.headline}\n  - ${i.summaryLines[0]}`,
      );
      return `[보류 중인 미확인 제보 ${held.length}건]\n${lines.join('\n')}\n\n공개 발행하려면 /approve <사건ID> 를 입력하세요.`;
    }

    if (cmd === '/approve') {
      const id = Number(args[0]);
      if (!Number.isInteger(id) || id <= 0) {
        return '사용법: /approve <사건ID>';
      }
      const result = await this.publishStoredIncident(id);
      return result.message;
    }

    return `지원하지 않는 명령어입니다: ${cmd}\n/help 로 사용 가능한 명령어를 확인해 주세요.`;
  }

  private async handleAgentConversation(
    sessionId: string,
    userText: string,
    progress?: AgentProgressSink,
  ): Promise<string> {
    const snapshot = this.memoryStore.getSnapshot();
    const kstNow = new Date(Date.now() + 9 * 3600 * 1000).toISOString().replace('T', ' ').slice(0, 19);
    const sourceIds = this.sources.map((s) => s.id).join(', ');

    const instructions = [
      snapshot.soul,
      '',
      '=== 관리자 개인화 프로필 (USER.md) ===',
      snapshot.user,
      '',
      '=== 장기 운영 메모리 (MEMORY.md) ===',
      snapshot.memory,
      '',
      '=== 에이전트 동작 규칙 ===',
      `- 현재 시각(KST): ${kstNow}`,
      `- 사용 가능한 sourceId 목록: ${sourceIds}`,
      '- 실시간 크롤링, 사건 검색, 원문 상세 확인, 출처 상태 확인이 필요하면 반드시 제공된 도구를 호출하고 결과를 바탕으로 사실만 답하세요.',
      '- 관리자가 앞으로의 관심 주제, 추적할 기업·기술 스택, 알림 선호를 말하면 update_user_profile 도구로 USER.md에 저장하고 저장 사실을 알려주세요.',
      '- 계속 추적할 사건이나 운영 메모가 생기면 update_memory 도구로 MEMORY.md에 기록하세요.',
      '- publish_incident_to_channel 도구는 관리자가 공개 채널 발행을 명시적으로 요청했을 때만 호출하세요.',
      '- 응답은 Telegram 모바일에서 읽기 쉽게 군더더기 없는 자연스러운 한국어 존댓말로 작성하세요.',
    ].join('\n');

    const history = this.repository.getRecentAgentMessages(sessionId, SESSION_HISTORY_LIMIT);
    const input: ResponsesInputItem[] = [
      ...history.map((m) => ({ role: m.role, content: m.content })),
      { role: 'user', content: userText },
    ];

    const completedSteps: string[] = [];
    const emitTrace = (activeLine?: string): void => {
      const lines = ['[진행 상황]'];
      for (const done of completedSteps) {
        lines.push(`- [완료] ${done}`);
      }
      if (activeLine) {
        lines.push(`- [진행 중] ${activeLine}`);
      }
      progress?.onStatus(lines.join('\n'));
    };

    emitTrace('요청을 분석하고 있습니다...');

    try {
      let finalText = '';

      for (let step = 0; step < MAX_TOOL_ITERATIONS; step += 1) {
        const turn = await this.agentLlm.runAgentTurn({
          instructions,
          input,
          tools: AGENT_TOOLS,
          onTextDelta: (accumulated) => {
            progress?.onTextDelta(accumulated);
          },
        });

        if (turn.toolCalls.length === 0) {
          finalText = turn.text;
          break;
        }

        for (const call of turn.toolCalls) {
          const label = TOOL_LABELS[call.name] ?? call.name;
          emitTrace(`${label}...`);

          input.push({
            type: 'function_call',
            call_id: call.callId,
            name: call.name,
            arguments: call.argumentsJson,
          });

          const toolOutput = await this.executeTool(call.name, call.argumentsJson, (subStatus) => {
            emitTrace(`${label} · ${subStatus}`);
          });

          completedSteps.push(label);
          emitTrace('결과를 정리하고 있습니다...');

          input.push({
            type: 'function_call_output',
            call_id: call.callId,
            output: JSON.stringify(toolOutput).slice(0, 8000),
          });
        }
      }

      const reply =
        finalText.trim() || '도구 실행을 완료했지만 요약 응답을 생성하지 못했습니다. 다시 요청해 주세요.';

      this.repository.appendAgentMessage(sessionId, 'user', userText);
      this.repository.appendAgentMessage(sessionId, 'assistant', reply);
      return reply;
    } catch (err) {
      if (err instanceof GatewayAuthError) {
        return `codex-gateway 인증 또는 OAuth 오류(HTTP ${err.statusCode})가 발생했습니다. 원격 VM에서 로그인 상태를 확인해 주세요.`;
      }
      if (err instanceof GatewayTemporaryError) {
        return `codex-gateway 일시 오류가 발생했습니다: ${err.message}`;
      }
      this.logger.error('Admin agent conversation failed', {
        error: err instanceof Error ? err.message : String(err),
      });
      return `요청 처리 중 오류가 발생했습니다: ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  private async executeTool(
    name: string,
    rawArgsJson: string,
    onSubProgress?: (statusText: string) => void,
  ): Promise<unknown> {
    let args: Record<string, unknown> = {};
    try {
      const parsed = JSON.parse(rawArgsJson || '{}') as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        args = parsed as Record<string, unknown>;
      }
    } catch {
      return { error: 'Invalid JSON tool arguments' };
    }

    this.logger.info('Executing admin agent tool', { tool: name });

    if (name === 'crawl_now') {
      const requested = Array.isArray(args.sourceIds)
        ? args.sourceIds.filter((v): v is string => typeof v === 'string')
        : undefined;
      const validSet = new Set(this.sources.map((s) => s.id));
      const invalid = (requested ?? []).filter((id) => !validSet.has(id));
      if (invalid.length > 0) {
        return { error: `Unknown sourceIds: ${invalid.join(', ')}` };
      }
      const stats = await this.syncNewsUseCase.executeNow(requested, onSubProgress);
      const recent = this.repository.listRecentIncidents(10).map((i) => ({
        id: i.id,
        headline: i.headline,
        summaryLines: i.summaryLines,
        severity: i.severity,
        region: i.region,
        category: i.category,
        verification: i.verification,
        primaryCve: i.primaryCve,
        dispatchState: i.dispatchState,
        firstSeenAt: i.firstSeenAt,
        sourceUrls: i.sourceUrls.slice(0, 3),
      }));
      return { stats, latestIncidents: recent };
    }

    if (name === 'search_incidents') {
      const query = typeof args.query === 'string' ? args.query.trim() : '';
      if (!query) {
        return { error: 'query is required' };
      }
      const limit = typeof args.limit === 'number' ? args.limit : 8;
      const hits = this.repository.searchIncidents(query, limit);
      return {
        count: hits.length,
        incidents: hits.map((i) => ({
          id: i.id,
          headline: i.headline,
          summaryLines: i.summaryLines,
          region: i.region,
          category: i.category,
          severity: i.severity,
          verification: i.verification,
          primaryCve: i.primaryCve,
          dispatchState: i.dispatchState,
          firstSeenAt: i.firstSeenAt,
          sourceUrls: i.sourceUrls.slice(0, 3),
        })),
      };
    }

    if (name === 'get_recent_incidents') {
      const limit = typeof args.limit === 'number' ? args.limit : 8;
      const state =
        typeof args.dispatchState === 'string'
          ? (args.dispatchState as DispatchState)
          : undefined;
      const list = this.repository.listRecentIncidents(limit, state);
      return {
        count: list.length,
        incidents: list.map((i) => ({
          id: i.id,
          headline: i.headline,
          summaryLines: i.summaryLines,
          region: i.region,
          category: i.category,
          severity: i.severity,
          verification: i.verification,
          primaryCve: i.primaryCve,
          dispatchState: i.dispatchState,
          firstSeenAt: i.firstSeenAt,
        })),
      };
    }

    if (name === 'get_incident_detail') {
      const id = typeof args.incidentId === 'number' ? args.incidentId : 0;
      const detail = this.repository.getIncidentDetail(id);
      if (!detail) {
        return { error: `Incident #${id} not found` };
      }
      return detail;
    }

    if (name === 'list_sources') {
      const stateMap = new Map(
        this.repository.listSourceStates().map((s) => [s.sourceId, s]),
      );
      return {
        total: this.sources.length,
        sources: this.sources.map((s) => {
          const st = stateMap.get(s.id);
          return {
            id: s.id,
            name: s.name,
            region: s.region,
            tier: s.tier,
            pollEveryMinutes: s.pollEveryTicks * 5,
            lastPolledAt: st?.lastPolledAt ?? null,
            failCount: st?.failCount ?? 0,
            cooldownUntil: st?.cooldownUntil ?? null,
            lastError: st?.lastError ?? null,
          };
        }),
      };
    }

    if (name === 'publish_incident_to_channel') {
      const id = typeof args.incidentId === 'number' ? args.incidentId : 0;
      return this.publishStoredIncident(id);
    }

    if (name === 'read_memory') {
      const target = args.target as MemoryFileKey;
      if (target !== 'SOUL' && target !== 'USER' && target !== 'MEMORY') {
        return { error: 'Invalid memory target' };
      }
      return { target, content: this.memoryStore.read(target) };
    }

    if (name === 'update_user_profile') {
      const mode = args.mode === 'replace' ? 'replace' : 'append';
      const content = typeof args.content === 'string' ? args.content : '';
      const updated = this.memoryStore.update('USER', mode, content);
      return { target: 'USER.md', length: updated.length, content: updated };
    }

    if (name === 'update_memory') {
      const mode = args.mode === 'replace' ? 'replace' : 'append';
      const content = typeof args.content === 'string' ? args.content : '';
      const updated = this.memoryStore.update('MEMORY', mode, content);
      return { target: 'MEMORY.md', length: updated.length, content: updated };
    }

    return { error: `Unknown tool: ${name}` };
  }

  private async publishStoredIncident(
    incidentId: number,
  ): Promise<{ ok: boolean; message: string; messageId?: number }> {
    const detail = this.repository.getIncidentDetail(incidentId);
    if (!detail) {
      return { ok: false, message: `사건 #${incidentId} 을(를) 찾을 수 없습니다.` };
    }
    if (detail.dispatchState === 'sent' && detail.telegramMessageId !== null) {
      return {
        ok: false,
        message: `사건 #${incidentId} 은(는) 이미 공개 채널에 발행되었습니다 (message_id: ${detail.telegramMessageId}).`,
      };
    }

    const firstArticle = detail.articles[0];
    const res = await this.notifier.publishIncident({
      incidentId: detail.id,
      headline: detail.headline,
      summaryLines: detail.summaryLines,
      region: detail.region as IncidentRegion,
      category: detail.category as IncidentCategory,
      severity: detail.severity,
      verification: detail.verification as VerificationStatus,
      cves: detail.cves,
      tags: [detail.category.replace('/', '_')],
      sourceName: firstArticle?.sourceName ?? '관리자 승인',
      sourceUrl: firstArticle?.canonicalUrl ?? 'https://www.boho.or.kr',
      publishedAt: firstArticle?.publishedAt ?? detail.firstSeenAt,
      replyToMessageId: null,
      isUpdate: false,
    });

    this.repository.recordDelivery(detail.id, res.messageId, false, 'sent', null);
    this.repository.updateIncidentAfterDispatch(detail.id, 'sent', res.messageId);

    return {
      ok: true,
      messageId: res.messageId,
      message: `사건 #${detail.id} ("${detail.headline}")을(를) 공개 Telegram 채널에 발행했습니다.`,
    };
  }
}
