import { z } from 'zod';
import type {
  AgentTurnResponse,
  ResponsesFunctionCall,
  ResponsesInputItem,
  ResponsesToolDefinition,
} from '../../domain/agent-types.js';
import type {
  AnalyzeArticleContext,
  CodexQuotaSnapshot,
  CodexRateLimitWindow,
  ExtractedArticle,
  GatewayUsageLogInput,
  GatewayUsageProbeResult,
  GatewayUsagePurpose,
  RecentIncidentDigest,
  SecurityAnalysis,
  TokenUsage,
} from '../../domain/entities.js';
import { GatewayAuthError, GatewayTemporaryError } from '../../domain/errors.js';
import type { AgentLlmClient, LlmAnalyzer } from '../../domain/ports.js';

const MODEL_CACHE_TTL_MS = 60 * 60 * 1000;
const REQUEST_TIMEOUT_MS = 45_000;

const SYSTEM_INSTRUCTIONS = [
  '당신은 한국 사이버보안 뉴스 및 침해사고 전문 편집자입니다.',
  '입력된 기사 제목과 본문을 분석해 반드시 JSON 객체 하나만 출력하세요. 마크다운 코드블록이나 설명 문장은 절대 포함하지 마세요.',
  '판별 기준:',
  '1) 해킹, 개인정보 유출, 랜섬웨어, 침해사고, 주요 보안 취약점(CVE/제로데이), APT, 악성코드, 공급망 공격, 보안 규제 및 과징금 처분만 isSecurityIncident=true로 분류하세요.',
  '2) 단순 제품 홍보, 행사, MOU, 채용, 주가 기사는 isSecurityIncident=false, region="DROP"으로 분류하세요.',
  '3) 장기 중복 및 뒷북 기사 판별(매우 중요): 입력에 함께 제공된 "기존 등록 사건 후보 목록"은 최근 사건뿐 아니라 과거 수개월~1년 전 유사 사건과 동일 CVE·기업 사건까지 검색해 추린 목록입니다. 언어(영문/한글)나 수치 표현(예: 38만여 명 vs 약 39만 명), 제목 표현만 다를 뿐 같은 침해사고·같은 기업 유출·같은 취약점 사건이 목록에 이미 있으면 duplicateOfIncidentId에 해당 번호(정수)를 반드시 지정하세요. 새 사건이면 null을 넣으세요.',
  '4) 뒷북/회고 기사 판별(isStaleRehash): 목록에 없더라도 이미 한참 전에 종결·보도된 과거 사건을 단순 회고·재조명·정리·번역 재보도하는 기사(기획/칼럼/총정리/단순 뒷북 기사)이며 새로운 공식 권고(KISA/벤더), 새로운 과징금·제재 처분, 신규 CISA KEV 등재·신규 실제 악용(PoC 포함), 신규 패치 배포, 신규 국내 피해 기업 확인 같은 운영상 새 변화가 전혀 없다면 isStaleRehash=true로 지정하세요. 반대로 과거 침해에 대해 오늘 내려진 개인정보보호위원회 과징금, 오늘 신규 추가된 CISA KEV, 기존 CVE로 오늘 새로 피해가 확인된 국내 기업 사고는 유효한 최신 뉴스이므로 isStaleRehash=false입니다.',
  '5) 후속 업데이트 구분(updateType): duplicateOfIncidentId가 null이 아니면 단순 재보도·요약은 updateType="none", 공식 권고 승격은 "official_advisory", 규제·과징금 처분은 "regulatory_action", 실제 악용·PoC·KEV 확인은 "exploitation_confirmed", 긴급 패치 배포는 "patch_released", 피해 규모 대폭 확대·추정에서 확정은 "impact_escalation"으로 지정하고, 새 사실이 있을 때만 newFactSummary에 한 문장으로 적으세요. duplicateOfIncidentId가 null이 아니고 updateType="none"이면 토큰 절약을 위해 summary는 한 문장으로 짧게 작성하세요.',
  '6) region 기준: 국내 사건은 "KR", 해외 사건 중 한국 기업·기관·이용자·북한 위협그룹(Lazarus/Kimsuky/Andariel 등)과 관련 있으면 "GLOBAL_KR_RELATED", 한국과 직접 관련은 없으나 파급력이 큰 대형 제로데이·대규모 유출·주요 인프라 공격은 "GLOBAL_HIGH_IMPACT", 그 외 영향이 작은 해외 단신은 "DROP"으로 지정하세요.',
  '7) verification 기준: 정부기관(KISA, PIPC, CISA, 벤더 공식 공지)은 "official", 언론 보도는 "press", 다크웹 유출 사이트 일방 주장은 "unverified"로 지정하세요.',
  '8) headline은 45자 이내의 자연스러운 한국어 핵심 제목으로 작성하고 과장이나 추측을 넣지 마세요.',
  '9) summary는 번호(1., 2., 3.)나 불릿 기호 없이 자연스럽게 이어지는 하나의 짧은 문단(모바일 기준 약 3줄 분량, 2~3문장)으로 작성하세요. 사건 핵심, 영향 범위, 확인된 대응을 자연스럽게 녹여 쓰되, 원문에 없는 내용이나 "기사에 제시되지 않았다" 같은 군더더기 문장은 절대 쓰지 마세요.',
  '출력 JSON 스키마:',
  '{"isSecurityIncident":boolean,"duplicateOfIncidentId":number|null,"isStaleRehash":boolean,"updateType":"none"|"official_advisory"|"regulatory_action"|"exploitation_confirmed"|"patch_released"|"impact_escalation","newFactSummary":string|null,"region":"KR"|"GLOBAL_KR_RELATED"|"GLOBAL_HIGH_IMPACT"|"DROP","category":"유출/침해"|"랜섬웨어"|"취약점/제로데이"|"APT/국가배후"|"악성코드/피싱"|"정책/제재","severity":1~10 정수,"verification":"official"|"press"|"unverified","headline":"string","summary":"string","cves":["CVE-..."],"tags":["태그1","태그2"]}',
].join('\n');

const securityAnalysisSchema = z
  .object({
    isSecurityIncident: z.boolean(),
    duplicateOfIncidentId: z.number().int().positive().nullable().optional().default(null),
    isStaleRehash: z.boolean().optional().default(false),
    updateType: z
      .enum([
        'none',
        'official_advisory',
        'regulatory_action',
        'exploitation_confirmed',
        'patch_released',
        'impact_escalation',
      ])
      .optional(),
    newFactSummary: z.string().max(240).nullable().optional().default(null),
    region: z.enum(['KR', 'GLOBAL_KR_RELATED', 'GLOBAL_HIGH_IMPACT', 'DROP']),
    category: z.enum([
      '유출/침해',
      '랜섬웨어',
      '취약점/제로데이',
      'APT/국가배후',
      '악성코드/피싱',
      '정책/제재',
    ]),
    severity: z.number().int().min(1).max(10),
    verification: z.enum(['official', 'press', 'unverified']),
    headline: z.string().min(1).max(120),
    summary: z.string().min(1).optional(),
    summaryLines: z.array(z.string().min(1)).min(1).max(3).optional(),
    cves: z.array(z.string()).default([]),
    tags: z.array(z.string()).max(6).default([]),
  })
  .refine((val) => Boolean(val.summary?.trim() || (val.summaryLines && val.summaryLines.length > 0)), {
    message: 'Either summary or summaryLines is required',
  });

export interface CodexGatewayOptions {
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly preferredModel: string | null;
  readonly reasoningEffort?: 'none' | 'low' | 'medium' | 'high';
  readonly requestTimeoutMs?: number;
  readonly fetchFn?: typeof fetch;
  readonly onUsage?: (entry: GatewayUsageLogInput) => void;
  readonly onQuotaSnapshot?: (snapshot: CodexQuotaSnapshot) => void;
}

function toFiniteNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value.trim());
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function parseTokenUsage(raw: unknown): TokenUsage | null {
  if (!raw || typeof raw !== 'object') {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  const inputTokens = toFiniteNumber(obj.input_tokens) ?? 0;
  const outputTokens = toFiniteNumber(obj.output_tokens) ?? 0;
  const totalTokens = toFiniteNumber(obj.total_tokens) ?? inputTokens + outputTokens;
  const inputDetails =
    obj.input_tokens_details && typeof obj.input_tokens_details === 'object'
      ? (obj.input_tokens_details as Record<string, unknown>)
      : null;
  const outputDetails =
    obj.output_tokens_details && typeof obj.output_tokens_details === 'object'
      ? (obj.output_tokens_details as Record<string, unknown>)
      : null;
  const cachedInputTokens = toFiniteNumber(inputDetails?.cached_tokens) ?? 0;
  const reasoningTokens = toFiniteNumber(outputDetails?.reasoning_tokens) ?? 0;

  if (inputTokens === 0 && outputTokens === 0 && totalTokens === 0) {
    return null;
  }

  return {
    inputTokens,
    cachedInputTokens,
    outputTokens,
    reasoningTokens,
    totalTokens,
  };
}

function parseWindowResetIso(
  headers: Record<string, string>,
  prefix: 'primary' | 'secondary',
  nowMs: number,
): string | null {
  const resetAtRaw = toFiniteNumber(headers[`x-codex-${prefix}-reset-at`]);
  if (resetAtRaw !== null && resetAtRaw > 0) {
    const ms = resetAtRaw > 1e12 ? resetAtRaw : resetAtRaw * 1000;
    return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
  }
  const resetAfterSec = toFiniteNumber(headers[`x-codex-${prefix}-reset-after-seconds`]);
  if (resetAfterSec !== null && resetAfterSec >= 0) {
    return new Date(nowMs + resetAfterSec * 1000).toISOString();
  }
  return null;
}

function parseRateLimitWindow(
  headers: Record<string, string>,
  prefix: 'primary' | 'secondary',
  nowMs: number,
): CodexRateLimitWindow | null {
  const usedPercent = toFiniteNumber(headers[`x-codex-${prefix}-used-percent`]);
  const windowMinutes = toFiniteNumber(headers[`x-codex-${prefix}-window-minutes`]);
  const resetAtIso = parseWindowResetIso(headers, prefix, nowMs);
  if (usedPercent === null && windowMinutes === null && resetAtIso === null) {
    return null;
  }
  return { usedPercent, windowMinutes, resetAtIso };
}

export function extractCodexQuotaSnapshot(
  headers: Headers,
  model: string | null,
  nowMs: number = Date.now(),
): CodexQuotaSnapshot | null {
  const rawHeaders: Record<string, string> = {};
  headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (lower.startsWith('x-codex-')) {
      rawHeaders[lower] = value.trim();
    }
  });

  if (Object.keys(rawHeaders).length === 0) {
    return null;
  }

  const primary = parseRateLimitWindow(rawHeaders, 'primary', nowMs);
  const secondary = parseRateLimitWindow(rawHeaders, 'secondary', nowMs);
  const planType = rawHeaders['x-codex-plan-type'] ?? null;
  const activeLimit = rawHeaders['x-codex-active-limit'] ?? null;
  const creditsBalance = rawHeaders['x-codex-credits-balance'] ?? null;
  const unlimitedRaw = rawHeaders['x-codex-credits-unlimited'];
  const creditsUnlimited =
    unlimitedRaw === 'true' ? true : unlimitedRaw === 'false' ? false : null;

  if (!primary && !secondary && !planType && !activeLimit && !creditsBalance && creditsUnlimited === null) {
    return null;
  }

  return {
    capturedAt: new Date(nowMs).toISOString(),
    model,
    planType,
    activeLimit,
    primary,
    secondary,
    creditsBalance,
    creditsUnlimited,
    rawHeaders,
  };
}

function extractCompletedPayload(completedEvent: Record<string, unknown>): {
  text: string;
  toolCalls: ResponsesFunctionCall[];
  usage: TokenUsage | null;
} {
  const response = completedEvent.response as Record<string, unknown> | undefined;
  const usage = parseTokenUsage(response?.usage ?? completedEvent.usage);
  const output = response?.output;
  if (!Array.isArray(output)) {
    return { text: '', toolCalls: [], usage };
  }

  const textChunks: string[] = [];
  const toolCalls: ResponsesFunctionCall[] = [];

  for (const item of output) {
    if (!item || typeof item !== 'object') {
      continue;
    }
    const obj = item as Record<string, unknown>;
    if (
      obj.type === 'function_call' &&
      typeof obj.call_id === 'string' &&
      typeof obj.name === 'string'
    ) {
      toolCalls.push({
        callId: obj.call_id,
        name: obj.name,
        argumentsJson: typeof obj.arguments === 'string' ? obj.arguments : '{}',
      });
      continue;
    }

    const content = obj.content;
    if (!Array.isArray(content)) {
      continue;
    }
    for (const part of content) {
      if (
        part &&
        typeof part === 'object' &&
        (part as Record<string, unknown>).type === 'output_text' &&
        typeof (part as Record<string, unknown>).text === 'string'
      ) {
        textChunks.push((part as Record<string, unknown>).text as string);
      }
    }
  }

  return { text: textChunks.join(''), toolCalls, usage };
}

export async function parseCodexSseResponse(
  body: ReadableStream<Uint8Array>,
  onTextDelta?: (accumulatedText: string) => void,
): Promise<AgentTurnResponse> {
  const reader = body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  let deltaText = '';
  let completedFallbackText = '';
  let completedFallbackCalls: ResponsesFunctionCall[] = [];
  let completedUsage: TokenUsage | null = null;
  const callState = new Map<
    string,
    { callId: string; name: string; argumentsJson: string }
  >();

  const processLine = (rawLine: string): void => {
    const line = rawLine.trim();
    if (!line.startsWith('data:')) {
      return;
    }
    const payload = line.slice(5).trim();
    if (!payload || payload === '[DONE]') {
      return;
    }

    let event: Record<string, unknown>;
    try {
      event = JSON.parse(payload) as Record<string, unknown>;
    } catch {
      return;
    }

    const eventType = event.type;
    if (eventType === 'response.output_text.delta' && typeof event.delta === 'string') {
      deltaText += event.delta;
      if (onTextDelta && deltaText.trim()) {
        onTextDelta(deltaText);
      }
      return;
    }

    if (eventType === 'response.output_item.added' && event.item && typeof event.item === 'object') {
      const item = event.item as Record<string, unknown>;
      if (item.type === 'function_call') {
        const key =
          typeof item.id === 'string'
            ? item.id
            : String(event.output_index ?? callState.size);
        callState.set(key, {
          callId: typeof item.call_id === 'string' ? item.call_id : key,
          name: typeof item.name === 'string' ? item.name : '',
          argumentsJson: typeof item.arguments === 'string' ? item.arguments : '',
        });
      }
      return;
    }

    if (
      eventType === 'response.function_call_arguments.delta' &&
      typeof event.delta === 'string'
    ) {
      const key =
        typeof event.item_id === 'string'
          ? event.item_id
          : String(event.output_index ?? 0);
      const existing = callState.get(key) ?? { callId: key, name: '', argumentsJson: '' };
      existing.argumentsJson += event.delta;
      callState.set(key, existing);
      return;
    }

    if (eventType === 'response.function_call_arguments.done') {
      const key =
        typeof event.item_id === 'string'
          ? event.item_id
          : String(event.output_index ?? 0);
      const existing = callState.get(key) ?? { callId: key, name: '', argumentsJson: '' };
      if (typeof event.arguments === 'string') {
        existing.argumentsJson = event.arguments;
      }
      if (typeof event.name === 'string' && event.name) {
        existing.name = event.name;
      }
      callState.set(key, existing);
      return;
    }

    if (eventType === 'response.output_item.done' && event.item && typeof event.item === 'object') {
      const item = event.item as Record<string, unknown>;
      if (item.type === 'function_call') {
        const key =
          typeof item.id === 'string'
            ? item.id
            : String(event.output_index ?? callState.size);
        callState.set(key, {
          callId: typeof item.call_id === 'string' ? item.call_id : key,
          name: typeof item.name === 'string' ? item.name : '',
          argumentsJson: typeof item.arguments === 'string' ? item.arguments : '{}',
        });
      }
      return;
    }

    if (eventType === 'response.completed') {
      const fallback = extractCompletedPayload(event);
      completedFallbackText = fallback.text;
      completedFallbackCalls = fallback.toolCalls;
      completedUsage = fallback.usage;
      return;
    }

    if (eventType === 'response.failed' || eventType === 'error') {
      const msg =
        typeof event.message === 'string'
          ? event.message
          : JSON.stringify(event.error ?? event).slice(0, 200);
      throw new GatewayTemporaryError(`Codex stream failed: ${msg}`);
    }
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        buffer += decoder.decode();
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        processLine(line);
      }
    }
    if (buffer.trim()) {
      processLine(buffer);
    }
  } finally {
    reader.releaseLock();
  }

  const streamedCalls = [...callState.values()].filter((c) => c.name.length > 0);
  const toolCalls = streamedCalls.length > 0 ? streamedCalls : completedFallbackCalls;

  return {
    text: (deltaText || completedFallbackText).trim(),
    toolCalls,
    usage: completedUsage,
  };
}

export async function parseCodexSseStream(
  body: ReadableStream<Uint8Array>,
): Promise<string> {
  const parsed = await parseCodexSseResponse(body);
  return parsed.text;
}

export function extractJsonObject(rawText: string): string {
  const trimmed = rawText
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();
  const start = trimmed.indexOf('{');
  const end = trimmed.lastIndexOf('}');
  if (start === -1 || end === -1 || end <= start) {
    throw new Error('No JSON object found in model output');
  }
  return trimmed.slice(start, end + 1);
}

function buildUserPrompt(
  article: ExtractedArticle,
  recentIncidents: readonly RecentIncidentDigest[],
  retryHint: string | null,
): string {
  const lines = [
    `출처: ${article.sourceName} (등급: ${article.sourceTier}, 지역: ${article.sourceRegion})`,
    `발행시각: ${article.publishedAt}`,
    `URL: ${article.canonicalUrl}`,
    `감지된 CVE: ${article.extractedCves.length > 0 ? article.extractedCves.join(', ') : '없음'}`,
  ];

  if (recentIncidents.length > 0) {
    lines.push('기존 등록 사건 후보 목록 (최근+과거 유사/동일 CVE·엔티티 검색 결과, 중복이면 duplicateOfIncidentId 지정):');
    for (const item of recentIncidents) {
      const cveSuffix = item.primaryCve ? ` [${item.primaryCve}]` : '';
      const dateTag = item.firstSeenAt ? item.firstSeenAt.slice(0, 10) : '';
      const reasonTag = item.matchReason ? ` (${item.matchReason})` : '';
      const summarySuffix = item.summary ? ` — ${item.summary.slice(0, 110)}` : '';
      lines.push(`#${item.id} | ${item.headline}${cveSuffix} | ${dateTag}${reasonTag}${summarySuffix}`);
    }
  }

  lines.push(`제목: ${article.title}`, '본문:', article.body.slice(0, 5000));

  if (retryHint) {
    lines.push('', `재시도 안내: ${retryHint}`);
  }
  return lines.join('\n');
}

function cleanParagraphSummary(raw: string): string {
  return raw
    .split(/\r?\n/)
    .map((line) => line.replace(/^\s*(?:\d+[.)]|[-•*])\s+/, '').trim())
    .filter(Boolean)
    .join(' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function isTextModelId(id: string): boolean {
  const lower = id.toLowerCase();
  return (
    !lower.includes('transcribe') &&
    !lower.includes('realtime') &&
    !lower.includes('live') &&
    !lower.includes('whisper') &&
    !lower.includes('tts')
  );
}

export class CodexGatewayAnalyzer implements LlmAnalyzer, AgentLlmClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly preferredModel: string | null;
  private readonly reasoningEffort: 'none' | 'low' | 'medium' | 'high';
  private readonly requestTimeoutMs: number;
  private readonly fetchFn: typeof fetch;
  private readonly onUsage: ((entry: GatewayUsageLogInput) => void) | undefined;
  private readonly onQuotaSnapshot: ((snapshot: CodexQuotaSnapshot) => void) | undefined;
  private cachedModel: { id: string; expiresAt: number } | null = null;
  private latestQuota: CodexQuotaSnapshot | null = null;

  constructor(options: CodexGatewayOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.apiKey = options.apiKey;
    this.preferredModel = options.preferredModel;
    this.reasoningEffort = options.reasoningEffort ?? 'low';
    this.requestTimeoutMs = options.requestTimeoutMs ?? REQUEST_TIMEOUT_MS;
    this.fetchFn = options.fetchFn ?? fetch;
    this.onUsage = options.onUsage;
    this.onQuotaSnapshot = options.onQuotaSnapshot;
  }

  async healthCheck(): Promise<{ ok: boolean; oauth: boolean; detail?: string }> {
    try {
      const res = await this.fetchFn(`${this.baseUrl}/health`, {
        method: 'GET',
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) {
        return { ok: false, oauth: false, detail: `HTTP ${res.status}` };
      }
      const data = (await res.json()) as { status?: string; oauth?: boolean };
      return {
        ok: data.status === 'ok',
        oauth: data.oauth === true,
      };
    } catch (err) {
      return {
        ok: false,
        oauth: false,
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async resolveModel(): Promise<string> {
    if (this.preferredModel) {
      return this.preferredModel;
    }

    if (this.cachedModel && Date.now() < this.cachedModel.expiresAt) {
      return this.cachedModel.id;
    }

    const res = await this.fetchFn(`${this.baseUrl}/v1/models`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
      },
      signal: AbortSignal.timeout(10_000),
    });

    this.captureQuotaHeaders(res.headers, null);

    if (res.status === 401 || res.status === 503) {
      throw new GatewayAuthError(`Gateway model lookup rejected (${res.status})`, res.status);
    }
    if (!res.ok) {
      throw new GatewayTemporaryError(`Failed to list models: HTTP ${res.status}`, res.status);
    }

    const payload = (await res.json()) as { data?: Array<{ id?: string }> };
    const ids = (payload.data ?? [])
      .map((item) => item.id?.trim())
      .filter((id): id is string => Boolean(id));

    if (ids.length === 0) {
      throw new GatewayTemporaryError('No models returned by codex-gateway');
    }

    const selected = ids.find(isTextModelId) ?? ids[0] ?? '';

    this.cachedModel = {
      id: selected,
      expiresAt: Date.now() + MODEL_CACHE_TTL_MS,
    };
    return selected;
  }

  async analyze(
    article: ExtractedArticle,
    context?: AnalyzeArticleContext,
  ): Promise<SecurityAnalysis> {
    const model = await this.resolveModel();
    let lastError: unknown = null;
    const personalization = context?.personalization?.trim();
    const recentIncidents = context?.recentIncidents ?? [];
    const validIncidentIds = new Set(recentIncidents.map((i) => i.id));
    const instructions = personalization
      ? `${SYSTEM_INSTRUCTIONS}\n\n관리자 개인화 기준(심각도 가중 및 요약 관점에 반영):\n${personalization.slice(0, 1500)}`
      : SYSTEM_INSTRUCTIONS;

    for (let attempt = 0; attempt < 2; attempt += 1) {
      const retryHint =
        attempt === 1
          ? '이전 응답이 JSON 스키마와 맞지 않았습니다. 반드시 유효한 단일 JSON 객체와 번호 없는 문단형 summary만 출력하세요.'
          : null;

      const turn = await this.requestResponses({
        purpose: 'analyze',
        model,
        instructions,
        input: [
          {
            role: 'user',
            content: buildUserPrompt(article, recentIncidents, retryHint),
          },
        ],
      });

      try {
        const jsonText = extractJsonObject(turn.text);
        const parsed = securityAnalysisSchema.parse(JSON.parse(jsonText));
        const mergedCves = [
          ...new Set([
            ...article.extractedCves,
            ...parsed.cves
              .map((c) => c.trim().toUpperCase())
              .filter((c) => /^CVE-\d{4}-\d{4,7}$/.test(c)),
          ]),
        ];
        const verification =
          article.sourceTier === 'darkweb' ? 'unverified' : parsed.verification;

        const rawSummary = parsed.summary
          ? cleanParagraphSummary(parsed.summary)
          : cleanParagraphSummary((parsed.summaryLines ?? []).join(' '));

        const duplicateId =
          parsed.duplicateOfIncidentId !== null && validIncidentIds.has(parsed.duplicateOfIncidentId)
            ? parsed.duplicateOfIncidentId
            : null;

        return {
          isSecurityIncident: parsed.isSecurityIncident,
          duplicateOfIncidentId: duplicateId,
          isStaleRehash: parsed.isStaleRehash,
          ...(parsed.updateType !== undefined ? { updateType: parsed.updateType } : {}),
          newFactSummary: parsed.newFactSummary ?? null,
          region: parsed.region,
          category: parsed.category,
          severity: parsed.severity,
          verification,
          headline: parsed.headline.trim().slice(0, 60),
          summaryLines: [rawSummary],
          cves: mergedCves,
          tags: parsed.tags
            .map((tag) => tag.replace(/^#+/, '').replace(/\s+/g, '_').trim())
            .filter(Boolean)
            .slice(0, 4),
        };
      } catch (err) {
        lastError = err;
      }
    }

    throw new Error(
      `Invalid LLM JSON response after retry: ${lastError instanceof Error ? lastError.message : String(lastError)}`,
    );
  }

  async runAgentTurn(params: {
    readonly instructions: string;
    readonly input: readonly ResponsesInputItem[];
    readonly tools: readonly ResponsesToolDefinition[];
    readonly onTextDelta?: (accumulatedText: string) => void;
  }): Promise<AgentTurnResponse> {
    const model = await this.resolveModel();
    return this.requestResponses({
      purpose: 'admin_agent',
      model,
      instructions: params.instructions,
      input: params.input,
      tools: params.tools,
      ...(params.onTextDelta ? { onTextDelta: params.onTextDelta } : {}),
    });
  }

  async probeUsage(): Promise<GatewayUsageProbeResult> {
    const health = await this.healthCheck();
    if (!health.ok || !health.oauth) {
      return {
        ok: health.ok,
        oauth: health.oauth,
        model: this.preferredModel ?? this.cachedModel?.id ?? null,
        quota: this.latestQuota,
        error: health.detail ?? (!health.oauth ? 'OAuth 재로그인이 필요합니다.' : '게이트웨이 연결 실패'),
      };
    }

    try {
      const model = await this.resolveModel();
      await this.requestResponses({
        purpose: 'probe',
        model,
        reasoningEffort: 'none',
        instructions: 'Reply with OK.',
        input: [{ role: 'user', content: 'ping' }],
      });
      return {
        ok: true,
        oauth: true,
        model,
        quota: this.latestQuota,
      };
    } catch (err) {
      return {
        ok: false,
        oauth: health.oauth,
        model: this.preferredModel ?? this.cachedModel?.id ?? null,
        quota: this.latestQuota,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private captureQuotaHeaders(headers: Headers, model: string | null): void {
    const snapshot = extractCodexQuotaSnapshot(headers, model);
    if (!snapshot) {
      return;
    }
    this.latestQuota = snapshot;
    try {
      this.onQuotaSnapshot?.(snapshot);
    } catch {
      return;
    }
  }

  private emitUsageLog(entry: GatewayUsageLogInput): void {
    try {
      this.onUsage?.(entry);
    } catch {
      return;
    }
  }

  private async requestResponses(params: {
    readonly purpose: GatewayUsagePurpose;
    readonly model: string;
    readonly reasoningEffort?: 'none' | 'low' | 'medium' | 'high';
    readonly instructions: string;
    readonly input: readonly ResponsesInputItem[];
    readonly tools?: readonly ResponsesToolDefinition[];
    readonly onTextDelta?: (accumulatedText: string) => void;
  }): Promise<AgentTurnResponse> {
    const startedAt = Date.now();
    const payload: Record<string, unknown> = {
      model: params.model,
      store: false,
      stream: true,
      reasoning: { effort: params.reasoningEffort ?? this.reasoningEffort },
      instructions: params.instructions,
      input: params.input,
    };

    if (params.tools && params.tools.length > 0) {
      payload.tools = params.tools;
      payload.tool_choice = 'auto';
    }

    let res: Response;
    try {
      res = await this.fetchFn(`${this.baseUrl}/v1/responses`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${this.apiKey}`,
          'Content-Type': 'application/json',
          Accept: 'text/event-stream',
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(this.requestTimeoutMs),
      });
    } catch (err) {
      this.emitUsageLog({
        purpose: params.purpose,
        model: params.model,
        statusCode: 0,
        ok: false,
        inputTokens: 0,
        cachedInputTokens: 0,
        outputTokens: 0,
        reasoningTokens: 0,
        totalTokens: 0,
        durationMs: Date.now() - startedAt,
        errorMessage: err instanceof Error ? err.message : String(err),
      });
      throw err;
    }

    this.captureQuotaHeaders(res.headers, params.model);

    if (res.status === 401 || res.status === 503) {
      this.emitUsageLog({
        purpose: params.purpose,
        model: params.model,
        statusCode: res.status,
        ok: false,
        inputTokens: 0,
        cachedInputTokens: 0,
        outputTokens: 0,
        reasoningTokens: 0,
        totalTokens: 0,
        durationMs: Date.now() - startedAt,
        errorMessage: `HTTP ${res.status}`,
      });
      throw new GatewayAuthError(`Gateway auth/OAuth error (${res.status})`, res.status);
    }

    if (res.status === 429 || res.status >= 500) {
      this.emitUsageLog({
        purpose: params.purpose,
        model: params.model,
        statusCode: res.status,
        ok: false,
        inputTokens: 0,
        cachedInputTokens: 0,
        outputTokens: 0,
        reasoningTokens: 0,
        totalTokens: 0,
        durationMs: Date.now() - startedAt,
        errorMessage: `HTTP ${res.status}`,
      });
      throw new GatewayTemporaryError(`Gateway temporary error (${res.status})`, res.status);
    }

    if (!res.ok) {
      const errorSnippet = (await res.text()).slice(0, 240);
      this.emitUsageLog({
        purpose: params.purpose,
        model: params.model,
        statusCode: res.status,
        ok: false,
        inputTokens: 0,
        cachedInputTokens: 0,
        outputTokens: 0,
        reasoningTokens: 0,
        totalTokens: 0,
        durationMs: Date.now() - startedAt,
        errorMessage: errorSnippet || `HTTP ${res.status}`,
      });
      throw new Error(`Gateway bad request (${res.status}): ${errorSnippet}`);
    }

    if (!res.body) {
      this.emitUsageLog({
        purpose: params.purpose,
        model: params.model,
        statusCode: res.status,
        ok: false,
        inputTokens: 0,
        cachedInputTokens: 0,
        outputTokens: 0,
        reasoningTokens: 0,
        totalTokens: 0,
        durationMs: Date.now() - startedAt,
        errorMessage: 'Empty response stream',
      });
      throw new GatewayTemporaryError('Gateway returned empty response stream');
    }

    try {
      const parsed = await parseCodexSseResponse(res.body, params.onTextDelta);
      this.emitUsageLog({
        purpose: params.purpose,
        model: params.model,
        statusCode: res.status,
        ok: true,
        inputTokens: parsed.usage?.inputTokens ?? 0,
        cachedInputTokens: parsed.usage?.cachedInputTokens ?? 0,
        outputTokens: parsed.usage?.outputTokens ?? 0,
        reasoningTokens: parsed.usage?.reasoningTokens ?? 0,
        totalTokens: parsed.usage?.totalTokens ?? 0,
        durationMs: Date.now() - startedAt,
        errorMessage: null,
      });
      return parsed;
    } catch (err) {
      this.emitUsageLog({
        purpose: params.purpose,
        model: params.model,
        statusCode: res.status,
        ok: false,
        inputTokens: 0,
        cachedInputTokens: 0,
        outputTokens: 0,
        reasoningTokens: 0,
        totalTokens: 0,
        durationMs: Date.now() - startedAt,
        errorMessage: err instanceof Error ? err.message : String(err),
      });
      throw err;
    }
  }
}
