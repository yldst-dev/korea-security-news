import type {
  AgentChatMessage,
  AgentTurnResponse,
  IncidentDetailRecord,
  MemoryFileKey,
  MemorySnapshot,
  ResponsesInputItem,
  ResponsesToolDefinition,
} from './agent-types.js';
import type {
  AnalyzeArticleContext,
  ArticleStatus,
  ChannelHealthResult,
  CodexQuotaSnapshot,
  DeliveryDiagnostics,
  DispatchState,
  ExtractedArticle,
  GatewayUsageLogInput,
  GatewayUsageProbeResult,
  GatewayUsageSummary,
  NotificationPayload,
  PendingArticleRecord,
  RawFeedItem,
  RecentIncidentDigest,
  SecurityAnalysis,
  SourceConfig,
  SourceSyncState,
  StoredIncident,
} from './entities.js';

export interface FetchResult {
  readonly items: readonly RawFeedItem[];
  readonly etag: string | null;
  readonly lastModified: string | null;
  readonly notModified: boolean;
}

export interface SourceFetcher {
  canHandle(source: SourceConfig): boolean;
  fetch(source: SourceConfig, state: SourceSyncState | null): Promise<FetchResult>;
}

export interface BodyExtractor {
  extract(item: RawFeedItem, shouldFetchBody: boolean): Promise<{
    readonly canonicalUrl: string;
    readonly title: string;
    readonly body: string;
    readonly publishedAt?: string | null;
  }>;
}

export interface LlmAnalyzer {
  healthCheck(): Promise<{ readonly ok: boolean; readonly oauth: boolean; readonly detail?: string }>;
  analyze(article: ExtractedArticle, context?: AnalyzeArticleContext): Promise<SecurityAnalysis>;
}

export interface AgentLlmClient {
  healthCheck(): Promise<{ readonly ok: boolean; readonly oauth: boolean; readonly detail?: string }>;
  runAgentTurn(params: {
    readonly instructions: string;
    readonly input: readonly ResponsesInputItem[];
    readonly tools: readonly ResponsesToolDefinition[];
    readonly onTextDelta?: (accumulatedText: string) => void;
  }): Promise<AgentTurnResponse>;
  probeUsage?(): Promise<GatewayUsageProbeResult>;
}

export interface MemoryStore {
  getSnapshot(): MemorySnapshot;
  read(key: MemoryFileKey): string;
  update(key: Exclude<MemoryFileKey, 'SOUL'>, mode: 'append' | 'replace', content: string): string;
}

export interface Notifier {
  publishIncident(payload: NotificationPayload): Promise<{ readonly messageId: number }>;
  sendOperationalAlert(message: string): Promise<void>;
  checkChannelHealth?(): Promise<ChannelHealthResult>;
}

export interface NewsRepository {
  getSourceState(sourceId: string): SourceSyncState | null;
  upsertSourceState(state: SourceSyncState): void;
  hasCanonicalUrl(canonicalUrl: string): boolean;
  hasContentHash(contentHash: string, withinHours?: number): boolean;
  insertArticle(article: ExtractedArticle, status: ArticleStatus): number;
  updateArticleStatus(articleId: number, status: ArticleStatus): void;
  expireStalePendingArticles(maxAgeHours: number): number;
  getPendingArticles(limit: number, sourceIds?: readonly string[]): PendingArticleRecord[];
  findRecentIncidentByCve(cve: string, withinDays?: number): StoredIncident | null;
  findRecentIncidentCandidates(
    tokens: readonly string[],
    withinHours: number,
    limit: number,
  ): StoredIncident[];
  findIncidentsByEntities(
    entities: readonly string[],
    withinDays: number,
    limit: number,
  ): StoredIncident[];
  findIncidentsBySimHash(
    hi: number,
    lo: number,
    maxHamming: number,
    limit: number,
  ): Array<{ readonly incident: StoredIncident; readonly hamming: number }>;
  createIncident(
    analysis: SecurityAnalysis,
    article: ExtractedArticle,
    articleId: number,
    dispatchState: DispatchState,
  ): number;
  linkArticleToIncident(incidentId: number, articleId: number, similarity: number): void;
  updateIncidentAfterDispatch(
    incidentId: number,
    dispatchState: DispatchState,
    telegramMessageId: number | null,
    severity?: number,
    verification?: SecurityAnalysis['verification'],
  ): void;
  updateIncidentDeliveryFailure(
    incidentId: number,
    attempts: number,
    nextRetryAt: string | null,
    errorMessage: string,
    dispatchState?: 'failed' | 'queued',
  ): void;
  expireStaleDeliverableIncidents(maxAgeHours: number, maxAttempts: number): number;
  listDeliverableIncidents(
    limit: number,
    maxAgeHours: number,
    maxAttempts: number,
    includeNotDue?: boolean,
  ): StoredIncident[];
  recordDelivery(
    incidentId: number,
    telegramMessageId: number | null,
    isReply: boolean,
    status: 'sent' | 'failed',
    errorMessage: string | null,
  ): void;
  countSentLastHour(): number;
  getDeliveryDiagnostics(recentFailureLimit?: number): DeliveryDiagnostics;
  recordGatewayUsage(entry: GatewayUsageLogInput): void;
  saveGatewayQuotaSnapshot(snapshot: CodexQuotaSnapshot): void;
  getGatewayQuotaSnapshot(): CodexQuotaSnapshot | null;
  getGatewayUsageSummary(nowMs?: number): GatewayUsageSummary;
  pruneOldBodies(olderThanDays: number): number;
  listSourceStates(): SourceSyncState[];
  getIncidentById(incidentId: number): StoredIncident | null;
  listRecentIncidentDigests(withinHours: number, limit: number): RecentIncidentDigest[];
  listRecentIncidents(limit: number, dispatchState?: DispatchState): StoredIncident[];
  searchIncidents(query: string, limit: number): StoredIncident[];
  getIncidentDetail(incidentId: number): IncidentDetailRecord | null;
  getPendingCount(): number;
  getAppState(key: string): string | null;
  setAppState(key: string, value: string): void;
  deleteAppState(key: string): void;
  appendAgentMessage(sessionId: string, role: 'user' | 'assistant', content: string): void;
  getRecentAgentMessages(sessionId: string, limit: number): AgentChatMessage[];
  clearAgentSession(sessionId: string): void;
  close(): void;
}

export interface Logger {
  info(message: string, meta?: Record<string, unknown>): void;
  warn(message: string, meta?: Record<string, unknown>): void;
  error(message: string, meta?: Record<string, unknown>): void;
}
