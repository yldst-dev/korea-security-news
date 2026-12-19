import type {
  ArticleStatus,
  DispatchState,
  ExtractedArticle,
  NotificationPayload,
  PendingArticleRecord,
  RawFeedItem,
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
  }>;
}

export interface LlmAnalyzer {
  healthCheck(): Promise<{ readonly ok: boolean; readonly oauth: boolean; readonly detail?: string }>;
  analyze(article: ExtractedArticle): Promise<SecurityAnalysis>;
}

export interface Notifier {
  publishIncident(payload: NotificationPayload): Promise<{ readonly messageId: number }>;
  sendOperationalAlert(message: string): Promise<void>;
}

export interface NewsRepository {
  getSourceState(sourceId: string): SourceSyncState | null;
  upsertSourceState(state: SourceSyncState): void;
  hasCanonicalUrl(canonicalUrl: string): boolean;
  hasContentHash(contentHash: string, withinHours: number): boolean;
  insertArticle(article: ExtractedArticle, status: ArticleStatus): number;
  updateArticleStatus(articleId: number, status: ArticleStatus): void;
  getPendingArticles(limit: number): PendingArticleRecord[];
  findRecentIncidentByCve(cve: string, withinDays: number): StoredIncident | null;
  findRecentIncidentCandidates(tokens: readonly string[], withinHours: number, limit: number): StoredIncident[];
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
  recordDelivery(
    incidentId: number,
    telegramMessageId: number | null,
    isReply: boolean,
    status: 'sent' | 'failed',
    errorMessage: string | null,
  ): void;
  countSentLastHour(): number;
  pruneOldBodies(olderThanDays: number): number;
  close(): void;
}

export interface Logger {
  info(message: string, meta?: Record<string, unknown>): void;
  warn(message: string, meta?: Record<string, unknown>): void;
  error(message: string, meta?: Record<string, unknown>): void;
}
