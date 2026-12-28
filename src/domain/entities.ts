export type SourceKind =
  | 'rss'
  | 'naver-html'
  | 'html-board'
  | 'cisa-kev'
  | 'ransomware-kr';

export type SourceTier = 'official' | 'press' | 'darkweb';

export type SourceRegion = 'KR' | 'GLOBAL';

export interface SourceConfig {
  readonly id: string;
  readonly name: string;
  readonly kind: SourceKind;
  readonly tier: SourceTier;
  readonly region: SourceRegion;
  readonly url: string;
  readonly fallbackUrl?: string;
  readonly pollEveryTicks: number;
  readonly keywordFilterRequired: boolean;
  readonly fetchBody: boolean;
  readonly queries?: readonly string[];
}

export interface RawFeedItem {
  readonly sourceId: string;
  readonly sourceName: string;
  readonly sourceTier: SourceTier;
  readonly sourceRegion: SourceRegion;
  readonly url: string;
  readonly title: string;
  readonly snippet: string;
  readonly publishedAt: string;
}

export interface ExtractedArticle {
  readonly sourceId: string;
  readonly sourceName: string;
  readonly sourceTier: SourceTier;
  readonly sourceRegion: SourceRegion;
  readonly canonicalUrl: string;
  readonly title: string;
  readonly normalizedTitle: string;
  readonly body: string;
  readonly contentHash: string;
  readonly publishedAt: string;
  readonly extractedCves: readonly string[];
  readonly tokens: readonly string[];
}

export type IncidentRegion =
  | 'KR'
  | 'GLOBAL_KR_RELATED'
  | 'GLOBAL_HIGH_IMPACT'
  | 'DROP';

export type IncidentCategory =
  | '유출/침해'
  | '랜섬웨어'
  | '취약점/제로데이'
  | 'APT/국가배후'
  | '악성코드/피싱'
  | '정책/제재';

export type VerificationStatus = 'official' | 'press' | 'unverified';

export type IncidentUpdateType =
  | 'none'
  | 'official_advisory'
  | 'regulatory_action'
  | 'exploitation_confirmed'
  | 'patch_released'
  | 'impact_escalation';

export interface SecurityAnalysis {
  readonly isSecurityIncident: boolean;
  readonly duplicateOfIncidentId: number | null;
  readonly isStaleRehash?: boolean;
  readonly updateType?: IncidentUpdateType;
  readonly newFactSummary?: string | null;
  readonly region: IncidentRegion;
  readonly category: IncidentCategory;
  readonly severity: number;
  readonly verification: VerificationStatus;
  readonly headline: string;
  readonly summaryLines: readonly string[];
  readonly cves: readonly string[];
  readonly tags: readonly string[];
}

export interface RecentIncidentDigest {
  readonly id: number;
  readonly headline: string;
  readonly primaryCve: string | null;
  readonly firstSeenAt: string;
  readonly summary?: string | undefined;
  readonly dispatchState?: DispatchState | undefined;
  readonly matchReason?: 'recent' | 'entity' | 'fts' | 'simhash' | undefined;
  readonly entities?: readonly string[] | undefined;
}

export interface AnalyzeArticleContext {
  readonly personalization?: string | undefined;
  readonly recentIncidents?: readonly RecentIncidentDigest[] | undefined;
}

export type DispatchState =
  | 'sent'
  | 'queued'
  | 'held_unverified'
  | 'low_severity'
  | 'failed';

export type ArticleStatus =
  | 'pending'
  | 'duplicate'
  | 'dropped'
  | 'summarized'
  | 'failed';

export interface StoredIncident {
  readonly id: number;
  readonly headline: string;
  readonly summaryLines: readonly string[];
  readonly region: IncidentRegion;
  readonly category: IncidentCategory;
  readonly severity: number;
  readonly verification: VerificationStatus;
  readonly primaryCve: string | null;
  readonly cves: readonly string[];
  readonly tags: readonly string[];
  readonly tokens: readonly string[];
  readonly entities?: readonly string[];
  readonly simhashHi?: number | null;
  readonly simhashLo?: number | null;
  readonly sourcePublishedAt?: string;
  readonly telegramMessageId: number | null;
  readonly dispatchState: DispatchState;
  readonly deliveryAttempts: number;
  readonly nextRetryAt: string | null;
  readonly lastDeliveryError: string | null;
  readonly firstSeenAt: string;
  readonly lastUpdatedAt: string;
  readonly sourceUrls: readonly string[];
}

export interface DeliveryLogRecord {
  readonly id: number;
  readonly incidentId: number;
  readonly telegramMessageId: number | null;
  readonly isReply: boolean;
  readonly status: 'sent' | 'failed';
  readonly errorMessage: string | null;
  readonly sentAt: string;
}

export interface DeliveryDiagnostics {
  readonly countsByState: Readonly<Record<DispatchState, number>>;
  readonly sentLastHour: number;
  readonly lastSuccessfulDeliveryAt: string | null;
  readonly recentFailures: readonly {
    readonly incidentId: number;
    readonly headline: string;
    readonly dispatchState: DispatchState;
    readonly attempts: number;
    readonly nextRetryAt: string | null;
    readonly errorMessage: string | null;
    readonly lastAttemptAt: string | null;
  }[];
}

export interface ChannelHealthResult {
  readonly ok: boolean;
  readonly chatId: string;
  readonly chatType?: string;
  readonly chatTitle?: string;
  readonly botStatus?: string;
  readonly error?: string;
}

export interface SourceSyncState {
  readonly sourceId: string;
  readonly etag: string | null;
  readonly lastModified: string | null;
  readonly lastPolledAt: string | null;
  readonly failCount: number;
  readonly cooldownUntil?: string | null;
  readonly lastError?: string | null;
  readonly lastAlertedAt?: string | null;
}

export interface PendingArticleRecord {
  readonly id: number;
  readonly article: ExtractedArticle;
}

export interface NotificationPayload {
  readonly incidentId: number;
  readonly headline: string;
  readonly summaryLines: readonly string[];
  readonly region: IncidentRegion;
  readonly category: IncidentCategory;
  readonly severity: number;
  readonly verification: VerificationStatus;
  readonly cves: readonly string[];
  readonly tags: readonly string[];
  readonly sourceName: string;
  readonly sourceUrl: string;
  readonly publishedAt: string;
  readonly replyToMessageId: number | null;
  readonly isUpdate: boolean;
}
