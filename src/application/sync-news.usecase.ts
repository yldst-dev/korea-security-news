import { extractDateFromUrl, isWithinFreshnessWindow } from '../domain/dates.js';
import type {
  ChannelHealthResult,
  ExtractedArticle,
  NotificationPayload,
  SourceConfig,
  StoredIncident,
} from '../domain/entities.js';
import {
  GatewayAuthError,
  GatewayTemporaryError,
  TelegramDeliveryError,
} from '../domain/errors.js';
import {
  canonicalizeUrl,
  computeContentHash,
  extractCves,
  normalizeTitle,
  passesKeywordPreFilter,
  tokenizeForSimilarity,
} from '../domain/keywords.js';
import type {
  BodyExtractor,
  LlmAnalyzer,
  Logger,
  MemoryStore,
  NewsRepository,
  Notifier,
  SourceFetcher,
} from '../domain/ports.js';
import {
  buildDedupCandidateShortlist,
  decideInitialDispatch,
  findMatchingIncident,
  findMatchingIncidentAfterAnalysis,
  findSentDuplicateForQueuedIncident,
  hasEscalationSignal,
  shouldSendFollowUp,
} from './dedup-policy.js';

const SOURCE_ALERT_THRESHOLD = 5;
const SOURCE_ALERT_COOLDOWN_MS = 24 * 3600 * 1000;
const MAX_AUTO_DELIVERY_ATTEMPTS = 8;
const DELIVERY_ALERT_COOLDOWN_MS = 24 * 3600 * 1000;
const APP_STATE_DELIVERY_ALERT_AT = 'delivery_alert_last_sent_at';
const APP_STATE_DELIVERY_ALERT_SIG = 'delivery_alert_last_sig';

const TRANSIENT_DELIVERY_RETRY_MINUTES = [5, 10, 20, 40, 60, 120, 180, 240] as const;
const PERMANENT_DELIVERY_RETRY_MINUTES = [15, 30, 60, 120, 180, 240, 360, 360] as const;

interface TickDeliveryState {
  blocked: boolean;
  blockedReason: string | null;
  blockedRetryAfterMs: number | null;
  consecutiveFailures: number;
}

export interface RetryDeliveriesResult {
  readonly ok: boolean;
  readonly channelHealth: ChannelHealthResult;
  readonly attempted: number;
  readonly sent: number;
  readonly failed: number;
  readonly remainingHourlyBudget: number;
  readonly lastError: string | null;
}

function computeSourceCooldownMs(failCount: number): number {
  if (failCount <= 1) {
    return 0;
  }
  if (failCount === 2) {
    return 30 * 60 * 1000;
  }
  if (failCount === 3) {
    return 60 * 60 * 1000;
  }
  if (failCount === 4) {
    return 3 * 60 * 60 * 1000;
  }
  return 6 * 60 * 60 * 1000;
}

function shouldSendSourceAlert(
  failCount: number,
  lastAlertedAt: string | null | undefined,
  nowMs: number,
): boolean {
  if (failCount < SOURCE_ALERT_THRESHOLD) {
    return false;
  }
  if (!lastAlertedAt) {
    return true;
  }
  const prevMs = Date.parse(lastAlertedAt);
  return Number.isNaN(prevMs) || nowMs - prevMs >= SOURCE_ALERT_COOLDOWN_MS;
}

function normalizeDeliveryAlertSignature(err: unknown): string {
  if (err instanceof TelegramDeliveryError) {
    return `tg:${err.statusCode ?? 'net'}:${err.channelWide ? 'channel' : 'msg'}`;
  }
  return 'tg:unknown';
}

export interface SyncNewsOptions {
  readonly sources: readonly SourceConfig[];
  readonly maxAnalyzePerTick?: number;
  readonly maxMessagesPerHour?: number;
  readonly crawlConcurrency?: number;
  readonly maxArticleAgeHours?: number;
  readonly minSeverityKr?: number;
  readonly minSeverityGlobal?: number;
  readonly dryRun?: boolean;
  readonly disableSourceCooldown?: boolean;
  readonly disableDeliveryBackoff?: boolean;
}

export interface SyncTickStats {
  readonly sourcesPolled: number;
  readonly itemsFetched: number;
  readonly articlesQueued: number;
  readonly duplicatesSkipped: number;
  readonly staleSkipped: number;
  readonly articlesAnalyzed: number;
  readonly messagesSent: number;
  readonly deliveriesRetried: number;
  readonly deliveriesQueued: number;
  readonly deliveriesFailed: number;
  readonly heldUnverified: number;
  readonly authPaused: boolean;
  readonly skippedBusy?: boolean;
}

async function runWithConcurrency<T>(
  items: readonly T[],
  limit: number,
  worker: (item: T) => Promise<void>,
): Promise<void> {
  let index = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (index < items.length) {
      const current = items[index];
      index += 1;
      if (current !== undefined) {
        await worker(current);
      }
    }
  });
  await Promise.all(runners);
}

export class SyncNewsUseCase {
  private readonly repository: NewsRepository;
  private readonly fetchers: readonly SourceFetcher[];
  private readonly bodyExtractor: BodyExtractor;
  private readonly llmAnalyzer: LlmAnalyzer;
  private readonly notifier: Notifier;
  private readonly logger: Logger;
  private readonly memoryStore: MemoryStore | null;
  private readonly options: Required<SyncNewsOptions>;
  private authAlertSent = false;
  private running = false;
  private activeRun: Promise<void> | null = null;
  private manualQueue: Promise<void> = Promise.resolve();

  constructor(deps: {
    repository: NewsRepository;
    fetchers: readonly SourceFetcher[];
    bodyExtractor: BodyExtractor;
    llmAnalyzer: LlmAnalyzer;
    notifier: Notifier;
    logger: Logger;
    memoryStore?: MemoryStore;
    options: SyncNewsOptions;
  }) {
    this.repository = deps.repository;
    this.fetchers = deps.fetchers;
    this.bodyExtractor = deps.bodyExtractor;
    this.llmAnalyzer = deps.llmAnalyzer;
    this.notifier = deps.notifier;
    this.logger = deps.logger;
    this.memoryStore = deps.memoryStore ?? null;
    this.options = {
      sources: deps.options.sources,
      maxAnalyzePerTick: deps.options.maxAnalyzePerTick ?? 10,
      maxMessagesPerHour: deps.options.maxMessagesPerHour ?? 12,
      crawlConcurrency: deps.options.crawlConcurrency ?? 5,
      maxArticleAgeHours: deps.options.maxArticleAgeHours ?? 24,
      minSeverityKr: deps.options.minSeverityKr ?? 5,
      minSeverityGlobal: deps.options.minSeverityGlobal ?? 7,
      dryRun: deps.options.dryRun ?? false,
      disableSourceCooldown: deps.options.disableSourceCooldown ?? false,
      disableDeliveryBackoff: deps.options.disableDeliveryBackoff ?? false,
    };
  }

  isBusy(): boolean {
    return this.running;
  }

  expireStaleDeliveries(): number {
    const maxAgeHours = Math.max(this.options.maxArticleAgeHours, 48);
    return this.repository.expireStaleDeliverableIncidents(
      maxAgeHours,
      MAX_AUTO_DELIVERY_ATTEMPTS,
    );
  }

  async reportStartupChannelIssue(health: ChannelHealthResult): Promise<void> {
    if (health.ok) {
      return;
    }
    const detail = health.error ?? `대상 채널(${health.chatId}) 점검 실패`;
    await this.alertDeliveryFailureIfNeeded(detail, 'tg:startup:channel');
  }

  async retryPendingDeliveries(incidentId?: number): Promise<RetryDeliveriesResult> {
    return this.runQueuedExclusive(async () => {
      const channelHealth: ChannelHealthResult = this.notifier.checkChannelHealth
        ? await this.notifier.checkChannelHealth()
        : { ok: true, chatId: 'configured' };

      const remainingHourlyBudget = Math.max(
        0,
        this.options.maxMessagesPerHour - this.repository.countSentLastHour(),
      );

      if (!channelHealth.ok) {
        return {
          ok: false,
          channelHealth,
          attempted: 0,
          sent: 0,
          failed: 0,
          remainingHourlyBudget,
          lastError: channelHealth.error ?? 'Telegram 채널 상태 점검에 실패했습니다.',
        };
      }

      const deliveryState: TickDeliveryState = {
        blocked: false,
        blockedReason: null,
        blockedRetryAfterMs: null,
        consecutiveFailures: 0,
      };

      if (incidentId !== undefined) {
        const incident = this.repository.getIncidentById(incidentId);
        if (!incident) {
          return {
            ok: false,
            channelHealth,
            attempted: 0,
            sent: 0,
            failed: 0,
            remainingHourlyBudget,
            lastError: `사건 #${incidentId} 을(를) 찾을 수 없습니다.`,
          };
        }
        if (incident.dispatchState === 'sent' && incident.telegramMessageId !== null) {
          return {
            ok: false,
            channelHealth,
            attempted: 0,
            sent: 0,
            failed: 0,
            remainingHourlyBudget,
            lastError: `사건 #${incidentId} 은(는) 이미 발행되었습니다 (message_id: ${incident.telegramMessageId}).`,
          };
        }
        if (incident.dispatchState === 'expired') {
          return {
            ok: false,
            channelHealth,
            attempted: 0,
            sent: 0,
            failed: 0,
            remainingHourlyBudget,
            lastError: `사건 #${incidentId} 은(는) 발송 유효 기간이 지나 만료되었습니다. 강제 발행이 필요하면 /approve ${incidentId} 를 사용하세요.`,
          };
        }
        const payload = this.buildPayloadFromStoredIncident(incident);
        const res = await this.dispatchMessage(payload);
        if (res.ok) {
          this.repository.updateIncidentAfterDispatch(incident.id, 'sent', res.messageId);
          this.clearDeliveryAlertState();
          return {
            ok: true,
            channelHealth,
            attempted: 1,
            sent: 1,
            failed: 0,
            remainingHourlyBudget: Math.max(0, remainingHourlyBudget - 1),
            lastError: null,
          };
        }

        const nextAttempts = incident.deliveryAttempts + 1;
        const delayMs = this.computeDeliveryRetryDelayMs(nextAttempts, res.error);
        this.repository.updateIncidentDeliveryFailure(
          incident.id,
          nextAttempts,
          new Date(Date.now() + delayMs).toISOString(),
          res.errorMessage,
          'failed',
        );
        return {
          ok: false,
          channelHealth,
          attempted: 1,
          sent: 0,
          failed: 1,
          remainingHourlyBudget,
          lastError: res.errorMessage,
        };
      }

      this.expireStaleDeliveries();

      if (remainingHourlyBudget <= 0) {
        return {
          ok: false,
          channelHealth,
          attempted: 0,
          sent: 0,
          failed: 0,
          remainingHourlyBudget: 0,
          lastError: `최근 1시간 발송 한도(${this.options.maxMessagesPerHour}건)에 도달했습니다.`,
        };
      }

      const targets = this.repository.listDeliverableIncidents(
        Math.min(10, remainingHourlyBudget),
        Math.max(this.options.maxArticleAgeHours, 72),
        MAX_AUTO_DELIVERY_ATTEMPTS,
        true,
      );

      let attempted = 0;
      let sent = 0;
      let failed = 0;
      let lastError: string | null = null;

      for (const incident of targets) {
        if (deliveryState.blocked) {
          break;
        }
        attempted += 1;
        const payload = this.buildPayloadFromStoredIncident(incident);
        const res = await this.dispatchMessage(payload);
        if (res.ok) {
          this.repository.updateIncidentAfterDispatch(incident.id, 'sent', res.messageId);
          this.clearDeliveryAlertState();
          deliveryState.consecutiveFailures = 0;
          sent += 1;
        } else {
          const nextAttempts = incident.deliveryAttempts + 1;
          const delayMs = this.computeDeliveryRetryDelayMs(nextAttempts, res.error);
          this.repository.updateIncidentDeliveryFailure(
            incident.id,
            nextAttempts,
            new Date(Date.now() + delayMs).toISOString(),
            res.errorMessage,
            'failed',
          );
          failed += 1;
          lastError = res.errorMessage;
          await this.handleDeliveryFailure(res.error, res.errorMessage, deliveryState);
        }
      }

      return {
        ok: failed === 0,
        channelHealth,
        attempted,
        sent,
        failed,
        remainingHourlyBudget: Math.max(
          0,
          this.options.maxMessagesPerHour - this.repository.countSentLastHour(),
        ),
        lastError,
      };
    });
  }

  async executeNow(
    sourceIds?: readonly string[],
    onProgress?: (statusText: string) => void,
  ): Promise<SyncTickStats> {
    return this.runQueuedExclusive(
      () => this.runLocked(0, sourceIds, onProgress),
      onProgress,
    );
  }

  async executeTick(
    tickNumber: number,
    explicitSourceIds?: readonly string[],
    onProgress?: (statusText: string) => void,
  ): Promise<SyncTickStats> {
    if (this.running) {
      return {
        sourcesPolled: 0,
        itemsFetched: 0,
        articlesQueued: 0,
        duplicatesSkipped: 0,
        staleSkipped: 0,
        articlesAnalyzed: 0,
        messagesSent: 0,
        deliveriesRetried: 0,
        deliveriesQueued: 0,
        deliveriesFailed: 0,
        heldUnverified: 0,
        authPaused: false,
        skippedBusy: true,
      };
    }

    return this.runLocked(tickNumber, explicitSourceIds, onProgress);
  }

  private async runQueuedExclusive<T>(
    task: () => Promise<T>,
    onProgress?: (statusText: string) => void,
  ): Promise<T> {
    let resolveTurn!: () => void;
    const prevManual = this.manualQueue;
    this.manualQueue = new Promise<void>((resolve) => {
      resolveTurn = resolve;
    });

    try {
      await prevManual;

      while (this.activeRun) {
        onProgress?.('진행 중인 수집 작업이 마무리되기를 기다리는 중입니다...');
        await this.activeRun;
      }

      return await task();
    } finally {
      resolveTurn();
    }
  }

  private async runLocked(
    tickNumber: number,
    explicitSourceIds?: readonly string[],
    onProgress?: (statusText: string) => void,
  ): Promise<SyncTickStats> {
    this.running = true;
    let finishActive!: () => void;
    this.activeRun = new Promise<void>((resolve) => {
      finishActive = resolve;
    });

    try {
      return await this.runTickInternal(tickNumber, explicitSourceIds, onProgress);
    } finally {
      this.running = false;
      this.activeRun = null;
      finishActive();
    }
  }

  private async runTickInternal(
    tickNumber: number,
    explicitSourceIds?: readonly string[],
    onProgress?: (statusText: string) => void,
  ): Promise<SyncTickStats> {
    const dueSources =
      explicitSourceIds && explicitSourceIds.length > 0
        ? this.options.sources.filter((source) => explicitSourceIds.includes(source.id))
        : this.options.sources.filter((source) => tickNumber % source.pollEveryTicks === 0);

    let itemsFetched = 0;
    let articlesQueued = 0;
    let duplicatesSkipped = 0;
    let staleSkipped = 0;
    let completedSources = 0;

    onProgress?.(`크롤링을 시작했습니다 (대상 출처 ${dueSources.length}개)...`);

    await runWithConcurrency(dueSources, this.options.crawlConcurrency, async (source) => {
      const fetcher = this.fetchers.find((candidate) => candidate.canHandle(source));
      if (!fetcher) {
        this.logger.warn('No fetcher registered for source', { sourceId: source.id });
        completedSources += 1;
        return;
      }

      const prevState = this.repository.getSourceState(source.id);
      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();
      const isForcedManual = Boolean(explicitSourceIds && explicitSourceIds.length > 0);

      if (
        !isForcedManual &&
        !this.options.disableSourceCooldown &&
        prevState?.cooldownUntil &&
        Date.parse(prevState.cooldownUntil) > nowMs
      ) {
        completedSources += 1;
        return;
      }

      try {
        const result = await fetcher.fetch(source, prevState);
        const keepAlertedAt =
          prevState?.lastAlertedAt &&
          nowMs - Date.parse(prevState.lastAlertedAt) < SOURCE_ALERT_COOLDOWN_MS
            ? prevState.lastAlertedAt
            : null;
        this.repository.upsertSourceState({
          sourceId: source.id,
          etag: result.etag ?? prevState?.etag ?? null,
          lastModified: result.lastModified ?? prevState?.lastModified ?? null,
          lastPolledAt: nowIso,
          failCount: 0,
          cooldownUntil: null,
          lastError: null,
          lastAlertedAt: keepAlertedAt,
        });

        if (result.notModified) {
          return;
        }

        itemsFetched += result.items.length;

        for (const item of result.items) {
          let preCanonical: string;
          try {
            preCanonical = canonicalizeUrl(item.url);
          } catch {
            continue;
          }

          if (this.repository.hasCanonicalUrl(preCanonical)) {
            duplicatesSkipped += 1;
            continue;
          }

          const hasItemDate = Boolean(item.publishedAt && item.publishedAt.trim());
          if (hasItemDate) {
            if (!isWithinFreshnessWindow(item.publishedAt, this.options.maxArticleAgeHours)) {
              staleSkipped += 1;
              continue;
            }
          } else if (!source.fetchBody) {
            const urlFallbackDate = extractDateFromUrl(
              preCanonical,
              Date.now(),
              source.region === 'GLOBAL' ? 'UTC' : 'KST',
            );
            if (!urlFallbackDate) {
              this.logger.warn('Skipping feed item with missing publication date', {
                sourceId: source.id,
                url: preCanonical,
              });
              staleSkipped += 1;
              continue;
            }
            if (!isWithinFreshnessWindow(urlFallbackDate, this.options.maxArticleAgeHours)) {
              staleSkipped += 1;
              continue;
            }
          }

          if (
            !passesKeywordPreFilter(
              item.title,
              item.snippet,
              item.sourceRegion,
              source.keywordFilterRequired,
            )
          ) {
            continue;
          }

          let extractedData: {
            canonicalUrl: string;
            title: string;
            body: string;
            publishedAt?: string | null;
          };
          try {
            extractedData = await this.bodyExtractor.extract(item, source.fetchBody);
          } catch (err) {
            this.logger.warn('Body extraction failed, falling back to snippet', {
              sourceId: source.id,
              url: preCanonical,
              error: err instanceof Error ? err.message : String(err),
            });
            extractedData = {
              canonicalUrl: preCanonical,
              title: item.title,
              body: item.snippet,
              publishedAt: null,
            };
          }

          if (
            extractedData.canonicalUrl !== preCanonical &&
            this.repository.hasCanonicalUrl(extractedData.canonicalUrl)
          ) {
            duplicatesSkipped += 1;
            continue;
          }

          const finalPublishedAt = extractedData.publishedAt || item.publishedAt;
          const effectivePublishedAt =
            finalPublishedAt ||
            extractDateFromUrl(
              extractedData.canonicalUrl,
              Date.now(),
              source.region === 'GLOBAL' ? 'UTC' : 'KST',
            ) ||
            '';
          const finalBody = extractedData.body.trim() || item.snippet.trim();
          const finalTitle = extractedData.title.trim() || item.title.trim();
          if (!finalTitle) {
            continue;
          }

          const normalizedTitle = normalizeTitle(finalTitle);
          const contentHash = computeContentHash(normalizedTitle, finalBody);
          const extractedCves = extractCves(`${finalTitle} ${finalBody}`);
          const tokens = tokenizeForSimilarity(finalTitle, finalBody, extractedCves);

          const article: ExtractedArticle = {
            sourceId: item.sourceId,
            sourceName: item.sourceName,
            sourceTier: item.sourceTier,
            sourceRegion: item.sourceRegion,
            canonicalUrl: extractedData.canonicalUrl,
            title: finalTitle,
            normalizedTitle,
            body: finalBody.slice(0, 12000),
            contentHash,
            publishedAt: effectivePublishedAt,
            extractedCves,
            tokens,
          };

          if (!isWithinFreshnessWindow(effectivePublishedAt, this.options.maxArticleAgeHours)) {
            if (!effectivePublishedAt) {
              this.logger.warn('Dropping article with unknown publication date', {
                sourceId: source.id,
                url: extractedData.canonicalUrl,
              });
            }
            this.repository.insertArticle(article, 'dropped');
            staleSkipped += 1;
            continue;
          }

          if (
            !passesKeywordPreFilter(
              finalTitle,
              finalBody,
              item.sourceRegion,
              source.keywordFilterRequired,
            )
          ) {
            continue;
          }

          if (this.repository.hasContentHash(contentHash)) {
            this.repository.insertArticle(article, 'duplicate');
            duplicatesSkipped += 1;
            continue;
          }

          const preMatch = findMatchingIncident(this.repository, article);
          const allowPreAutoSkip =
            article.sourceTier !== 'official' &&
            !(preMatch && preMatch.incident.telegramMessageId !== null && hasEscalationSignal(article));
          if (preMatch && allowPreAutoSkip) {
            const dupId = this.repository.insertArticle(article, 'duplicate');
            this.repository.linkArticleToIncident(
              preMatch.incident.id,
              dupId,
              preMatch.similarity,
            );
            duplicatesSkipped += 1;
            continue;
          }

          this.repository.insertArticle(article, 'pending');
          articlesQueued += 1;
        }
      } catch (err) {
        const failCount = (prevState?.failCount ?? 0) + 1;
        const errorText = (err instanceof Error ? err.message : String(err)).slice(0, 160);
        const cooldownMs = this.options.disableSourceCooldown
          ? 0
          : computeSourceCooldownMs(failCount);
        const cooldownUntil = cooldownMs > 0 ? new Date(nowMs + cooldownMs).toISOString() : null;
        const canAlert =
          !this.options.dryRun &&
          shouldSendSourceAlert(failCount, prevState?.lastAlertedAt, nowMs);

        this.repository.upsertSourceState({
          sourceId: source.id,
          etag: prevState?.etag ?? null,
          lastModified: prevState?.lastModified ?? null,
          lastPolledAt: nowIso,
          failCount,
          cooldownUntil,
          lastError: errorText,
          lastAlertedAt: canAlert ? nowIso : (prevState?.lastAlertedAt ?? null),
        });
        this.logger.error('Source fetch failed', {
          sourceId: source.id,
          failCount,
          cooldownUntil,
          error: errorText,
        });
        if (canAlert) {
          const cooldownHours = Math.max(1, Math.round(cooldownMs / 3600000));
          await this.safeAlert(
            `[수집 점검] ${source.name} (${source.id}) 출처가 ${failCount}회 연속 실패했습니다 (원인: ${errorText}). ${cooldownHours}시간 간격으로 자동 재시도하며 복구 시 자동 정상화됩니다.`,
          );
        }
      } finally {
        completedSources += 1;
        onProgress?.(
          `수집 진행 중 (${completedSources}/${dueSources.length} 출처 완료 · 수집 ${itemsFetched}건 · 신규 ${articlesQueued}건 · 기간경과 ${staleSkipped}건)...`,
        );
      }
    });

    const deliveryState: TickDeliveryState = {
      blocked: false,
      blockedReason: null,
      blockedRetryAfterMs: null,
      consecutiveFailures: 0,
    };

    let articlesAnalyzed = 0;
    let messagesSent = 0;
    let deliveriesRetried = 0;
    let deliveriesQueued = 0;
    let deliveriesFailed = 0;
    let heldUnverified = 0;
    let authPaused = false;

    if (!explicitSourceIds || explicitSourceIds.length === 0) {
      const drained = await this.drainDeliverableIncidents(deliveryState, onProgress);
      messagesSent += drained.sent;
      deliveriesRetried += drained.sent;
      deliveriesFailed += drained.failed;
    }

    staleSkipped += this.repository.expireStalePendingArticles(this.options.maxArticleAgeHours);

    const pending = this.repository.getPendingArticles(
      this.options.maxAnalyzePerTick,
      explicitSourceIds,
    );

    if (pending.length > 0) {
      onProgress?.(
        `수집 완료 (${dueSources.length}개 출처). 대기 기사 ${pending.length}건 LLM 분석을 시작합니다...`,
      );
      const health = await this.llmAnalyzer.healthCheck();
      if (!health.ok || !health.oauth) {
        authPaused = true;
        this.logger.error('Codex gateway unavailable or OAuth required', {
          ok: health.ok,
          oauth: health.oauth,
          detail: health.detail,
        });
        if (!this.authAlertSent && !this.options.dryRun) {
          this.authAlertSent = true;
          await this.safeAlert(
            '[게이트웨이 점검 필요] codex-gateway OAuth 세션 또는 서버 상태를 확인해 주세요. 신규 기사는 SQLite 대기열에 안전하게 보관 중입니다.',
          );
        }
      } else {
        this.authAlertSent = false;

        for (const record of pending) {
          try {
            if (!isWithinFreshnessWindow(record.article.publishedAt, this.options.maxArticleAgeHours)) {
              this.repository.updateArticleStatus(record.id, 'dropped');
              staleSkipped += 1;
              continue;
            }

            const existingBeforeLlm = findMatchingIncident(this.repository, record.article);
            const allowBeforeLlmAutoSkip =
              record.article.sourceTier !== 'official' &&
              !(
                existingBeforeLlm &&
                existingBeforeLlm.incident.telegramMessageId !== null &&
                hasEscalationSignal(record.article)
              );
            if (existingBeforeLlm && allowBeforeLlmAutoSkip) {
              this.repository.linkArticleToIncident(
                existingBeforeLlm.incident.id,
                record.id,
                existingBeforeLlm.similarity,
              );
              this.repository.updateArticleStatus(record.id, 'duplicate');
              duplicatesSkipped += 1;
              continue;
            }

            const personalization = this.memoryStore?.read('USER');
            const recentIncidents = buildDedupCandidateShortlist(this.repository, record.article);
            const analysis = await this.llmAnalyzer.analyze(record.article, {
              personalization,
              recentIncidents,
            });
            articlesAnalyzed += 1;
            onProgress?.(
              `LLM 분석 진행 중 (${articlesAnalyzed}/${pending.length}건 완료 · 발송 ${messagesSent}건)...`,
            );

            if (analysis.isStaleRehash) {
              if (analysis.duplicateOfIncidentId !== null) {
                const matchedStale = this.repository.getIncidentById(
                  analysis.duplicateOfIncidentId,
                );
                if (matchedStale) {
                  this.repository.linkArticleToIncident(matchedStale.id, record.id, 0.98);
                  this.repository.updateArticleStatus(record.id, 'duplicate');
                  duplicatesSkipped += 1;
                  continue;
                }
              }
              this.repository.updateArticleStatus(record.id, 'dropped');
              staleSkipped += 1;
              continue;
            }

            const dispatchDecision = decideInitialDispatch(analysis, {
              minSeverityKr: this.options.minSeverityKr,
              minSeverityGlobal: this.options.minSeverityGlobal,
            });
            if (dispatchDecision === null) {
              this.repository.updateArticleStatus(record.id, 'dropped');
              continue;
            }

            const matched = findMatchingIncidentAfterAnalysis(
              this.repository,
              record.article,
              analysis,
            );

            if (matched) {
              this.repository.linkArticleToIncident(
                matched.incident.id,
                record.id,
                matched.similarity,
              );

              if (matched.incident.telegramMessageId === null) {
                const upgradedSeverity = Math.max(matched.incident.severity, analysis.severity);
                const upgradedVerification =
                  analysis.verification === 'official'
                    ? 'official'
                    : matched.incident.verification;
                const nextState =
                  dispatchDecision === 'sent' &&
                  (matched.incident.dispatchState === 'low_severity' ||
                    matched.incident.dispatchState === 'held_unverified')
                    ? 'queued'
                    : matched.incident.dispatchState;

                this.repository.updateIncidentAfterDispatch(
                  matched.incident.id,
                  nextState,
                  null,
                  upgradedSeverity,
                  upgradedVerification,
                );
                if (nextState === 'queued' && matched.incident.dispatchState !== 'queued') {
                  this.repository.updateIncidentDeliveryFailure(
                    matched.incident.id,
                    matched.incident.deliveryAttempts,
                    null,
                    '심각도·공식 확인 상향으로 발송 대기',
                    'queued',
                  );
                }
                this.repository.updateArticleStatus(record.id, 'duplicate');
                duplicatesSkipped += 1;
                continue;
              }

              const willFollowUp =
                dispatchDecision === 'sent' &&
                !deliveryState.blocked &&
                shouldSendFollowUp(matched.incident, analysis) &&
                this.repository.countSentLastHour() < this.options.maxMessagesPerHour;

              this.repository.updateArticleStatus(
                record.id,
                willFollowUp ? 'summarized' : 'duplicate',
              );

              if (!willFollowUp) {
                duplicatesSkipped += 1;
                continue;
              }

              const followUpRes = await this.dispatchMessage({
                incidentId: matched.incident.id,
                headline: analysis.headline,
                summaryLines: analysis.summaryLines,
                region: analysis.region,
                category: analysis.category,
                severity: analysis.severity,
                verification: analysis.verification,
                cves: analysis.cves,
                tags: analysis.tags,
                sourceName: record.article.sourceName,
                sourceUrl: record.article.canonicalUrl,
                publishedAt: record.article.publishedAt,
                replyToMessageId: matched.incident.telegramMessageId,
                isUpdate: true,
              });
              if (followUpRes.ok) {
                this.repository.updateIncidentAfterDispatch(
                  matched.incident.id,
                  'sent',
                  matched.incident.telegramMessageId,
                  Math.max(matched.incident.severity, analysis.severity),
                  analysis.verification,
                );
                this.clearDeliveryAlertState();
                deliveryState.consecutiveFailures = 0;
                messagesSent += 1;
              } else {
                deliveriesFailed += 1;
                await this.handleDeliveryFailure(
                  followUpRes.error,
                  followUpRes.errorMessage,
                  deliveryState,
                );
              }
              continue;
            }

            const initialState = dispatchDecision === 'sent' ? 'queued' : dispatchDecision;
            const incidentId = this.repository.createIncident(
              analysis,
              record.article,
              record.id,
              initialState,
            );
            this.repository.updateArticleStatus(record.id, 'summarized');

            if (dispatchDecision === 'held_unverified') {
              heldUnverified += 1;
              continue;
            }

            if (dispatchDecision !== 'sent') {
              continue;
            }

            if (deliveryState.blocked) {
              const delayMs =
                deliveryState.blockedRetryAfterMs ?? this.computeDeliveryRetryDelayMs(1, null);
              this.repository.updateIncidentDeliveryFailure(
                incidentId,
                0,
                new Date(Date.now() + delayMs).toISOString(),
                deliveryState.blockedReason ?? '채널 발송 일시 중단으로 대기열 보관',
                'queued',
              );
              deliveriesQueued += 1;
              continue;
            }

            if (this.repository.countSentLastHour() >= this.options.maxMessagesPerHour) {
              this.repository.updateIncidentDeliveryFailure(
                incidentId,
                0,
                null,
                `시간당 발송 한도(${this.options.maxMessagesPerHour}건) 도달로 대기`,
                'queued',
              );
              deliveriesQueued += 1;
              continue;
            }

            const sendRes = await this.dispatchMessage({
              incidentId,
              headline: analysis.headline,
              summaryLines: analysis.summaryLines,
              region: analysis.region,
              category: analysis.category,
              severity: analysis.severity,
              verification: analysis.verification,
              cves: analysis.cves,
              tags: analysis.tags,
              sourceName: record.article.sourceName,
              sourceUrl: record.article.canonicalUrl,
              publishedAt: record.article.publishedAt,
              replyToMessageId: null,
              isUpdate: false,
            });
            if (sendRes.ok) {
              this.repository.updateIncidentAfterDispatch(incidentId, 'sent', sendRes.messageId);
              this.clearDeliveryAlertState();
              deliveryState.consecutiveFailures = 0;
              messagesSent += 1;
            } else {
              const delayMs = this.computeDeliveryRetryDelayMs(1, sendRes.error);
              this.repository.updateIncidentDeliveryFailure(
                incidentId,
                1,
                new Date(Date.now() + delayMs).toISOString(),
                sendRes.errorMessage,
                'failed',
              );
              deliveriesFailed += 1;
              await this.handleDeliveryFailure(
                sendRes.error,
                sendRes.errorMessage,
                deliveryState,
              );
            }
          } catch (err) {
            if (err instanceof GatewayAuthError) {
              authPaused = true;
              this.logger.error('Codex gateway auth error, pausing LLM batch', {
                statusCode: err.statusCode,
                error: err.message,
              });
              if (!this.authAlertSent && !this.options.dryRun) {
                this.authAlertSent = true;
                await this.safeAlert(
                  `[게이트웨이 인증 오류] codex-gateway 응답 코드 ${err.statusCode}. API 키 또는 OAuth 로그인을 확인해 주세요.`,
                );
              }
              break;
            }

            if (err instanceof GatewayTemporaryError) {
              this.logger.warn('Temporary gateway error, keeping article pending', {
                articleId: record.id,
                error: err.message,
              });
              continue;
            }

            this.repository.updateArticleStatus(record.id, 'failed');
            this.logger.error('Article analysis failed', {
              articleId: record.id,
              error: err instanceof Error ? err.message : String(err),
            });
          }
        }
      }
    }

    if (
      (!explicitSourceIds || explicitSourceIds.length === 0) &&
      !deliveryState.blocked &&
      this.repository.countSentLastHour() < this.options.maxMessagesPerHour
    ) {
      const postDrained = await this.drainDeliverableIncidents(deliveryState, onProgress);
      messagesSent += postDrained.sent;
      deliveriesRetried += postDrained.sent;
      deliveriesFailed += postDrained.failed;
    }

    if (tickNumber > 0 && tickNumber % 288 === 0) {
      this.repository.pruneOldBodies(30);
    }

    return {
      sourcesPolled: dueSources.length,
      itemsFetched,
      articlesQueued,
      duplicatesSkipped,
      staleSkipped,
      articlesAnalyzed,
      messagesSent,
      deliveriesRetried,
      deliveriesQueued,
      deliveriesFailed,
      heldUnverified,
      authPaused,
    };
  }

  private async drainDeliverableIncidents(
    deliveryState: TickDeliveryState,
    onProgress?: (statusText: string) => void,
  ): Promise<{ sent: number; failed: number }> {
    const expiredCount = this.expireStaleDeliveries();
    if (expiredCount > 0) {
      this.logger.info('Expired stale queued/failed deliveries', { expiredCount });
    }

    const remaining = this.options.maxMessagesPerHour - this.repository.countSentLastHour();
    if (remaining <= 0 || deliveryState.blocked) {
      return { sent: 0, failed: 0 };
    }

    const maxAgeHours = Math.max(this.options.maxArticleAgeHours, 48);
    const deliverables = this.repository.listDeliverableIncidents(
      remaining,
      maxAgeHours,
      MAX_AUTO_DELIVERY_ATTEMPTS,
      false,
    );

    if (deliverables.length === 0) {
      return { sent: 0, failed: 0 };
    }

    onProgress?.(`미발송 대기 사건 ${deliverables.length}건 자동 재발송을 시도합니다...`);

    let sent = 0;
    let failed = 0;

    for (const incident of deliverables) {
      if (deliveryState.blocked) {
        break;
      }
      if (this.repository.countSentLastHour() >= this.options.maxMessagesPerHour) {
        break;
      }

      const alreadySentDuplicate = findSentDuplicateForQueuedIncident(this.repository, incident);
      if (alreadySentDuplicate) {
        this.repository.updateIncidentAfterDispatch(incident.id, 'low_severity', null);
        this.logger.info('Suppressed queued incident duplicate of already sent alert', {
          incidentId: incident.id,
          duplicateOf: alreadySentDuplicate.id,
        });
        continue;
      }

      const payload = this.buildPayloadFromStoredIncident(incident);
      const res = await this.dispatchMessage(payload);
      if (res.ok) {
        this.repository.updateIncidentAfterDispatch(incident.id, 'sent', res.messageId);
        this.clearDeliveryAlertState();
        deliveryState.consecutiveFailures = 0;
        sent += 1;
      } else {
        const nextAttempts = incident.deliveryAttempts + 1;
        const delayMs = this.computeDeliveryRetryDelayMs(nextAttempts, res.error);
        this.repository.updateIncidentDeliveryFailure(
          incident.id,
          nextAttempts,
          new Date(Date.now() + delayMs).toISOString(),
          res.errorMessage,
          'failed',
        );
        failed += 1;
        await this.handleDeliveryFailure(res.error, res.errorMessage, deliveryState);
      }
    }

    return { sent, failed };
  }

  private buildPayloadFromStoredIncident(incident: StoredIncident): NotificationPayload {
    const detail = this.repository.getIncidentDetail(incident.id);
    const firstArticle = detail?.articles[0];
    return {
      incidentId: incident.id,
      headline: incident.headline,
      summaryLines: incident.summaryLines,
      region: incident.region,
      category: incident.category,
      severity: incident.severity,
      verification: incident.verification,
      cves: incident.cves,
      tags: incident.tags.length > 0 ? incident.tags : [incident.category.replace('/', '_')],
      sourceName: firstArticle?.sourceName ?? '보안 뉴스',
      sourceUrl: firstArticle?.canonicalUrl ?? incident.sourceUrls[0] ?? 'https://www.boho.or.kr',
      publishedAt: firstArticle?.publishedAt ?? incident.firstSeenAt,
      replyToMessageId: null,
      isUpdate: false,
    };
  }

  private computeDeliveryRetryDelayMs(attempts: number, err: unknown): number {
    if (this.options.disableDeliveryBackoff) {
      return 0;
    }
    if (err instanceof TelegramDeliveryError && err.retryAfterMs !== null) {
      return Math.max(err.retryAfterMs, 60_000);
    }
    const idx = Math.min(Math.max(attempts - 1, 0), TRANSIENT_DELIVERY_RETRY_MINUTES.length - 1);
    const isPermanentChannelError =
      err instanceof TelegramDeliveryError && !err.retryable && err.channelWide;
    const schedule = isPermanentChannelError
      ? PERMANENT_DELIVERY_RETRY_MINUTES
      : TRANSIENT_DELIVERY_RETRY_MINUTES;
    return (schedule[idx] ?? 60) * 60 * 1000;
  }

  private async dispatchMessage(
    payload: NotificationPayload,
  ): Promise<
    { ok: true; messageId: number } | { ok: false; error: unknown; errorMessage: string }
  > {
    try {
      const res = await this.notifier.publishIncident(payload);
      this.repository.recordDelivery(
        payload.incidentId,
        res.messageId,
        payload.replyToMessageId !== null,
        'sent',
        null,
      );
      return { ok: true, messageId: res.messageId };
    } catch (err) {
      const errorMessage = (err instanceof Error ? err.message : String(err)).slice(0, 300);
      this.repository.recordDelivery(
        payload.incidentId,
        null,
        payload.replyToMessageId !== null,
        'failed',
        errorMessage,
      );
      this.logger.error('Telegram publish failed', {
        incidentId: payload.incidentId,
        error: errorMessage,
      });
      return { ok: false, error: err, errorMessage };
    }
  }

  private async handleDeliveryFailure(
    err: unknown,
    errorMessage: string,
    deliveryState: TickDeliveryState,
  ): Promise<void> {
    deliveryState.consecutiveFailures += 1;
    const isChannelWide =
      (err instanceof TelegramDeliveryError && err.channelWide) ||
      deliveryState.consecutiveFailures >= 2;

    if (isChannelWide) {
      deliveryState.blocked = true;
      deliveryState.blockedReason = errorMessage;
      deliveryState.blockedRetryAfterMs =
        err instanceof TelegramDeliveryError ? err.retryAfterMs : null;
    }

    await this.alertDeliveryFailureIfNeeded(errorMessage, normalizeDeliveryAlertSignature(err));
  }

  private async alertDeliveryFailureIfNeeded(
    errorMessage: string,
    signature: string,
  ): Promise<void> {
    if (this.options.dryRun) {
      return;
    }

    const nowMs = Date.now();
    const prevAt = this.repository.getAppState(APP_STATE_DELIVERY_ALERT_AT);
    const prevSig = this.repository.getAppState(APP_STATE_DELIVERY_ALERT_SIG);
    const prevMs = prevAt ? Date.parse(prevAt) : Number.NaN;
    const withinCooldown =
      !Number.isNaN(prevMs) && nowMs - prevMs < DELIVERY_ALERT_COOLDOWN_MS && prevSig === signature;

    if (withinCooldown) {
      return;
    }

    this.repository.setAppState(APP_STATE_DELIVERY_ALERT_AT, new Date(nowMs).toISOString());
    this.repository.setAppState(APP_STATE_DELIVERY_ALERT_SIG, signature);

    await this.safeAlert(
      `[채널 발송 점검] 공개 채널 발송이 실패했습니다 (원인: ${errorMessage}). 미발송 사건은 대기열에 보관되며 복구 시 자동 재발송됩니다. /status 또는 /failed 로 상세 원인을 확인해 주세요.`,
    );
  }

  private clearDeliveryAlertState(): void {
    this.repository.deleteAppState(APP_STATE_DELIVERY_ALERT_AT);
    this.repository.deleteAppState(APP_STATE_DELIVERY_ALERT_SIG);
  }

  private async safeAlert(message: string): Promise<void> {
    try {
      await this.notifier.sendOperationalAlert(message);
    } catch (err) {
      this.logger.error('Operational alert failed', {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
}
