import { isWithinFreshnessWindow } from '../domain/dates.js';
import type { ExtractedArticle, SourceConfig } from '../domain/entities.js';
import { GatewayAuthError, GatewayTemporaryError } from '../domain/errors.js';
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
  decideInitialDispatch,
  findMatchingIncident,
  findMatchingIncidentAfterAnalysis,
  shouldSendFollowUp,
} from './dedup-policy.js';

const SOURCE_ALERT_THRESHOLD = 5;
const SOURCE_ALERT_COOLDOWN_MS = 24 * 3600 * 1000;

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

function shouldSendSourceAlert(failCount: number, lastAlertedAt: string | null | undefined, nowMs: number): boolean {
  if (failCount < SOURCE_ALERT_THRESHOLD) {
    return false;
  }
  if (!lastAlertedAt) {
    return true;
  }
  const prevMs = Date.parse(lastAlertedAt);
  return Number.isNaN(prevMs) || nowMs - prevMs >= SOURCE_ALERT_COOLDOWN_MS;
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
}

export interface SyncTickStats {
  readonly sourcesPolled: number;
  readonly itemsFetched: number;
  readonly articlesQueued: number;
  readonly duplicatesSkipped: number;
  readonly staleSkipped: number;
  readonly articlesAnalyzed: number;
  readonly messagesSent: number;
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
    };
  }

  isBusy(): boolean {
    return this.running;
  }

  async executeNow(
    sourceIds?: readonly string[],
    onProgress?: (statusText: string) => void,
  ): Promise<SyncTickStats> {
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

      return await this.runLocked(0, sourceIds, onProgress);
    } finally {
      resolveTurn();
    }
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
        heldUnverified: 0,
        authPaused: false,
        skippedBusy: true,
      };
    }

    return this.runLocked(tickNumber, explicitSourceIds, onProgress);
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

          if (!isWithinFreshnessWindow(item.publishedAt, this.options.maxArticleAgeHours)) {
            staleSkipped += 1;
            continue;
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

          const finalPublishedAt = extractedData.publishedAt ?? item.publishedAt;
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
            publishedAt: finalPublishedAt,
            extractedCves,
            tokens,
          };

          if (!isWithinFreshnessWindow(finalPublishedAt, this.options.maxArticleAgeHours)) {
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

          if (this.repository.hasContentHash(contentHash, 72)) {
            this.repository.insertArticle(article, 'duplicate');
            duplicatesSkipped += 1;
            continue;
          }

          const preMatch = findMatchingIncident(this.repository, article);
          if (preMatch && article.sourceTier !== 'official') {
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

    const pending = this.repository.getPendingArticles(
      this.options.maxAnalyzePerTick,
      explicitSourceIds,
    );
    let articlesAnalyzed = 0;
    let messagesSent = 0;
    let heldUnverified = 0;
    let authPaused = false;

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
            const existingBeforeLlm = findMatchingIncident(this.repository, record.article);
            if (existingBeforeLlm && record.article.sourceTier !== 'official') {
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
            const recentIncidents = this.repository.listRecentIncidentDigests(72, 25);
            const analysis = await this.llmAnalyzer.analyze(record.article, {
              personalization,
              recentIncidents,
            });
            articlesAnalyzed += 1;
            onProgress?.(
              `LLM 분석 진행 중 (${articlesAnalyzed}/${pending.length}건 완료 · 발송 ${messagesSent}건)...`,
            );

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
              const willFollowUp =
                dispatchDecision === 'sent' &&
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

              const sent = await this.dispatchMessage({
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
              if (sent !== null) {
                this.repository.updateIncidentAfterDispatch(
                  matched.incident.id,
                  'sent',
                  matched.incident.telegramMessageId,
                  Math.max(matched.incident.severity, analysis.severity),
                  analysis.verification,
                );
                messagesSent += 1;
              }
              continue;
            }

            const initialState = dispatchDecision === 'sent' ? 'low_severity' : dispatchDecision;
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

            if (
              dispatchDecision === 'sent' &&
              this.repository.countSentLastHour() < this.options.maxMessagesPerHour
            ) {
              const sentMessageId = await this.dispatchMessage({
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
              if (sentMessageId !== null) {
                this.repository.updateIncidentAfterDispatch(
                  incidentId,
                  'sent',
                  sentMessageId,
                );
                messagesSent += 1;
              } else {
                this.repository.updateIncidentAfterDispatch(incidentId, 'failed', null);
              }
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
      heldUnverified,
      authPaused,
    };
  }

  private async dispatchMessage(payload: Parameters<Notifier['publishIncident']>[0]): Promise<number | null> {
    try {
      const res = await this.notifier.publishIncident(payload);
      this.repository.recordDelivery(
        payload.incidentId,
        res.messageId,
        payload.replyToMessageId !== null,
        'sent',
        null,
      );
      return res.messageId;
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : String(err);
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
      return null;
    }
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
