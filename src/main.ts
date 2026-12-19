import { writeFileSync } from 'node:fs';
import { SyncNewsUseCase } from './application/sync-news.usecase.js';
import { loadAppConfig } from './infrastructure/config/env.js';
import { DEFAULT_SOURCES } from './infrastructure/config/sources.js';
import { HtmlBodyExtractor } from './infrastructure/crawlers/body-extractor.js';
import { HtmlBoardSourceFetcher } from './infrastructure/crawlers/html-board-fetcher.js';
import { JsonFeedSourceFetcher } from './infrastructure/crawlers/json-feed-fetcher.js';
import { NaverHtmlSourceFetcher } from './infrastructure/crawlers/naver-html-fetcher.js';
import { RssSourceFetcher } from './infrastructure/crawlers/rss-fetcher.js';
import { CodexGatewayAnalyzer } from './infrastructure/llm/codex-gateway.analyzer.js';
import { ConsoleLogger } from './infrastructure/logging/console-logger.js';
import { SqliteNewsRepository } from './infrastructure/persistence/sqlite-news.repository.js';
import { DryRunNotifier, TelegramNotifier } from './infrastructure/telegram/telegram.notifier.js';

const HEARTBEAT_PATH = '/tmp/crawler-heartbeat';

function writeHeartbeat(): void {
  try {
    writeFileSync(HEARTBEAT_PATH, String(Date.now()));
  } catch {
    return;
  }
}

async function main(): Promise<void> {
  const logger = new ConsoleLogger();
  const config = loadAppConfig();
  const pollIntervalMs = config.pollIntervalMinutes * 60 * 1000;
  const repository = new SqliteNewsRepository(config.sqliteDbPath);
  writeHeartbeat();

  const notifier = config.dryRun
    ? new DryRunNotifier()
    : new TelegramNotifier({
        botToken: config.telegramBotToken,
        chatId: config.telegramChatId,
        quietStartHourKst: config.telegramQuietStartHourKst,
        quietEndHourKst: config.telegramQuietEndHourKst,
      });

  const llmAnalyzer = new CodexGatewayAnalyzer({
    baseUrl: config.codexGatewayUrl,
    apiKey: config.codexGatewayApiKey,
    preferredModel: config.codexModel,
    reasoningEffort: config.codexReasoningEffort,
    requestTimeoutMs: config.codexRequestTimeoutMs,
  });

  const useCase = new SyncNewsUseCase({
    repository,
    fetchers: [
      new RssSourceFetcher(),
      new NaverHtmlSourceFetcher(),
      new HtmlBoardSourceFetcher(),
      new JsonFeedSourceFetcher(),
    ],
    bodyExtractor: new HtmlBodyExtractor(),
    llmAnalyzer,
    notifier,
    logger,
    options: {
      sources: DEFAULT_SOURCES,
      maxAnalyzePerTick: config.maxAnalyzePerTick,
      maxMessagesPerHour: config.telegramMaxMessagesPerHour,
      minSeverityKr: config.minSeverityKr,
      minSeverityGlobal: config.minSeverityGlobal,
      dryRun: config.dryRun,
    },
  });

  let stopped = false;
  let timer: NodeJS.Timeout | null = null;
  let wakeSleep: (() => void) | null = null;
  let tickNumber = 0;

  const shutdown = (): void => {
    if (stopped) {
      return;
    }
    stopped = true;
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    if (wakeSleep) {
      wakeSleep();
      wakeSleep = null;
    }
    logger.info('Shutting down scheduler');
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  const runTick = async (): Promise<void> => {
    const currentTick = tickNumber;
    tickNumber += 1;
    const startedAt = Date.now();
    try {
      const stats = await useCase.executeTick(currentTick);
      logger.info('Sync tick completed', {
        tick: currentTick,
        durationMs: Date.now() - startedAt,
        ...stats,
      });
    } catch (err) {
      logger.error('Unexpected tick error', {
        tick: currentTick,
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      writeHeartbeat();
    }
  };

  try {
    if (config.runOnce) {
      await runTick();
      return;
    }

    logger.info('Starting security news crawler', {
      sources: DEFAULT_SOURCES.length,
      pollIntervalMinutes: config.pollIntervalMinutes,
      sqliteDbPath: config.sqliteDbPath,
      codexGatewayUrl: config.codexGatewayUrl,
      codexModel: config.codexModel ?? 'auto',
    });

    while (!stopped) {
      await runTick();
      if (stopped) {
        break;
      }
      await new Promise<void>((resolve) => {
        wakeSleep = resolve;
        timer = setTimeout(() => {
          timer = null;
          wakeSleep = null;
          resolve();
        }, pollIntervalMs);
      });
    }
  } finally {
    repository.close();
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
