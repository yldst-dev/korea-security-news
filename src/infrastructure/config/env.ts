import { existsSync } from 'node:fs';
import { z } from 'zod';

export type CodexReasoningEffort = 'none' | 'low' | 'medium' | 'high';

export interface AppConfig {
  readonly codexGatewayUrl: string;
  readonly codexGatewayApiKey: string;
  readonly codexModel: string | null;
  readonly codexReasoningEffort: CodexReasoningEffort;
  readonly codexRequestTimeoutMs: number;
  readonly telegramBotToken: string;
  readonly telegramChatId: string;
  readonly telegramAdminChatId: string | null;
  readonly telegramMaxMessagesPerHour: number;
  readonly telegramQuietStartHourKst: number;
  readonly telegramQuietEndHourKst: number;
  readonly pollIntervalMinutes: number;
  readonly maxAnalyzePerTick: number;
  readonly maxArticleAgeHours: number;
  readonly minSeverityKr: number;
  readonly minSeverityGlobal: number;
  readonly sqliteDbPath: string;
  readonly dryRun: boolean;
  readonly runOnce: boolean;
}

function emptyToUndefined(value: unknown): unknown {
  if (typeof value === 'string' && value.trim() === '') {
    return undefined;
  }
  return value;
}

const httpUrlSchema = z
  .string()
  .trim()
  .url()
  .refine(
    (val) => {
      const protocol = new URL(val).protocol;
      return protocol === 'http:' || protocol === 'https:';
    },
    { message: 'CODEX_GATEWAY_URL must start with http:// or https://' },
  );

const envSchema = z.object({
  CODEX_GATEWAY_URL: z.preprocess(emptyToUndefined, httpUrlSchema.default('http://127.0.0.1:8080')),
  CODEX_GATEWAY_API_KEY: z.preprocess(emptyToUndefined, z.string().trim().min(1)),
  CODEX_MODEL: z.preprocess(emptyToUndefined, z.string().trim().min(1).optional()),
  CODEX_REASONING_EFFORT: z.preprocess(
    emptyToUndefined,
    z.enum(['none', 'low', 'medium', 'high']).default('low'),
  ),
  CODEX_REQUEST_TIMEOUT_MS: z.preprocess(
    emptyToUndefined,
    z.coerce.number().int().min(5000).max(180000).default(45000),
  ),
  TELEGRAM_BOT_TOKEN: z.preprocess(emptyToUndefined, z.string().trim().optional()),
  TELEGRAM_CHAT_ID: z.preprocess(emptyToUndefined, z.string().trim().optional()),
  TELEGRAM_ADMIN_CHAT_ID: z.preprocess(emptyToUndefined, z.string().trim().optional()),
  TELEGRAM_MAX_MESSAGES_PER_HOUR: z.preprocess(
    emptyToUndefined,
    z.coerce.number().int().min(1).max(60).default(12),
  ),
  TELEGRAM_QUIET_START_HOUR_KST: z.preprocess(
    emptyToUndefined,
    z.coerce.number().int().min(0).max(23).default(23),
  ),
  TELEGRAM_QUIET_END_HOUR_KST: z.preprocess(
    emptyToUndefined,
    z.coerce.number().int().min(0).max(23).default(7),
  ),
  POLL_INTERVAL_MINUTES: z.preprocess(
    emptyToUndefined,
    z.coerce.number().int().min(1).max(60).default(5),
  ),
  MAX_ANALYZE_PER_TICK: z.preprocess(
    emptyToUndefined,
    z.coerce.number().int().min(1).max(50).default(10),
  ),
  MAX_ARTICLE_AGE_HOURS: z.preprocess(
    emptyToUndefined,
    z.coerce.number().int().min(1).max(168).default(24),
  ),
  MIN_SEVERITY_KR: z.preprocess(
    emptyToUndefined,
    z.coerce.number().int().min(1).max(10).default(5),
  ),
  MIN_SEVERITY_GLOBAL: z.preprocess(
    emptyToUndefined,
    z.coerce.number().int().min(1).max(10).default(7),
  ),
  SQLITE_DB_PATH: z.preprocess(emptyToUndefined, z.string().trim().min(1).default('./data/news.db')),
});

export function parseAppConfig(
  rawEnv: Record<string, string | undefined>,
  argv: readonly string[] = [],
): AppConfig {
  const dryRun = argv.includes('--dry-run');
  const runOnce = argv.includes('--once') || dryRun;

  const parsed = envSchema.parse(rawEnv);

  const telegramBotToken = parsed.TELEGRAM_BOT_TOKEN ?? '';
  const telegramChatId = parsed.TELEGRAM_CHAT_ID ?? '';

  if (!dryRun && (!telegramBotToken || !telegramChatId)) {
    throw new Error(
      'TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are required unless --dry-run is enabled',
    );
  }

  return {
    codexGatewayUrl: parsed.CODEX_GATEWAY_URL.replace(/\/+$/, ''),
    codexGatewayApiKey: parsed.CODEX_GATEWAY_API_KEY,
    codexModel: parsed.CODEX_MODEL ?? null,
    codexReasoningEffort: parsed.CODEX_REASONING_EFFORT,
    codexRequestTimeoutMs: parsed.CODEX_REQUEST_TIMEOUT_MS,
    telegramBotToken,
    telegramChatId,
    telegramAdminChatId: parsed.TELEGRAM_ADMIN_CHAT_ID ?? null,
    telegramMaxMessagesPerHour: parsed.TELEGRAM_MAX_MESSAGES_PER_HOUR,
    telegramQuietStartHourKst: parsed.TELEGRAM_QUIET_START_HOUR_KST,
    telegramQuietEndHourKst: parsed.TELEGRAM_QUIET_END_HOUR_KST,
    pollIntervalMinutes: parsed.POLL_INTERVAL_MINUTES,
    maxAnalyzePerTick: parsed.MAX_ANALYZE_PER_TICK,
    maxArticleAgeHours: parsed.MAX_ARTICLE_AGE_HOURS,
    minSeverityKr: parsed.MIN_SEVERITY_KR,
    minSeverityGlobal: parsed.MIN_SEVERITY_GLOBAL,
    sqliteDbPath: parsed.SQLITE_DB_PATH,
    dryRun,
    runOnce,
  };
}

export function loadAppConfig(argv: readonly string[] = process.argv.slice(2)): AppConfig {
  if (existsSync('.env')) {
    process.loadEnvFile('.env');
  }
  return parseAppConfig(process.env, argv);
}
