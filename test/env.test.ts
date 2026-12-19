import assert from 'node:assert/strict';
import test from 'node:test';
import { parseAppConfig } from '../src/infrastructure/config/env.js';

test('parseAppConfig accepts remote VM gateway URL, explicit model, and full operational settings', () => {
  const config = parseAppConfig({
    CODEX_GATEWAY_URL: 'http://192.168.10.25:8080/',
    CODEX_GATEWAY_API_KEY: 'cg_vm_secret_key',
    CODEX_MODEL: 'gpt-5.4-codex',
    CODEX_REASONING_EFFORT: 'medium',
    CODEX_REQUEST_TIMEOUT_MS: '60000',
    TELEGRAM_BOT_TOKEN: '123:abc',
    TELEGRAM_CHAT_ID: '@sec_news',
    TELEGRAM_MAX_MESSAGES_PER_HOUR: '20',
    TELEGRAM_QUIET_START_HOUR_KST: '22',
    TELEGRAM_QUIET_END_HOUR_KST: '6',
    POLL_INTERVAL_MINUTES: '5',
    MAX_ANALYZE_PER_TICK: '15',
    MIN_SEVERITY_KR: '6',
    MIN_SEVERITY_GLOBAL: '8',
    SQLITE_DB_PATH: './data/custom.db',
  });

  assert.equal(config.codexGatewayUrl, 'http://192.168.10.25:8080');
  assert.equal(config.codexModel, 'gpt-5.4-codex');
  assert.equal(config.codexReasoningEffort, 'medium');
  assert.equal(config.codexRequestTimeoutMs, 60000);
  assert.equal(config.telegramMaxMessagesPerHour, 20);
  assert.equal(config.telegramQuietStartHourKst, 22);
  assert.equal(config.telegramQuietEndHourKst, 6);
  assert.equal(config.pollIntervalMinutes, 5);
  assert.equal(config.maxAnalyzePerTick, 15);
  assert.equal(config.minSeverityKr, 6);
  assert.equal(config.minSeverityGlobal, 8);
  assert.equal(config.sqliteDbPath, './data/custom.db');
});

test('parseAppConfig falls back to defaults when optional env values are blank strings', () => {
  const config = parseAppConfig(
    {
      CODEX_GATEWAY_URL: 'http://100.64.0.12:8080',
      CODEX_GATEWAY_API_KEY: 'cg_vm_key',
      CODEX_MODEL: '   ',
      CODEX_REASONING_EFFORT: '',
      POLL_INTERVAL_MINUTES: '',
      SQLITE_DB_PATH: '',
    },
    ['--dry-run'],
  );

  assert.equal(config.codexGatewayUrl, 'http://100.64.0.12:8080');
  assert.equal(config.codexModel, null);
  assert.equal(config.codexReasoningEffort, 'low');
  assert.equal(config.pollIntervalMinutes, 5);
  assert.equal(config.sqliteDbPath, './data/news.db');
  assert.equal(config.dryRun, true);
  assert.equal(config.runOnce, true);
});

test('parseAppConfig rejects non-HTTP gateway URLs and out-of-range thresholds', () => {
  assert.throws(() =>
    parseAppConfig({
      CODEX_GATEWAY_URL: 'ftp://192.168.0.10:8080',
      CODEX_GATEWAY_API_KEY: 'cg_key',
      TELEGRAM_BOT_TOKEN: '123:abc',
      TELEGRAM_CHAT_ID: '@sec',
    }),
  );

  assert.throws(() =>
    parseAppConfig({
      CODEX_GATEWAY_URL: 'http://192.168.0.10:8080',
      CODEX_GATEWAY_API_KEY: 'cg_key',
      TELEGRAM_BOT_TOKEN: '123:abc',
      TELEGRAM_CHAT_ID: '@sec',
      MIN_SEVERITY_KR: '15',
    }),
  );
});
