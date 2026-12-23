import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { AgentChatMessage, IncidentDetailRecord } from '../../domain/agent-types.js';
import type {
  ArticleStatus,
  DeliveryDiagnostics,
  DeliveryLogRecord,
  DispatchState,
  ExtractedArticle,
  IncidentCategory,
  IncidentRegion,
  PendingArticleRecord,
  RecentIncidentDigest,
  SecurityAnalysis,
  SourceRegion,
  SourceSyncState,
  SourceTier,
  StoredIncident,
  VerificationStatus,
} from '../../domain/entities.js';
import { tokenizeForSimilarity } from '../../domain/keywords.js';
import type { NewsRepository } from '../../domain/ports.js';

function sanitizeFtsToken(token: string): string | null {
  const cleaned = token.replace(/[^\p{L}\p{N}_]/gu, '').trim();
  if (cleaned.length < 2) {
    return null;
  }
  return `"${cleaned}"`;
}

function buildFtsMatchQuery(tokens: readonly string[]): string | null {
  const safeTokens: string[] = [];
  for (const token of tokens) {
    const safe = sanitizeFtsToken(token);
    if (safe) {
      safeTokens.push(safe);
    }
    if (safeTokens.length >= 16) {
      break;
    }
  }
  return safeTokens.length > 0 ? safeTokens.join(' OR ') : null;
}

function parseStringArray(raw: string | null | undefined): string[] {
  if (!raw) {
    return [];
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : [];
  } catch {
    return [];
  }
}

interface IncidentRow {
  id: number;
  headline: string;
  summary_lines_json: string;
  region: string;
  category: string;
  severity: number;
  verification: string;
  primary_cve: string | null;
  cves_json: string;
  tags_json: string | null;
  tokens_json: string;
  telegram_message_id: number | null;
  dispatch_state: string;
  delivery_attempts: number | null;
  next_retry_at: string | null;
  last_delivery_error: string | null;
  first_seen_at: string;
  last_updated_at: string;
}

interface PendingArticleRow {
  id: number;
  source_id: string;
  source_name: string;
  source_tier: string;
  source_region: string;
  canonical_url: string;
  title: string;
  normalized_title: string;
  body_text: string;
  content_hash: string;
  published_at: string;
  extracted_cves_json: string;
  tokens_json: string;
}

export class SqliteNewsRepository implements NewsRepository {
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.initialize();
  }

  private initialize(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS sources (
        source_id TEXT PRIMARY KEY,
        etag TEXT,
        last_modified TEXT,
        last_polled_at TEXT,
        fail_count INTEGER NOT NULL DEFAULT 0,
        cooldown_until TEXT,
        last_error TEXT,
        last_alerted_at TEXT
      );

      CREATE TABLE IF NOT EXISTS raw_articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_id TEXT NOT NULL,
        source_name TEXT NOT NULL,
        source_tier TEXT NOT NULL,
        source_region TEXT NOT NULL,
        canonical_url TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        normalized_title TEXT NOT NULL,
        body_text TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        published_at TEXT NOT NULL,
        fetched_at TEXT NOT NULL,
        extracted_cves_json TEXT NOT NULL,
        tokens_json TEXT NOT NULL,
        status TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_raw_articles_hash ON raw_articles(content_hash);
      CREATE INDEX IF NOT EXISTS idx_raw_articles_status ON raw_articles(status, fetched_at);

      CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        headline TEXT NOT NULL,
        summary_lines_json TEXT NOT NULL,
        region TEXT NOT NULL,
        category TEXT NOT NULL,
        severity INTEGER NOT NULL,
        verification TEXT NOT NULL,
        primary_cve TEXT,
        cves_json TEXT NOT NULL,
        tags_json TEXT NOT NULL DEFAULT '[]',
        tokens_json TEXT NOT NULL,
        telegram_message_id INTEGER,
        dispatch_state TEXT NOT NULL,
        delivery_attempts INTEGER NOT NULL DEFAULT 0,
        next_retry_at TEXT,
        last_delivery_error TEXT,
        first_seen_at TEXT NOT NULL,
        last_updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_incidents_cve ON incidents(primary_cve, first_seen_at);
      CREATE INDEX IF NOT EXISTS idx_incidents_seen ON incidents(first_seen_at);

      CREATE VIRTUAL TABLE IF NOT EXISTS incidents_fts USING fts5(
        incident_id UNINDEXED,
        search_text
      );

      CREATE TABLE IF NOT EXISTS incident_articles (
        incident_id INTEGER NOT NULL,
        article_id INTEGER NOT NULL,
        similarity REAL NOT NULL,
        linked_at TEXT NOT NULL,
        PRIMARY KEY (incident_id, article_id),
        FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE,
        FOREIGN KEY (article_id) REFERENCES raw_articles(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS delivery_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER NOT NULL,
        telegram_message_id INTEGER,
        is_reply INTEGER NOT NULL,
        status TEXT NOT NULL,
        error_message TEXT,
        sent_at TEXT NOT NULL,
        FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_delivery_sent_at ON delivery_logs(sent_at, status);
      CREATE INDEX IF NOT EXISTS idx_delivery_incident ON delivery_logs(incident_id, id DESC);

      CREATE TABLE IF NOT EXISTS app_state (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS agent_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        role TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_agent_messages_session ON agent_messages(session_id, id);
    `);

    this.ensureSourceColumns();
    this.ensureIncidentColumns();
  }

  private ensureSourceColumns(): void {
    const cols = this.db.prepare('PRAGMA table_info(sources)').all() as Array<{ name: string }>;
    const existing = new Set(cols.map((c) => c.name));
    if (!existing.has('cooldown_until')) {
      this.db.exec('ALTER TABLE sources ADD COLUMN cooldown_until TEXT');
    }
    if (!existing.has('last_error')) {
      this.db.exec('ALTER TABLE sources ADD COLUMN last_error TEXT');
    }
    if (!existing.has('last_alerted_at')) {
      this.db.exec('ALTER TABLE sources ADD COLUMN last_alerted_at TEXT');
    }
  }

  private ensureIncidentColumns(): void {
    const cols = this.db.prepare('PRAGMA table_info(incidents)').all() as Array<{ name: string }>;
    const existing = new Set(cols.map((c) => c.name));
    if (!existing.has('tags_json')) {
      this.db.exec("ALTER TABLE incidents ADD COLUMN tags_json TEXT NOT NULL DEFAULT '[]'");
    }
    if (!existing.has('delivery_attempts')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN delivery_attempts INTEGER NOT NULL DEFAULT 0');
    }
    if (!existing.has('next_retry_at')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN next_retry_at TEXT');
    }
    if (!existing.has('last_delivery_error')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN last_delivery_error TEXT');
    }
    this.db.exec(
      'CREATE INDEX IF NOT EXISTS idx_incidents_dispatch ON incidents(dispatch_state, next_retry_at, first_seen_at)',
    );
  }

  getSourceState(sourceId: string): SourceSyncState | null {
    const row = this.db
      .prepare(
        `SELECT source_id, etag, last_modified, last_polled_at, fail_count,
                cooldown_until, last_error, last_alerted_at
         FROM sources WHERE source_id = ?`,
      )
      .get(sourceId) as
      | {
          source_id: string;
          etag: string | null;
          last_modified: string | null;
          last_polled_at: string | null;
          fail_count: number;
          cooldown_until: string | null;
          last_error: string | null;
          last_alerted_at: string | null;
        }
      | undefined;

    if (!row) {
      return null;
    }

    return {
      sourceId: row.source_id,
      etag: row.etag,
      lastModified: row.last_modified,
      lastPolledAt: row.last_polled_at,
      failCount: row.fail_count,
      cooldownUntil: row.cooldown_until,
      lastError: row.last_error,
      lastAlertedAt: row.last_alerted_at,
    };
  }

  upsertSourceState(state: SourceSyncState): void {
    this.db
      .prepare(
        `INSERT INTO sources (
           source_id, etag, last_modified, last_polled_at, fail_count,
           cooldown_until, last_error, last_alerted_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(source_id) DO UPDATE SET
           etag = excluded.etag,
           last_modified = excluded.last_modified,
           last_polled_at = excluded.last_polled_at,
           fail_count = excluded.fail_count,
           cooldown_until = excluded.cooldown_until,
           last_error = excluded.last_error,
           last_alerted_at = excluded.last_alerted_at`,
      )
      .run(
        state.sourceId,
        state.etag,
        state.lastModified,
        state.lastPolledAt,
        state.failCount,
        state.cooldownUntil ?? null,
        state.lastError ?? null,
        state.lastAlertedAt ?? null,
      );
  }

  hasCanonicalUrl(canonicalUrl: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS hit FROM raw_articles WHERE canonical_url = ? LIMIT 1')
      .get(canonicalUrl);
    return row !== undefined;
  }

  hasContentHash(contentHash: string, withinHours: number): boolean {
    const cutoff = new Date(Date.now() - withinHours * 3600 * 1000).toISOString();
    const row = this.db
      .prepare(
        'SELECT 1 AS hit FROM raw_articles WHERE content_hash = ? AND fetched_at >= ? LIMIT 1',
      )
      .get(contentHash, cutoff);
    return row !== undefined;
  }

  insertArticle(article: ExtractedArticle, status: ArticleStatus): number {
    const nowIso = new Date().toISOString();
    const result = this.db
      .prepare(
        `INSERT OR IGNORE INTO raw_articles (
           source_id, source_name, source_tier, source_region,
           canonical_url, title, normalized_title, body_text,
           content_hash, published_at, fetched_at,
           extracted_cves_json, tokens_json, status
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        article.sourceId,
        article.sourceName,
        article.sourceTier,
        article.sourceRegion,
        article.canonicalUrl,
        article.title,
        article.normalizedTitle,
        article.body,
        article.contentHash,
        article.publishedAt,
        nowIso,
        JSON.stringify(article.extractedCves),
        JSON.stringify(article.tokens),
        status,
      );

    if (result.changes > 0) {
      return Number(result.lastInsertRowid);
    }

    const existing = this.db
      .prepare('SELECT id FROM raw_articles WHERE canonical_url = ? LIMIT 1')
      .get(article.canonicalUrl) as { id: number };
    return existing.id;
  }

  updateArticleStatus(articleId: number, status: ArticleStatus): void {
    this.db
      .prepare('UPDATE raw_articles SET status = ? WHERE id = ?')
      .run(status, articleId);
  }

  getPendingArticles(limit: number, sourceIds?: readonly string[]): PendingArticleRecord[] {
    let rows: PendingArticleRow[];
    if (sourceIds && sourceIds.length > 0) {
      const placeholders = sourceIds.map(() => '?').join(', ');
      rows = this.db
        .prepare(
          `SELECT id, source_id, source_name, source_tier, source_region,
                  canonical_url, title, normalized_title, body_text,
                  content_hash, published_at, extracted_cves_json, tokens_json
           FROM raw_articles
           WHERE status = 'pending' AND source_id IN (${placeholders})
           ORDER BY fetched_at ASC
           LIMIT ?`,
        )
        .all(...sourceIds, limit) as unknown as PendingArticleRow[];
    } else {
      rows = this.db
        .prepare(
          `SELECT id, source_id, source_name, source_tier, source_region,
                  canonical_url, title, normalized_title, body_text,
                  content_hash, published_at, extracted_cves_json, tokens_json
           FROM raw_articles
           WHERE status = 'pending'
           ORDER BY fetched_at ASC
           LIMIT ?`,
        )
        .all(limit) as unknown as PendingArticleRow[];
    }

    return rows.map((row) => ({
      id: row.id,
      article: {
        sourceId: row.source_id,
        sourceName: row.source_name,
        sourceTier: row.source_tier as SourceTier,
        sourceRegion: row.source_region as SourceRegion,
        canonicalUrl: row.canonical_url,
        title: row.title,
        normalizedTitle: row.normalized_title,
        body: row.body_text,
        contentHash: row.content_hash,
        publishedAt: row.published_at,
        extractedCves: JSON.parse(row.extracted_cves_json) as string[],
        tokens: JSON.parse(row.tokens_json) as string[],
      },
    }));
  }

  findRecentIncidentByCve(cve: string, withinDays: number): StoredIncident | null {
    const cutoff = new Date(Date.now() - withinDays * 86400 * 1000).toISOString();
    const upper = cve.toUpperCase();
    const row = this.db
      .prepare(
        `SELECT id, headline, summary_lines_json, region, category, severity,
                verification, primary_cve, cves_json, tags_json, tokens_json,
                telegram_message_id, dispatch_state, delivery_attempts,
                next_retry_at, last_delivery_error, first_seen_at, last_updated_at
         FROM incidents
         WHERE first_seen_at >= ?
           AND (primary_cve = ? OR cves_json LIKE ?)
         ORDER BY first_seen_at DESC
         LIMIT 1`,
      )
      .get(cutoff, upper, `%"${upper}"%`) as unknown as IncidentRow | undefined;

    return row ? this.mapIncidentRow(row) : null;
  }

  findRecentIncidentCandidates(
    tokens: readonly string[],
    withinHours: number,
    limit: number,
  ): StoredIncident[] {
    const matchQuery = buildFtsMatchQuery(tokens);
    if (!matchQuery) {
      return [];
    }
    const cutoff = new Date(Date.now() - withinHours * 3600 * 1000).toISOString();
    const rows = this.db
      .prepare(
        `SELECT i.id, i.headline, i.summary_lines_json, i.region, i.category, i.severity,
                i.verification, i.primary_cve, i.cves_json, i.tags_json, i.tokens_json,
                i.telegram_message_id, i.dispatch_state, i.delivery_attempts,
                i.next_retry_at, i.last_delivery_error, i.first_seen_at, i.last_updated_at
         FROM incidents_fts f
         JOIN incidents i ON i.id = CAST(f.incident_id AS INTEGER)
         WHERE incidents_fts MATCH ?
           AND i.first_seen_at >= ?
         ORDER BY bm25(incidents_fts)
         LIMIT ?`,
      )
      .all(matchQuery, cutoff, limit) as unknown as IncidentRow[];

    return rows.map((row) => this.mapIncidentRow(row));
  }

  createIncident(
    analysis: SecurityAnalysis,
    article: ExtractedArticle,
    articleId: number,
    dispatchState: DispatchState,
  ): number {
    const nowIso = new Date().toISOString();
    const allCves = [...new Set([...article.extractedCves, ...analysis.cves])];
    const primaryCve = allCves[0] ?? null;
    const koreanTokens = tokenizeForSimilarity(analysis.headline, '', allCves);
    const mergedTokens = [...new Set([...article.tokens, ...koreanTokens])].slice(0, 75);

    const result = this.db
      .prepare(
        `INSERT INTO incidents (
           headline, summary_lines_json, region, category, severity,
           verification, primary_cve, cves_json, tags_json, tokens_json,
           telegram_message_id, dispatch_state, delivery_attempts,
           next_retry_at, last_delivery_error, first_seen_at, last_updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 0, NULL, NULL, ?, ?)`,
      )
      .run(
        analysis.headline,
        JSON.stringify(analysis.summaryLines),
        analysis.region,
        analysis.category,
        analysis.severity,
        analysis.verification,
        primaryCve,
        JSON.stringify(allCves),
        JSON.stringify(analysis.tags),
        JSON.stringify(mergedTokens),
        dispatchState,
        nowIso,
        nowIso,
      );

    const incidentId = Number(result.lastInsertRowid);
    const searchText = [
      analysis.headline,
      article.normalizedTitle,
      ...mergedTokens,
      ...allCves,
    ].join(' ');

    this.db
      .prepare('INSERT INTO incidents_fts (incident_id, search_text) VALUES (?, ?)')
      .run(String(incidentId), searchText);

    this.linkArticleToIncident(incidentId, articleId, 1);
    return incidentId;
  }

  linkArticleToIncident(incidentId: number, articleId: number, similarity: number): void {
    const nowIso = new Date().toISOString();
    this.db
      .prepare(
        `INSERT OR IGNORE INTO incident_articles (incident_id, article_id, similarity, linked_at)
         VALUES (?, ?, ?, ?)`,
      )
      .run(incidentId, articleId, similarity, nowIso);

    this.db
      .prepare('UPDATE incidents SET last_updated_at = ? WHERE id = ?')
      .run(nowIso, incidentId);
  }

  updateIncidentAfterDispatch(
    incidentId: number,
    dispatchState: DispatchState,
    telegramMessageId: number | null,
    severity?: number,
    verification?: VerificationStatus,
  ): void {
    const nowIso = new Date().toISOString();
    if (dispatchState === 'sent') {
      this.db
        .prepare(
          `UPDATE incidents
           SET dispatch_state = ?,
               telegram_message_id = COALESCE(?, telegram_message_id),
               severity = COALESCE(?, severity),
               verification = COALESCE(?, verification),
               next_retry_at = NULL,
               last_delivery_error = NULL,
               last_updated_at = ?
           WHERE id = ?`,
        )
        .run(
          dispatchState,
          telegramMessageId,
          severity ?? null,
          verification ?? null,
          nowIso,
          incidentId,
        );
      return;
    }

    this.db
      .prepare(
        `UPDATE incidents
         SET dispatch_state = ?,
             telegram_message_id = COALESCE(?, telegram_message_id),
             severity = COALESCE(?, severity),
             verification = COALESCE(?, verification),
             last_updated_at = ?
         WHERE id = ?`,
      )
      .run(
        dispatchState,
        telegramMessageId,
        severity ?? null,
        verification ?? null,
        nowIso,
        incidentId,
      );
  }

  updateIncidentDeliveryFailure(
    incidentId: number,
    attempts: number,
    nextRetryAt: string | null,
    errorMessage: string,
    dispatchState: 'failed' | 'queued' = 'failed',
  ): void {
    const nowIso = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE incidents
         SET dispatch_state = ?,
             delivery_attempts = ?,
             next_retry_at = ?,
             last_delivery_error = ?,
             last_updated_at = ?
         WHERE id = ?`,
      )
      .run(
        dispatchState,
        attempts,
        nextRetryAt,
        errorMessage.slice(0, 300),
        nowIso,
        incidentId,
      );
  }

  listDeliverableIncidents(
    limit: number,
    maxAgeHours: number,
    maxAttempts: number,
    includeNotDue = false,
  ): StoredIncident[] {
    const safeLimit = Math.max(1, Math.min(limit, 50));
    const cutoff = new Date(Date.now() - maxAgeHours * 3600 * 1000).toISOString();
    const nowIso = new Date().toISOString();
    const rows = includeNotDue
      ? (this.db
          .prepare(
            `SELECT id, headline, summary_lines_json, region, category, severity,
                    verification, primary_cve, cves_json, tags_json, tokens_json,
                    telegram_message_id, dispatch_state, delivery_attempts,
                    next_retry_at, last_delivery_error, first_seen_at, last_updated_at
             FROM incidents
             WHERE dispatch_state IN ('queued', 'failed')
               AND telegram_message_id IS NULL
               AND first_seen_at >= ?
             ORDER BY first_seen_at ASC, id ASC
             LIMIT ?`,
          )
          .all(cutoff, safeLimit) as unknown as IncidentRow[])
      : (this.db
          .prepare(
            `SELECT id, headline, summary_lines_json, region, category, severity,
                    verification, primary_cve, cves_json, tags_json, tokens_json,
                    telegram_message_id, dispatch_state, delivery_attempts,
                    next_retry_at, last_delivery_error, first_seen_at, last_updated_at
             FROM incidents
             WHERE dispatch_state IN ('queued', 'failed')
               AND telegram_message_id IS NULL
               AND first_seen_at >= ?
               AND delivery_attempts < ?
               AND (next_retry_at IS NULL OR next_retry_at <= ?)
             ORDER BY first_seen_at ASC, id ASC
             LIMIT ?`,
          )
          .all(cutoff, maxAttempts, nowIso, safeLimit) as unknown as IncidentRow[]);

    return rows.map((row) => this.mapIncidentRow(row));
  }

  recordDelivery(
    incidentId: number,
    telegramMessageId: number | null,
    isReply: boolean,
    status: 'sent' | 'failed',
    errorMessage: string | null,
  ): void {
    this.db
      .prepare(
        `INSERT INTO delivery_logs (
           incident_id, telegram_message_id, is_reply, status, error_message, sent_at
         ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        incidentId,
        telegramMessageId,
        isReply ? 1 : 0,
        status,
        errorMessage,
        new Date().toISOString(),
      );
  }

  countSentLastHour(): number {
    const cutoff = new Date(Date.now() - 3600 * 1000).toISOString();
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt
         FROM delivery_logs
         WHERE status = 'sent' AND sent_at >= ?`,
      )
      .get(cutoff) as { cnt: number };
    return row.cnt;
  }

  getDeliveryDiagnostics(recentFailureLimit = 10): DeliveryDiagnostics {
    const safeLimit = Math.max(1, Math.min(recentFailureLimit, 25));
    const counts: Record<DispatchState, number> = {
      sent: 0,
      queued: 0,
      held_unverified: 0,
      low_severity: 0,
      failed: 0,
    };

    const stateRows = this.db
      .prepare('SELECT dispatch_state, COUNT(*) AS cnt FROM incidents GROUP BY dispatch_state')
      .all() as Array<{ dispatch_state: string; cnt: number }>;
    for (const row of stateRows) {
      if (row.dispatch_state in counts) {
        counts[row.dispatch_state as DispatchState] = row.cnt;
      }
    }

    const lastSentRow = this.db
      .prepare(
        `SELECT sent_at FROM delivery_logs
         WHERE status = 'sent'
         ORDER BY sent_at DESC, id DESC
         LIMIT 1`,
      )
      .get() as { sent_at: string } | undefined;

    const failureRows = this.db
      .prepare(
        `SELECT id, headline, dispatch_state, delivery_attempts, next_retry_at,
                last_delivery_error, last_updated_at
         FROM incidents
         WHERE dispatch_state IN ('failed', 'queued')
         ORDER BY last_updated_at DESC, id DESC
         LIMIT ?`,
      )
      .all(safeLimit) as Array<{
      id: number;
      headline: string;
      dispatch_state: string;
      delivery_attempts: number | null;
      next_retry_at: string | null;
      last_delivery_error: string | null;
      last_updated_at: string;
    }>;

    const latestLogStmt = this.db.prepare(
      `SELECT error_message, sent_at
       FROM delivery_logs
       WHERE incident_id = ?
       ORDER BY id DESC
       LIMIT 1`,
    );

    const recentFailures = failureRows.map((row) => {
      const log = latestLogStmt.get(row.id) as
        | { error_message: string | null; sent_at: string }
        | undefined;
      return {
        incidentId: row.id,
        headline: row.headline,
        dispatchState: row.dispatch_state as DispatchState,
        attempts: row.delivery_attempts ?? 0,
        nextRetryAt: row.next_retry_at,
        errorMessage: row.last_delivery_error ?? log?.error_message ?? null,
        lastAttemptAt: log?.sent_at ?? row.last_updated_at,
      };
    });

    return {
      countsByState: counts,
      sentLastHour: this.countSentLastHour(),
      lastSuccessfulDeliveryAt: lastSentRow?.sent_at ?? null,
      recentFailures,
    };
  }

  pruneOldBodies(olderThanDays: number): number {
    const cutoff = new Date(Date.now() - olderThanDays * 86400 * 1000).toISOString();
    const res = this.db
      .prepare(
        `UPDATE raw_articles
         SET body_text = ''
         WHERE fetched_at < ? AND body_text != ''`,
      )
      .run(cutoff);
    return Number(res.changes);
  }

  listSourceStates(): SourceSyncState[] {
    const rows = this.db
      .prepare(
        `SELECT source_id, etag, last_modified, last_polled_at, fail_count,
                cooldown_until, last_error, last_alerted_at
         FROM sources ORDER BY source_id ASC`,
      )
      .all() as Array<{
      source_id: string;
      etag: string | null;
      last_modified: string | null;
      last_polled_at: string | null;
      fail_count: number;
      cooldown_until: string | null;
      last_error: string | null;
      last_alerted_at: string | null;
    }>;

    return rows.map((row) => ({
      sourceId: row.source_id,
      etag: row.etag,
      lastModified: row.last_modified,
      lastPolledAt: row.last_polled_at,
      failCount: row.fail_count,
      cooldownUntil: row.cooldown_until,
      lastError: row.last_error,
      lastAlertedAt: row.last_alerted_at,
    }));
  }

  getIncidentById(incidentId: number): StoredIncident | null {
    const row = this.db
      .prepare(
        `SELECT id, headline, summary_lines_json, region, category, severity,
                verification, primary_cve, cves_json, tags_json, tokens_json,
                telegram_message_id, dispatch_state, delivery_attempts,
                next_retry_at, last_delivery_error, first_seen_at, last_updated_at
         FROM incidents
         WHERE id = ?
         LIMIT 1`,
      )
      .get(incidentId) as unknown as IncidentRow | undefined;

    return row ? this.mapIncidentRow(row) : null;
  }

  listRecentIncidentDigests(withinHours: number, limit: number): RecentIncidentDigest[] {
    const safeLimit = Math.max(1, Math.min(limit, 40));
    const cutoff = new Date(Date.now() - withinHours * 3600 * 1000).toISOString();
    const rows = this.db
      .prepare(
        `SELECT id, headline, primary_cve, first_seen_at
         FROM incidents
         WHERE first_seen_at >= ?
         ORDER BY last_updated_at DESC
         LIMIT ?`,
      )
      .all(cutoff, safeLimit) as Array<{
      id: number;
      headline: string;
      primary_cve: string | null;
      first_seen_at: string;
    }>;

    return rows.map((row) => ({
      id: row.id,
      headline: row.headline,
      primaryCve: row.primary_cve,
      firstSeenAt: row.first_seen_at,
    }));
  }

  listRecentIncidents(limit: number, dispatchState?: DispatchState): StoredIncident[] {
    const safeLimit = Math.max(1, Math.min(limit, 30));
    const rows = dispatchState
      ? (this.db
          .prepare(
            `SELECT id, headline, summary_lines_json, region, category, severity,
                    verification, primary_cve, cves_json, tags_json, tokens_json,
                    telegram_message_id, dispatch_state, delivery_attempts,
                    next_retry_at, last_delivery_error, first_seen_at, last_updated_at
             FROM incidents
             WHERE dispatch_state = ?
             ORDER BY last_updated_at DESC, id DESC
             LIMIT ?`,
          )
          .all(dispatchState, safeLimit) as unknown as IncidentRow[])
      : (this.db
          .prepare(
            `SELECT id, headline, summary_lines_json, region, category, severity,
                    verification, primary_cve, cves_json, tags_json, tokens_json,
                    telegram_message_id, dispatch_state, delivery_attempts,
                    next_retry_at, last_delivery_error, first_seen_at, last_updated_at
             FROM incidents
             ORDER BY last_updated_at DESC, id DESC
             LIMIT ?`,
          )
          .all(safeLimit) as unknown as IncidentRow[]);

    return rows.map((row) => this.mapIncidentRow(row));
  }

  searchIncidents(query: string, limit: number): StoredIncident[] {
    const safeLimit = Math.max(1, Math.min(limit, 20));
    const tokens = query
      .trim()
      .split(/\s+/)
      .filter((t) => t.length >= 2);
    const matchQuery = buildFtsMatchQuery(tokens);

    if (matchQuery) {
      const ftsRows = this.db
        .prepare(
          `SELECT i.id, i.headline, i.summary_lines_json, i.region, i.category, i.severity,
                  i.verification, i.primary_cve, i.cves_json, i.tags_json, i.tokens_json,
                  i.telegram_message_id, i.dispatch_state, i.delivery_attempts,
                  i.next_retry_at, i.last_delivery_error, i.first_seen_at, i.last_updated_at
           FROM incidents_fts f
           JOIN incidents i ON i.id = CAST(f.incident_id AS INTEGER)
           WHERE incidents_fts MATCH ?
           ORDER BY i.last_updated_at DESC
           LIMIT ?`,
        )
        .all(matchQuery, safeLimit) as unknown as IncidentRow[];

      if (ftsRows.length > 0) {
        return ftsRows.map((row) => this.mapIncidentRow(row));
      }
    }

    const pattern = `%${query.trim()}%`;
    const fallbackRows = this.db
      .prepare(
        `SELECT id, headline, summary_lines_json, region, category, severity,
                verification, primary_cve, cves_json, tags_json, tokens_json,
                telegram_message_id, dispatch_state, delivery_attempts,
                next_retry_at, last_delivery_error, first_seen_at, last_updated_at
         FROM incidents
         WHERE headline LIKE ? OR summary_lines_json LIKE ? OR cves_json LIKE ?
         ORDER BY last_updated_at DESC
         LIMIT ?`,
      )
      .all(pattern, pattern, pattern, safeLimit) as unknown as IncidentRow[];

    return fallbackRows.map((row) => this.mapIncidentRow(row));
  }

  getIncidentDetail(incidentId: number): IncidentDetailRecord | null {
    const row = this.db
      .prepare(
        `SELECT id, headline, summary_lines_json, region, category, severity,
                verification, primary_cve, cves_json, tags_json, tokens_json,
                telegram_message_id, dispatch_state, delivery_attempts,
                next_retry_at, last_delivery_error, first_seen_at, last_updated_at
         FROM incidents
         WHERE id = ?
         LIMIT 1`,
      )
      .get(incidentId) as unknown as IncidentRow | undefined;

    if (!row) {
      return null;
    }

    const articleRows = this.db
      .prepare(
        `SELECT r.source_name, r.title, r.canonical_url, r.body_text, r.published_at
         FROM incident_articles ia
         JOIN raw_articles r ON r.id = ia.article_id
         WHERE ia.incident_id = ?
         ORDER BY ia.linked_at ASC
         LIMIT 5`,
      )
      .all(incidentId) as Array<{
      source_name: string;
      title: string;
      canonical_url: string;
      body_text: string;
      published_at: string;
    }>;

    const deliveryRows = this.db
      .prepare(
        `SELECT id, incident_id, telegram_message_id, is_reply, status, error_message, sent_at
         FROM delivery_logs
         WHERE incident_id = ?
         ORDER BY id DESC
         LIMIT 10`,
      )
      .all(incidentId) as Array<{
      id: number;
      incident_id: number;
      telegram_message_id: number | null;
      is_reply: number;
      status: string;
      error_message: string | null;
      sent_at: string;
    }>;

    const deliveryLogs: DeliveryLogRecord[] = deliveryRows.map((log) => ({
      id: log.id,
      incidentId: log.incident_id,
      telegramMessageId: log.telegram_message_id,
      isReply: log.is_reply === 1,
      status: log.status === 'sent' ? 'sent' : 'failed',
      errorMessage: log.error_message,
      sentAt: log.sent_at,
    }));

    return {
      id: row.id,
      headline: row.headline,
      summaryLines: parseStringArray(row.summary_lines_json),
      region: row.region,
      category: row.category,
      severity: row.severity,
      verification: row.verification,
      primaryCve: row.primary_cve,
      cves: parseStringArray(row.cves_json),
      tags: parseStringArray(row.tags_json),
      dispatchState: row.dispatch_state,
      deliveryAttempts: row.delivery_attempts ?? 0,
      nextRetryAt: row.next_retry_at,
      lastDeliveryError: row.last_delivery_error ?? deliveryLogs[0]?.errorMessage ?? null,
      telegramMessageId: row.telegram_message_id,
      firstSeenAt: row.first_seen_at,
      lastUpdatedAt: row.last_updated_at,
      articles: articleRows.map((a) => ({
        sourceName: a.source_name,
        title: a.title,
        canonicalUrl: a.canonical_url,
        bodySnippet: a.body_text.slice(0, 1500),
        publishedAt: a.published_at,
      })),
      deliveryLogs,
    };
  }

  getPendingCount(): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS cnt FROM raw_articles WHERE status = 'pending'")
      .get() as { cnt: number };
    return row.cnt;
  }

  getAppState(key: string): string | null {
    const row = this.db
      .prepare('SELECT value FROM app_state WHERE key = ? LIMIT 1')
      .get(key) as { value: string } | undefined;
    return row?.value ?? null;
  }

  setAppState(key: string, value: string): void {
    this.db
      .prepare(
        `INSERT INTO app_state (key, value, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET
           value = excluded.value,
           updated_at = excluded.updated_at`,
      )
      .run(key, value, new Date().toISOString());
  }

  deleteAppState(key: string): void {
    this.db.prepare('DELETE FROM app_state WHERE key = ?').run(key);
  }

  appendAgentMessage(sessionId: string, role: 'user' | 'assistant', content: string): void {
    this.db
      .prepare(
        'INSERT INTO agent_messages (session_id, role, content, created_at) VALUES (?, ?, ?, ?)',
      )
      .run(sessionId, role, content.slice(0, 6000), new Date().toISOString());
  }

  getRecentAgentMessages(sessionId: string, limit: number): AgentChatMessage[] {
    const safeLimit = Math.max(1, Math.min(limit, 30));
    const rows = this.db
      .prepare(
        `SELECT role, content, created_at
         FROM agent_messages
         WHERE session_id = ?
         ORDER BY id DESC
         LIMIT ?`,
      )
      .all(sessionId, safeLimit) as Array<{
      role: 'user' | 'assistant';
      content: string;
      created_at: string;
    }>;

    return rows.reverse().map((row) => ({
      role: row.role,
      content: row.content,
      createdAt: row.created_at,
    }));
  }

  clearAgentSession(sessionId: string): void {
    this.db.prepare('DELETE FROM agent_messages WHERE session_id = ?').run(sessionId);
  }

  close(): void {
    this.db.close();
  }

  private mapIncidentRow(row: IncidentRow): StoredIncident {
    const urlRows = this.db
      .prepare(
        `SELECT r.canonical_url
         FROM incident_articles ia
         JOIN raw_articles r ON r.id = ia.article_id
         WHERE ia.incident_id = ?`,
      )
      .all(row.id) as { canonical_url: string }[];

    return {
      id: row.id,
      headline: row.headline,
      summaryLines: parseStringArray(row.summary_lines_json),
      region: row.region as IncidentRegion,
      category: row.category as IncidentCategory,
      severity: row.severity,
      verification: row.verification as VerificationStatus,
      primaryCve: row.primary_cve,
      cves: parseStringArray(row.cves_json),
      tags: parseStringArray(row.tags_json),
      tokens: parseStringArray(row.tokens_json),
      telegramMessageId: row.telegram_message_id,
      dispatchState: row.dispatch_state as DispatchState,
      deliveryAttempts: row.delivery_attempts ?? 0,
      nextRetryAt: row.next_retry_at,
      lastDeliveryError: row.last_delivery_error,
      firstSeenAt: row.first_seen_at,
      lastUpdatedAt: row.last_updated_at,
      sourceUrls: urlRows.map((u) => u.canonical_url),
    };
  }
}
