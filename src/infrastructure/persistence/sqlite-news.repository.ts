import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { AgentChatMessage, IncidentDetailRecord } from '../../domain/agent-types.js';
import { isWithinFreshnessWindow } from '../../domain/dates.js';
import type {
  ArticleStatus,
  CodexQuotaSnapshot,
  DeliveryDiagnostics,
  DeliveryLogRecord,
  DispatchState,
  ExtractedArticle,
  GatewayUsageBucket,
  GatewayUsageLogInput,
  GatewayUsagePurpose,
  GatewayUsageSummary,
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
import {
  computeSimHash64,
  extractCves,
  extractEntities,
  hammingDistance64,
  splitSimHashBands,
  tokenizeForSimilarity,
} from '../../domain/keywords.js';
import type { NewsRepository } from '../../domain/ports.js';

const FTS_RESERVED_WORDS = new Set(['and', 'or', 'not', 'near']);

const VERIFICATION_RANK: Record<VerificationStatus, number> = {
  unverified: 1,
  press: 2,
  official: 3,
};

function sanitizeFtsToken(token: string): string | null {
  const cleaned = token
    .trim()
    .replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, '')
    .replace(/[^\p{L}\p{N}._-]/gu, '')
    .replace(/^[-._]+|[-._]+$/g, '');
  if (cleaned.length < 2) {
    return null;
  }
  if (FTS_RESERVED_WORDS.has(cleaned.toLowerCase())) {
    return null;
  }
  const escaped = cleaned.replace(/"/g, '""');
  return `"${escaped}"`;
}

function buildFtsMatchQuery(tokens: readonly string[], maxTokens = 24): string | null {
  const prioritized = [...tokens].sort((a, b) => {
    const score = (t: string): number => {
      if (t.startsWith('cve-') || t.startsWith('cve:')) {
        return 0;
      }
      if (t.length >= 3) {
        return 1;
      }
      return 2;
    };
    return score(a) - score(b);
  });

  const seen = new Set<string>();
  const safeTokens: string[] = [];
  for (const raw of prioritized) {
    const normalized = raw.startsWith('cve:') ? raw.slice(4) : raw;
    const safe = sanitizeFtsToken(normalized);
    if (!safe || seen.has(safe)) {
      continue;
    }
    seen.add(safe);
    safeTokens.push(safe);
    if (safeTokens.length >= maxTokens) {
      break;
    }
  }
  return safeTokens.length > 0 ? safeTokens.join(' OR ') : null;
}

function sanitizeFtsIndexText(tokens: readonly string[]): string {
  const cleaned: string[] = [];
  const seen = new Set<string>();
  for (const raw of tokens) {
    const token = raw
      .trim()
      .replace(/^cve:/i, '')
      .replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, '')
      .replace(/[^\p{L}\p{N}._-]/gu, '')
      .replace(/^[-._]+|[-._]+$/g, '');
    if (token.length < 2) {
      continue;
    }
    const lower = token.toLowerCase();
    if (!seen.has(lower)) {
      seen.add(lower);
      cleaned.push(lower);
    }
  }
  return cleaned.join(' ');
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

function pickHigherVerification(
  current: VerificationStatus,
  incoming?: VerificationStatus,
): VerificationStatus {
  if (!incoming) {
    return current;
  }
  return VERIFICATION_RANK[incoming] >= VERIFICATION_RANK[current] ? incoming : current;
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
  entities_json: string | null;
  simhash_hi: number | null;
  simhash_lo: number | null;
  source_published_at: string | null;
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

const INCIDENT_SELECT_COLUMNS = `
  id, headline, summary_lines_json, region, category, severity,
  verification, primary_cve, cves_json, tags_json, tokens_json,
  entities_json, simhash_hi, simhash_lo, source_published_at,
  telegram_message_id, dispatch_state, delivery_attempts,
  next_retry_at, last_delivery_error, first_seen_at, last_updated_at
`;

const INCIDENT_JOIN_COLUMNS = `
  i.id, i.headline, i.summary_lines_json, i.region, i.category, i.severity,
  i.verification, i.primary_cve, i.cves_json, i.tags_json, i.tokens_json,
  i.entities_json, i.simhash_hi, i.simhash_lo, i.source_published_at,
  i.telegram_message_id, i.dispatch_state, i.delivery_attempts,
  i.next_retry_at, i.last_delivery_error, i.first_seen_at, i.last_updated_at
`;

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

      CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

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
      CREATE INDEX IF NOT EXISTS idx_raw_articles_status_pub ON raw_articles(status, published_at DESC, fetched_at ASC);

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
        entities_json TEXT NOT NULL DEFAULT '[]',
        simhash_hi INTEGER,
        simhash_lo INTEGER,
        simhash_b0 INTEGER,
        simhash_b1 INTEGER,
        simhash_b2 INTEGER,
        simhash_b3 INTEGER,
        source_published_at TEXT,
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
      CREATE INDEX IF NOT EXISTS idx_incidents_last_updated ON incidents(last_updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_incidents_dispatch_updated ON incidents(dispatch_state, last_updated_at DESC);

      CREATE TABLE IF NOT EXISTS incident_entities (
        entity TEXT NOT NULL,
        incident_id INTEGER NOT NULL,
        is_cve INTEGER NOT NULL DEFAULT 0,
        first_seen_at TEXT NOT NULL,
        PRIMARY KEY (entity, incident_id),
        FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_incident_entities_lookup
        ON incident_entities(entity, is_cve DESC, first_seen_at DESC);
      CREATE INDEX IF NOT EXISTS idx_incident_entities_inc
        ON incident_entities(incident_id);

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

      CREATE TABLE IF NOT EXISTS gateway_usage_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        purpose TEXT NOT NULL,
        model TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        ok INTEGER NOT NULL,
        input_tokens INTEGER NOT NULL DEFAULT 0,
        cached_input_tokens INTEGER NOT NULL DEFAULT 0,
        output_tokens INTEGER NOT NULL DEFAULT 0,
        reasoning_tokens INTEGER NOT NULL DEFAULT 0,
        total_tokens INTEGER NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        error_message TEXT,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_gateway_usage_created ON gateway_usage_logs(created_at DESC);
    `);

    this.ensureSourceColumns();
    this.ensureIncidentColumns();
    this.ensureFtsAndBackfill();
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
    if (!existing.has('entities_json')) {
      this.db.exec("ALTER TABLE incidents ADD COLUMN entities_json TEXT NOT NULL DEFAULT '[]'");
    }
    if (!existing.has('simhash_hi')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN simhash_hi INTEGER');
    }
    if (!existing.has('simhash_lo')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN simhash_lo INTEGER');
    }
    if (!existing.has('simhash_b0')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN simhash_b0 INTEGER');
    }
    if (!existing.has('simhash_b1')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN simhash_b1 INTEGER');
    }
    if (!existing.has('simhash_b2')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN simhash_b2 INTEGER');
    }
    if (!existing.has('simhash_b3')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN simhash_b3 INTEGER');
    }
    if (!existing.has('source_published_at')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN source_published_at TEXT');
    }
    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_incidents_dispatch ON incidents(dispatch_state, next_retry_at, first_seen_at);
      CREATE INDEX IF NOT EXISTS idx_incidents_sh_b0 ON incidents(simhash_b0) WHERE simhash_b0 IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_incidents_sh_b1 ON incidents(simhash_b1) WHERE simhash_b1 IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_incidents_sh_b2 ON incidents(simhash_b2) WHERE simhash_b2 IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_incidents_sh_b3 ON incidents(simhash_b3) WHERE simhash_b3 IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_incidents_source_pub ON incidents(dispatch_state, source_published_at);
    `);
  }

  private ensureFtsAndBackfill(): void {
    const ftsMeta = this.db
      .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'incidents_fts'")
      .get() as { sql?: string } | undefined;

    const ftsNeedsUpgrade =
      !ftsMeta?.sql ||
      !ftsMeta.sql.includes('entities_text') ||
      !ftsMeta.sql.includes("tokenchars '-._'");

    if (ftsNeedsUpgrade) {
      this.db.exec(`
        DROP TABLE IF EXISTS incidents_fts;
        CREATE VIRTUAL TABLE incidents_fts USING fts5(
          incident_id UNINDEXED,
          entities_text,
          title_text,
          body_text,
          tokenize="unicode61 remove_diacritics 1 tokenchars '-._'"
        );
      `);
      this.db.prepare("DELETE FROM schema_meta WHERE key = 'dedup_v2_backfilled'").run();
    }

    const backfilled = this.db
      .prepare("SELECT value FROM schema_meta WHERE key = 'dedup_v2_backfilled'")
      .get() as { value: string } | undefined;

    if (backfilled?.value === '1') {
      return;
    }

    const rows = this.db
      .prepare(
        `SELECT id, headline, summary_lines_json, primary_cve, cves_json, tokens_json, first_seen_at
         FROM incidents
         ORDER BY id ASC`,
      )
      .all() as Array<{
      id: number;
      headline: string;
      summary_lines_json: string;
      primary_cve: string | null;
      cves_json: string;
      tokens_json: string;
      first_seen_at: string;
    }>;

    const linkedArticlesStmt = this.db.prepare(
      `SELECT r.title, r.body_text, r.published_at, r.extracted_cves_json
       FROM incident_articles ia
       JOIN raw_articles r ON r.id = ia.article_id
       WHERE ia.incident_id = ?
       ORDER BY r.published_at ASC`,
    );

    const updateIncidentStmt = this.db.prepare(
      `UPDATE incidents
       SET tokens_json = ?,
           entities_json = ?,
           simhash_hi = ?,
           simhash_lo = ?,
           simhash_b0 = ?,
           simhash_b1 = ?,
           simhash_b2 = ?,
           simhash_b3 = ?,
           source_published_at = ?
       WHERE id = ?`,
    );

    const deleteFtsStmt = this.db.prepare('DELETE FROM incidents_fts WHERE incident_id = ?');
    const insertFtsStmt = this.db.prepare(
      'INSERT INTO incidents_fts (incident_id, entities_text, title_text, body_text) VALUES (?, ?, ?, ?)',
    );
    const insertEntityStmt = this.db.prepare(
      `INSERT OR IGNORE INTO incident_entities (entity, incident_id, is_cve, first_seen_at)
       VALUES (?, ?, ?, ?)`,
    );

    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const row of rows) {
        const summaries = parseStringArray(row.summary_lines_json);
        const summaryText = summaries.join(' ');
        const linked = linkedArticlesStmt.all(row.id) as Array<{
          title: string;
          body_text: string;
          published_at: string;
          extracted_cves_json: string;
        }>;

        const cveSet = new Set<string>(parseStringArray(row.cves_json).map((c) => c.toUpperCase()));
        if (row.primary_cve) {
          cveSet.add(row.primary_cve.toUpperCase());
        }
        const linkedTitles: string[] = [];
        const linkedBodies: string[] = [];
        let earliestPublishedAt: string | null = null;

        for (const art of linked) {
          if (art.title) {
            linkedTitles.push(art.title);
          }
          if (art.body_text) {
            linkedBodies.push(art.body_text.slice(0, 400));
          }
          for (const c of parseStringArray(art.extracted_cves_json)) {
            cveSet.add(c.toUpperCase());
          }
          if (
            art.published_at &&
            !Number.isNaN(Date.parse(art.published_at)) &&
            (!earliestPublishedAt || art.published_at < earliestPublishedAt)
          ) {
            earliestPublishedAt = art.published_at;
          }
        }

        const allCves = [
          ...new Set([
            ...cveSet,
            ...extractCves(`${row.headline} ${summaryText} ${linkedTitles.join(' ')}`),
          ]),
        ];

        const combinedTitles = [row.headline, ...linkedTitles].join(' ');
        const combinedLead = [summaryText, ...linkedBodies].join(' ').slice(0, 600);
        const entities = extractEntities(combinedTitles, combinedLead, allCves);
        const mergedTokens = [
          ...new Set([
            ...tokenizeForSimilarity(row.headline, summaryText, allCves),
            ...tokenizeForSimilarity(linkedTitles.join(' '), combinedLead, allCves),
            ...parseStringArray(row.tokens_json),
          ]),
        ].slice(0, 90);

        const simhash = computeSimHash64(row.headline, combinedLead, entities);
        const [b0, b1, b2, b3] = splitSimHashBands(simhash);
        const sourcePublishedAt = earliestPublishedAt ?? row.first_seen_at;

        updateIncidentStmt.run(
          JSON.stringify(mergedTokens),
          JSON.stringify(entities),
          simhash.hi,
          simhash.lo,
          b0,
          b1,
          b2,
          b3,
          sourcePublishedAt,
          row.id,
        );

        for (const entity of entities) {
          insertEntityStmt.run(entity, row.id, entity.startsWith('cve:') ? 1 : 0, row.first_seen_at);
        }

        const entitiesText = sanitizeFtsIndexText([...allCves, ...entities]);
        const titleText = sanitizeFtsIndexText(
          tokenizeForSimilarity(combinedTitles, '', allCves),
        );
        const bodyText = sanitizeFtsIndexText(mergedTokens);

        deleteFtsStmt.run(String(row.id));
        insertFtsStmt.run(String(row.id), entitiesText, titleText, bodyText);
      }

      this.db
        .prepare(
          `INSERT INTO schema_meta (key, value) VALUES ('dedup_v2_backfilled', '1')
           ON CONFLICT(key) DO UPDATE SET value = '1'`,
        )
        .run();
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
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

  hasContentHash(contentHash: string, withinHours?: number): boolean {
    if (withinHours === undefined) {
      const row = this.db
        .prepare('SELECT 1 AS hit FROM raw_articles WHERE content_hash = ? LIMIT 1')
        .get(contentHash);
      return row !== undefined;
    }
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
    this.db.prepare('UPDATE raw_articles SET status = ? WHERE id = ?').run(status, articleId);
  }

  expireStalePendingArticles(maxAgeHours: number): number {
    const pendingRows = this.db
      .prepare("SELECT id, published_at FROM raw_articles WHERE status = 'pending'")
      .all() as Array<{ id: number; published_at: string }>;

    const nowMs = Date.now();
    const staleIds = pendingRows
      .filter((row) => !isWithinFreshnessWindow(row.published_at, maxAgeHours, nowMs))
      .map((row) => row.id);

    if (staleIds.length === 0) {
      return 0;
    }

    const updateStmt = this.db.prepare("UPDATE raw_articles SET status = 'dropped' WHERE id = ?");
    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const id of staleIds) {
        updateStmt.run(id);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return staleIds.length;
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
           ORDER BY published_at DESC, fetched_at ASC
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
           ORDER BY published_at DESC, fetched_at ASC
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

  findRecentIncidentByCve(cve: string, withinDays?: number): StoredIncident | null {
    const upper = cve.toUpperCase();
    const entityKey = `cve:${upper}`;

    if (withinDays === undefined) {
      const viaEntity = this.db
        .prepare(
          `SELECT ${INCIDENT_JOIN_COLUMNS}
           FROM incident_entities ie
           JOIN incidents i ON i.id = ie.incident_id
           WHERE ie.entity = ?
           ORDER BY CASE WHEN i.dispatch_state = 'sent' THEN 0 ELSE 1 END ASC, i.last_updated_at DESC
           LIMIT 1`,
        )
        .get(entityKey) as unknown as IncidentRow | undefined;
      if (viaEntity) {
        return this.mapIncidentRow(viaEntity);
      }

      const fallback = this.db
        .prepare(
          `SELECT ${INCIDENT_SELECT_COLUMNS}
           FROM incidents
           WHERE primary_cve = ? OR cves_json LIKE ?
           ORDER BY CASE WHEN dispatch_state = 'sent' THEN 0 ELSE 1 END ASC, last_updated_at DESC
           LIMIT 1`,
        )
        .get(upper, `%"${upper}"%`) as unknown as IncidentRow | undefined;
      return fallback ? this.mapIncidentRow(fallback) : null;
    }

    const cutoff = new Date(Date.now() - withinDays * 86400 * 1000).toISOString();
    const viaEntity = this.db
      .prepare(
        `SELECT ${INCIDENT_JOIN_COLUMNS}
         FROM incident_entities ie
         JOIN incidents i ON i.id = ie.incident_id
         WHERE ie.entity = ? AND i.last_updated_at >= ?
         ORDER BY CASE WHEN i.dispatch_state = 'sent' THEN 0 ELSE 1 END ASC, i.last_updated_at DESC
         LIMIT 1`,
      )
      .get(entityKey, cutoff) as unknown as IncidentRow | undefined;
    if (viaEntity) {
      return this.mapIncidentRow(viaEntity);
    }

    const row = this.db
      .prepare(
        `SELECT ${INCIDENT_SELECT_COLUMNS}
         FROM incidents
         WHERE last_updated_at >= ?
           AND (primary_cve = ? OR cves_json LIKE ?)
         ORDER BY CASE WHEN dispatch_state = 'sent' THEN 0 ELSE 1 END ASC, last_updated_at DESC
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
    const safeLimit = Math.max(1, Math.min(limit, 50));
    const cutoff = new Date(Date.now() - withinHours * 3600 * 1000).toISOString();
    const rows = this.db
      .prepare(
        `SELECT ${INCIDENT_JOIN_COLUMNS}
         FROM incidents_fts f
         JOIN incidents i ON i.id = CAST(f.incident_id AS INTEGER)
         WHERE incidents_fts MATCH ?
           AND i.last_updated_at >= ?
         ORDER BY bm25(incidents_fts, 0.0, 10.0, 5.0, 2.0) ASC
         LIMIT ?`,
      )
      .all(matchQuery, cutoff, safeLimit) as unknown as IncidentRow[];

    return rows.map((row) => this.mapIncidentRow(row));
  }

  findIncidentsByEntities(
    entities: readonly string[],
    withinDays: number,
    limit: number,
  ): StoredIncident[] {
    const unique = [...new Set(entities.map((e) => e.trim()).filter(Boolean))].slice(0, 24);
    if (unique.length === 0) {
      return [];
    }
    const safeLimit = Math.max(1, Math.min(limit, 50));
    const cutoff = new Date(Date.now() - withinDays * 86400 * 1000).toISOString();
    const placeholders = unique.map(() => '?').join(', ');

    const rows = this.db
      .prepare(
        `SELECT ${INCIDENT_JOIN_COLUMNS}
         FROM incident_entities ie
         JOIN incidents i ON i.id = ie.incident_id
         WHERE ie.entity IN (${placeholders})
           AND (ie.is_cve = 1 OR i.last_updated_at >= ?)
         GROUP BY i.id
         ORDER BY SUM(CASE WHEN ie.is_cve = 1 THEN 4 ELSE 1 END) DESC, i.last_updated_at DESC
         LIMIT ?`,
      )
      .all(...unique, cutoff, safeLimit) as unknown as IncidentRow[];

    return rows.map((row) => this.mapIncidentRow(row));
  }

  findIncidentsBySimHash(
    hi: number,
    lo: number,
    maxHamming: number,
    limit: number,
  ): Array<{ readonly incident: StoredIncident; readonly hamming: number }> {
    const [b0, b1, b2, b3] = splitSimHashBands({ hi, lo });
    const safeLimit = Math.max(1, Math.min(limit, 50));

    const rows = this.db
      .prepare(
        `SELECT ${INCIDENT_SELECT_COLUMNS}
         FROM incidents
         WHERE id IN (
           SELECT id FROM (
             SELECT id FROM incidents WHERE simhash_b0 = ?
             UNION
             SELECT id FROM incidents WHERE simhash_b1 = ?
             UNION
             SELECT id FROM incidents WHERE simhash_b2 = ?
             UNION
             SELECT id FROM incidents WHERE simhash_b3 = ?
           )
         )
         ORDER BY last_updated_at DESC
         LIMIT 200`,
      )
      .all(b0, b1, b2, b3) as unknown as IncidentRow[];

    const hits: Array<{ incident: StoredIncident; hamming: number }> = [];
    for (const row of rows) {
      if (row.simhash_hi === null || row.simhash_lo === null) {
        continue;
      }
      const hamming = hammingDistance64(
        { hi, lo },
        { hi: row.simhash_hi >>> 0, lo: row.simhash_lo >>> 0 },
      );
      if (hamming <= maxHamming) {
        hits.push({ incident: this.mapIncidentRow(row), hamming });
      }
    }

    hits.sort(
      (a, b) =>
        a.hamming - b.hamming || b.incident.lastUpdatedAt.localeCompare(a.incident.lastUpdatedAt),
    );
    return hits.slice(0, safeLimit);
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
    const summaryText = analysis.summaryLines.join(' ');
    const koreanTokens = tokenizeForSimilarity(analysis.headline, summaryText, allCves);
    const mergedTokens = [...new Set([...koreanTokens, ...article.tokens])].slice(0, 90);
    const combinedTitles = `${analysis.headline} ${article.title}`;
    const combinedLead = `${summaryText} ${article.body.slice(0, 400)}`;
    const entities = extractEntities(combinedTitles, combinedLead, allCves);
    const simhash = computeSimHash64(analysis.headline, combinedLead, entities);
    const [b0, b1, b2, b3] = splitSimHashBands(simhash);
    const sourcePublishedAt =
      article.publishedAt && !Number.isNaN(Date.parse(article.publishedAt))
        ? article.publishedAt
        : nowIso;

    const result = this.db
      .prepare(
        `INSERT INTO incidents (
           headline, summary_lines_json, region, category, severity,
           verification, primary_cve, cves_json, tags_json, tokens_json,
           entities_json, simhash_hi, simhash_lo, simhash_b0, simhash_b1, simhash_b2, simhash_b3,
           source_published_at, telegram_message_id, dispatch_state, delivery_attempts,
           next_retry_at, last_delivery_error, first_seen_at, last_updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 0, NULL, NULL, ?, ?)`,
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
        JSON.stringify(entities),
        simhash.hi,
        simhash.lo,
        b0,
        b1,
        b2,
        b3,
        sourcePublishedAt,
        dispatchState,
        nowIso,
        nowIso,
      );

    const incidentId = Number(result.lastInsertRowid);
    this.syncIncidentIndexes(
      incidentId,
      allCves,
      entities,
      tokenizeForSimilarity(combinedTitles, '', allCves),
      mergedTokens,
      nowIso,
    );

    this.linkArticleToIncident(incidentId, articleId, 1);
    return incidentId;
  }

  private syncIncidentIndexes(
    incidentId: number,
    cves: readonly string[],
    entities: readonly string[],
    titleTokens: readonly string[],
    bodyTokens: readonly string[],
    firstSeenAt: string,
  ): void {
    const insertEntityStmt = this.db.prepare(
      `INSERT OR IGNORE INTO incident_entities (entity, incident_id, is_cve, first_seen_at)
       VALUES (?, ?, ?, ?)`,
    );
    for (const entity of entities) {
      insertEntityStmt.run(entity, incidentId, entity.startsWith('cve:') ? 1 : 0, firstSeenAt);
    }

    const entitiesText = sanitizeFtsIndexText([...cves, ...entities]);
    const titleText = sanitizeFtsIndexText(titleTokens);
    const bodyText = sanitizeFtsIndexText(bodyTokens);

    this.db.prepare('DELETE FROM incidents_fts WHERE incident_id = ?').run(String(incidentId));
    this.db
      .prepare(
        'INSERT INTO incidents_fts (incident_id, entities_text, title_text, body_text) VALUES (?, ?, ?, ?)',
      )
      .run(String(incidentId), entitiesText, titleText, bodyText);
  }

  linkArticleToIncident(incidentId: number, articleId: number, similarity: number): void {
    const nowIso = new Date().toISOString();
    const linkRes = this.db
      .prepare(
        `INSERT OR IGNORE INTO incident_articles (incident_id, article_id, similarity, linked_at)
         VALUES (?, ?, ?, ?)`,
      )
      .run(incidentId, articleId, similarity, nowIso);

    this.db
      .prepare('UPDATE incidents SET last_updated_at = ? WHERE id = ?')
      .run(nowIso, incidentId);

    if (linkRes.changes === 0) {
      return;
    }

    const incident = this.db
      .prepare(
        `SELECT headline, summary_lines_json, cves_json, tokens_json, entities_json,
                source_published_at, first_seen_at
         FROM incidents
         WHERE id = ?
         LIMIT 1`,
      )
      .get(incidentId) as
      | {
          headline: string;
          summary_lines_json: string;
          cves_json: string;
          tokens_json: string;
          entities_json: string | null;
          source_published_at: string | null;
          first_seen_at: string;
        }
      | undefined;

    const article = this.db
      .prepare(
        `SELECT title, body_text, published_at, extracted_cves_json, tokens_json
         FROM raw_articles
         WHERE id = ?
         LIMIT 1`,
      )
      .get(articleId) as
      | {
          title: string;
          body_text: string;
          published_at: string;
          extracted_cves_json: string;
          tokens_json: string;
        }
      | undefined;

    if (!incident || !article) {
      return;
    }

    const existingCves = parseStringArray(incident.cves_json);
    const articleCves = parseStringArray(article.extracted_cves_json);
    const mergedCves = [...new Set([...existingCves, ...articleCves])];

    const existingEntities = parseStringArray(incident.entities_json);
    const newEntities = extractEntities(article.title, article.body_text.slice(0, 400), mergedCves);
    const mergedEntities = [...new Set([...existingEntities, ...newEntities])].slice(0, 48);

    const existingTokens = parseStringArray(incident.tokens_json);
    const articleTokens = parseStringArray(article.tokens_json);
    const mergedTokens = [...new Set([...existingTokens, ...articleTokens])].slice(0, 110);

    const linkedTitles = (
      this.db
        .prepare(
          `SELECT r.title
           FROM incident_articles ia
           JOIN raw_articles r ON r.id = ia.article_id
           WHERE ia.incident_id = ?`,
        )
        .all(incidentId) as Array<{ title: string }>
    ).map((r) => r.title);

    const nextSourcePublishedAt =
      article.published_at &&
      !Number.isNaN(Date.parse(article.published_at)) &&
      (!incident.source_published_at || article.published_at < incident.source_published_at)
        ? article.published_at
        : incident.source_published_at;

    this.db
      .prepare(
        `UPDATE incidents
         SET primary_cve = COALESCE(primary_cve, ?),
             cves_json = ?,
             tokens_json = ?,
             entities_json = ?,
             source_published_at = ?
         WHERE id = ?`,
      )
      .run(
        mergedCves[0] ?? null,
        JSON.stringify(mergedCves),
        JSON.stringify(mergedTokens),
        JSON.stringify(mergedEntities),
        nextSourcePublishedAt,
        incidentId,
      );

    const titleTokens = tokenizeForSimilarity(
      [incident.headline, ...linkedTitles].join(' '),
      '',
      mergedCves,
    );
    this.syncIncidentIndexes(
      incidentId,
      mergedCves,
      mergedEntities,
      titleTokens,
      mergedTokens,
      incident.first_seen_at,
    );
  }

  updateIncidentAfterDispatch(
    incidentId: number,
    dispatchState: DispatchState,
    telegramMessageId: number | null,
    severity?: number,
    verification?: VerificationStatus,
  ): void {
    const nowIso = new Date().toISOString();
    const existing = this.db
      .prepare('SELECT verification FROM incidents WHERE id = ? LIMIT 1')
      .get(incidentId) as { verification: string } | undefined;

    const effectiveVerification = existing
      ? pickHigherVerification(existing.verification as VerificationStatus, verification)
      : (verification ?? null);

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
          effectiveVerification,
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
        effectiveVerification,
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

  expireStaleDeliverableIncidents(maxAgeHours: number, maxAttempts: number): number {
    const cutoff = new Date(Date.now() - maxAgeHours * 3600 * 1000).toISOString();
    const nowIso = new Date().toISOString();
    const res = this.db
      .prepare(
        `UPDATE incidents
         SET dispatch_state = 'expired',
             next_retry_at = NULL,
             last_delivery_error = CASE
               WHEN delivery_attempts >= ? THEN COALESCE(NULLIF(last_delivery_error, ''), '자동 재시도 횟수 초과로 만료')
               ELSE COALESCE(NULLIF(last_delivery_error, ''), '발송 유효 기간 만료')
             END,
             last_updated_at = ?
         WHERE dispatch_state IN ('queued', 'failed')
           AND telegram_message_id IS NULL
           AND (
             COALESCE(source_published_at, first_seen_at) < ?
             OR delivery_attempts >= ?
           )`,
      )
      .run(maxAttempts, nowIso, cutoff, maxAttempts);
    return Number(res.changes);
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
            `SELECT ${INCIDENT_SELECT_COLUMNS}
             FROM incidents
             WHERE dispatch_state IN ('queued', 'failed')
               AND telegram_message_id IS NULL
               AND COALESCE(source_published_at, first_seen_at) >= ?
             ORDER BY first_seen_at ASC, id ASC
             LIMIT ?`,
          )
          .all(cutoff, safeLimit) as unknown as IncidentRow[])
      : (this.db
          .prepare(
            `SELECT ${INCIDENT_SELECT_COLUMNS}
             FROM incidents
             WHERE dispatch_state IN ('queued', 'failed')
               AND telegram_message_id IS NULL
               AND COALESCE(source_published_at, first_seen_at) >= ?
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
      expired: 0,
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

  recordGatewayUsage(entry: GatewayUsageLogInput): void {
    this.db
      .prepare(
        `INSERT INTO gateway_usage_logs (
           purpose, model, status_code, ok,
           input_tokens, cached_input_tokens, output_tokens, reasoning_tokens, total_tokens,
           duration_ms, error_message, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        entry.purpose,
        entry.model,
        entry.statusCode,
        entry.ok ? 1 : 0,
        entry.inputTokens,
        entry.cachedInputTokens,
        entry.outputTokens,
        entry.reasoningTokens,
        entry.totalTokens,
        entry.durationMs,
        entry.errorMessage ? entry.errorMessage.slice(0, 300) : null,
        new Date().toISOString(),
      );
  }

  saveGatewayQuotaSnapshot(snapshot: CodexQuotaSnapshot): void {
    this.setAppState('codex_gateway_quota_snapshot', JSON.stringify(snapshot));
  }

  getGatewayQuotaSnapshot(): CodexQuotaSnapshot | null {
    const raw = this.getAppState('codex_gateway_quota_snapshot');
    if (!raw) {
      return null;
    }
    try {
      return JSON.parse(raw) as CodexQuotaSnapshot;
    } catch {
      return null;
    }
  }

  private queryUsageBucket(sinceIso?: string, purpose?: GatewayUsagePurpose): GatewayUsageBucket {
    const clauses: string[] = [];
    const params: Array<string> = [];
    if (sinceIso) {
      clauses.push('created_at >= ?');
      params.push(sinceIso);
    }
    if (purpose) {
      clauses.push('purpose = ?');
      params.push(purpose);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const row = this.db
      .prepare(
        `SELECT
           COUNT(*) AS requests,
           COALESCE(SUM(CASE WHEN ok = 1 THEN 1 ELSE 0 END), 0) AS succeeded,
           COALESCE(SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END), 0) AS failed,
           COALESCE(SUM(CASE WHEN status_code = 429 THEN 1 ELSE 0 END), 0) AS rate_limited,
           COALESCE(SUM(input_tokens), 0) AS input_tokens,
           COALESCE(SUM(cached_input_tokens), 0) AS cached_input_tokens,
           COALESCE(SUM(output_tokens), 0) AS output_tokens,
           COALESCE(SUM(reasoning_tokens), 0) AS reasoning_tokens,
           COALESCE(SUM(total_tokens), 0) AS total_tokens
         FROM gateway_usage_logs
         ${where}`,
      )
      .get(...params) as {
      requests: number;
      succeeded: number;
      failed: number;
      rate_limited: number;
      input_tokens: number;
      cached_input_tokens: number;
      output_tokens: number;
      reasoning_tokens: number;
      total_tokens: number;
    };

    return {
      requests: Number(row.requests ?? 0),
      succeeded: Number(row.succeeded ?? 0),
      failed: Number(row.failed ?? 0),
      rateLimited: Number(row.rate_limited ?? 0),
      inputTokens: Number(row.input_tokens ?? 0),
      cachedInputTokens: Number(row.cached_input_tokens ?? 0),
      outputTokens: Number(row.output_tokens ?? 0),
      reasoningTokens: Number(row.reasoning_tokens ?? 0),
      totalTokens: Number(row.total_tokens ?? 0),
    };
  }

  getGatewayUsageSummary(nowMs: number = Date.now()): GatewayUsageSummary {
    const hourIso = new Date(nowMs - 3600 * 1000).toISOString();
    const dayIso = new Date(nowMs - 24 * 3600 * 1000).toISOString();
    const weekIso = new Date(nowMs - 7 * 86400 * 1000).toISOString();
    const kstNow = new Date(nowMs + 9 * 3600 * 1000);
    const todayStartKstUtcMs =
      Date.UTC(kstNow.getUTCFullYear(), kstNow.getUTCMonth(), kstNow.getUTCDate(), 0, 0, 0) -
      9 * 3600 * 1000;
    const todayKstIso = new Date(todayStartKstUtcMs).toISOString();

    const modelRows = this.db
      .prepare(
        `SELECT model, COUNT(*) AS requests, COALESCE(SUM(total_tokens), 0) AS total_tokens
         FROM gateway_usage_logs
         WHERE created_at >= ?
         GROUP BY model
         ORDER BY total_tokens DESC, requests DESC
         LIMIT 5`,
      )
      .all(dayIso) as Array<{ model: string; requests: number; total_tokens: number }>;

    const lastRow = this.db
      .prepare('SELECT created_at FROM gateway_usage_logs ORDER BY id DESC LIMIT 1')
      .get() as { created_at: string } | undefined;

    return {
      lastHour: this.queryUsageBucket(hourIso),
      todayKst: this.queryUsageBucket(todayKstIso),
      last24Hours: this.queryUsageBucket(dayIso),
      last7Days: this.queryUsageBucket(weekIso),
      allTime: this.queryUsageBucket(),
      byPurpose24h: {
        analyze: this.queryUsageBucket(dayIso, 'analyze'),
        admin_agent: this.queryUsageBucket(dayIso, 'admin_agent'),
        probe: this.queryUsageBucket(dayIso, 'probe'),
      },
      byModel24h: modelRows.map((row) => ({
        model: row.model,
        requests: Number(row.requests),
        totalTokens: Number(row.total_tokens),
      })),
      lastCallAt: lastRow?.created_at ?? null,
      quota: this.getGatewayQuotaSnapshot(),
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
        `SELECT ${INCIDENT_SELECT_COLUMNS}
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
        `SELECT id, headline, summary_lines_json, primary_cve, entities_json,
                dispatch_state, first_seen_at
         FROM incidents
         WHERE last_updated_at >= ?
         ORDER BY
           CASE WHEN dispatch_state IN ('sent', 'queued', 'failed') THEN 0 ELSE 1 END ASC,
           last_updated_at DESC
         LIMIT ?`,
      )
      .all(cutoff, safeLimit) as Array<{
      id: number;
      headline: string;
      summary_lines_json: string;
      primary_cve: string | null;
      entities_json: string | null;
      dispatch_state: string;
      first_seen_at: string;
    }>;

    return rows.map((row) => ({
      id: row.id,
      headline: row.headline,
      primaryCve: row.primary_cve,
      firstSeenAt: row.first_seen_at,
      summary: parseStringArray(row.summary_lines_json)[0]?.slice(0, 140),
      dispatchState: row.dispatch_state as DispatchState,
      entities: parseStringArray(row.entities_json).slice(0, 6),
      matchReason: 'recent',
    }));
  }

  listRecentIncidents(limit: number, dispatchState?: DispatchState): StoredIncident[] {
    const safeLimit = Math.max(1, Math.min(limit, 30));
    const rows = dispatchState
      ? (this.db
          .prepare(
            `SELECT ${INCIDENT_SELECT_COLUMNS}
             FROM incidents
             WHERE dispatch_state = ?
             ORDER BY last_updated_at DESC, id DESC
             LIMIT ?`,
          )
          .all(dispatchState, safeLimit) as unknown as IncidentRow[])
      : (this.db
          .prepare(
            `SELECT ${INCIDENT_SELECT_COLUMNS}
             FROM incidents
             ORDER BY last_updated_at DESC, id DESC
             LIMIT ?`,
          )
          .all(safeLimit) as unknown as IncidentRow[]);

    return rows.map((row) => this.mapIncidentRow(row));
  }

  searchIncidents(query: string, limit: number): StoredIncident[] {
    const safeLimit = Math.max(1, Math.min(limit, 20));
    const cves = extractCves(query);
    const tokens = tokenizeForSimilarity(query, '', cves);
    const matchQuery = buildFtsMatchQuery([...cves, ...tokens]);

    if (matchQuery) {
      const ftsRows = this.db
        .prepare(
          `SELECT ${INCIDENT_JOIN_COLUMNS}
           FROM incidents_fts f
           JOIN incidents i ON i.id = CAST(f.incident_id AS INTEGER)
           WHERE incidents_fts MATCH ?
           ORDER BY bm25(incidents_fts, 0.0, 10.0, 5.0, 2.0) ASC, i.last_updated_at DESC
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
        `SELECT ${INCIDENT_SELECT_COLUMNS}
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
        `SELECT ${INCIDENT_SELECT_COLUMNS}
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
      entities: parseStringArray(row.entities_json),
      simhashHi: row.simhash_hi,
      simhashLo: row.simhash_lo,
      sourcePublishedAt: row.source_published_at ?? row.first_seen_at,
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
