import type {
  DispatchState,
  ExtractedArticle,
  SecurityAnalysis,
  StoredIncident,
} from '../domain/entities.js';
import { computeJaccardSimilarity } from '../domain/keywords.js';
import type { NewsRepository } from '../domain/ports.js';

export interface IncidentMatch {
  readonly incident: StoredIncident;
  readonly similarity: number;
  readonly matchedBy: 'cve' | 'similarity';
}

const CVE_LOOKBACK_DAYS = 7;
const CLUSTER_LOOKBACK_HOURS = 72;
const SIMILARITY_THRESHOLD = 0.42;

export function findMatchingIncident(
  repository: NewsRepository,
  article: ExtractedArticle,
  extraCves: readonly string[] = [],
): IncidentMatch | null {
  const allCves = [...new Set([...article.extractedCves, ...extraCves])];
  for (const cve of allCves) {
    const byCve = repository.findRecentIncidentByCve(cve, CVE_LOOKBACK_DAYS);
    if (byCve) {
      return { incident: byCve, similarity: 1, matchedBy: 'cve' };
    }
  }

  if (article.tokens.length === 0) {
    return null;
  }

  const candidates = repository.findRecentIncidentCandidates(
    article.tokens,
    CLUSTER_LOOKBACK_HOURS,
    10,
  );

  let best: IncidentMatch | null = null;
  for (const candidate of candidates) {
    const similarity = computeJaccardSimilarity(article.tokens, candidate.tokens);
    if (similarity >= SIMILARITY_THRESHOLD && (!best || similarity > best.similarity)) {
      best = { incident: candidate, similarity, matchedBy: 'similarity' };
    }
  }

  return best;
}

export interface DispatchThresholds {
  readonly minSeverityKr?: number;
  readonly minSeverityGlobal?: number;
}

export function decideInitialDispatch(
  analysis: SecurityAnalysis,
  thresholds: DispatchThresholds = {},
): DispatchState | null {
  if (!analysis.isSecurityIncident || analysis.region === 'DROP') {
    return null;
  }

  if (analysis.verification === 'unverified') {
    return 'held_unverified';
  }

  const minKr = thresholds.minSeverityKr ?? 5;
  const minGlobal = thresholds.minSeverityGlobal ?? 7;

  if (analysis.region === 'KR' || analysis.region === 'GLOBAL_KR_RELATED') {
    return analysis.severity >= minKr ? 'sent' : 'low_severity';
  }

  return analysis.severity >= minGlobal ? 'sent' : 'low_severity';
}

export function shouldSendFollowUp(
  existing: StoredIncident,
  incoming: SecurityAnalysis,
): boolean {
  if (existing.telegramMessageId === null) {
    return false;
  }

  const becameOfficial =
    existing.verification !== 'official' && incoming.verification === 'official';
  const severitySpiked = incoming.severity >= existing.severity + 2 && incoming.severity >= 7;

  return becameOfficial || severitySpiked;
}
