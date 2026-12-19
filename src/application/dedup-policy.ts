import type {
  DispatchState,
  ExtractedArticle,
  SecurityAnalysis,
  StoredIncident,
} from '../domain/entities.js';
import { computeJaccardSimilarity, tokenizeForSimilarity } from '../domain/keywords.js';
import type { NewsRepository } from '../domain/ports.js';

export interface IncidentMatch {
  readonly incident: StoredIncident;
  readonly similarity: number;
  readonly matchedBy: 'cve' | 'similarity' | 'llm';
}

const CVE_LOOKBACK_DAYS = 7;
const CLUSTER_LOOKBACK_HOURS = 72;
const SIMILARITY_THRESHOLD = 0.42;

export function findMatchingIncident(
  repository: NewsRepository,
  article: ExtractedArticle,
  extraCves: readonly string[] = [],
  extraTokens: readonly string[] = [],
): IncidentMatch | null {
  const allCves = [...new Set([...article.extractedCves, ...extraCves])];
  for (const cve of allCves) {
    const byCve = repository.findRecentIncidentByCve(cve, CVE_LOOKBACK_DAYS);
    if (byCve) {
      return { incident: byCve, similarity: 1, matchedBy: 'cve' };
    }
  }

  const combinedTokens =
    extraTokens.length > 0 ? [...new Set([...article.tokens, ...extraTokens])] : article.tokens;

  if (combinedTokens.length === 0) {
    return null;
  }

  const candidates = repository.findRecentIncidentCandidates(
    combinedTokens,
    CLUSTER_LOOKBACK_HOURS,
    10,
  );

  let best: IncidentMatch | null = null;
  for (const candidate of candidates) {
    const similarity = computeJaccardSimilarity(combinedTokens, candidate.tokens);
    const koreanOnlySimilarity =
      extraTokens.length > 0 ? computeJaccardSimilarity(extraTokens, candidate.tokens) : 0;
    const score = Math.max(similarity, koreanOnlySimilarity);
    if (score >= SIMILARITY_THRESHOLD && (!best || score > best.similarity)) {
      best = { incident: candidate, similarity: score, matchedBy: 'similarity' };
    }
  }

  return best;
}

export function findMatchingIncidentAfterAnalysis(
  repository: NewsRepository,
  article: ExtractedArticle,
  analysis: SecurityAnalysis,
): IncidentMatch | null {
  if (analysis.duplicateOfIncidentId !== null) {
    const byId = repository.getIncidentById(analysis.duplicateOfIncidentId);
    if (byId) {
      return { incident: byId, similarity: 0.98, matchedBy: 'llm' };
    }
  }

  const translatedTokens = tokenizeForSimilarity(analysis.headline, '', analysis.cves);
  return findMatchingIncident(repository, article, analysis.cves, translatedTokens);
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
