import type {
  DispatchState,
  ExtractedArticle,
  RecentIncidentDigest,
  SecurityAnalysis,
  StoredIncident,
} from '../domain/entities.js';
import {
  buildCharacterShingles,
  computeContainmentSimilarity,
  computeDiceSimilarity,
  computeJaccardSimilarity,
  computeSimHash64,
  extractEntities,
  hammingDistance64,
  tokenizeForSimilarity,
} from '../domain/keywords.js';
import type { NewsRepository } from '../domain/ports.js';

export interface IncidentMatch {
  readonly incident: StoredIncident;
  readonly similarity: number;
  readonly matchedBy: 'cve' | 'similarity' | 'llm';
}

const ENTITY_LOOKBACK_DAYS = 365;
const CLUSTER_LOOKBACK_HOURS = 365 * 24;
const RECENT_DIGEST_HOURS = 72;
const SHORTLIST_MAX_ITEMS = 18;

const SHARED_THREAT_ACTORS = new Set([
  'lockbit',
  'qilin',
  'akira',
  'cl0p',
  'alphv',
  'blackcat',
  'ransomhub',
  'medusa',
  'play',
  'blackbasta',
  'lazarus',
  'kimsuky',
  'andariel',
  'apt38',
  'scarCruft',
  'scarcruft',
]);

const ESCALATION_SIGNALS = [
  '긴급 패치',
  '패치 배포',
  '패치 공개',
  '보안공지',
  '보안 권고',
  'cisa kev',
  '과징금',
  '시정명령',
  '적극 악용',
  '실제 악용',
  'poc 공개',
  '익스플로잇 공개',
  '피해 확대',
  '추가 유출',
  'actively exploited',
  'in the wild',
  'patch released',
  'emergency patch',
];

function stripCveEntities(entities: readonly string[]): string[] {
  return entities.filter((e) => !e.startsWith('cve:'));
}

function getSpecificTargetEntities(entities: readonly string[]): string[] {
  return stripCveEntities(entities).filter((e) => !SHARED_THREAT_ACTORS.has(e));
}

function hasConflictingIdentity(
  incomingCves: readonly string[],
  incomingEntities: readonly string[],
  candidate: StoredIncident,
): boolean {
  if (incomingCves.length > 0 && candidate.cves.length > 0) {
    const candidateCveSet = new Set(candidate.cves.map((c) => c.toUpperCase()));
    const sharedCve = incomingCves.some((c) => candidateCveSet.has(c.toUpperCase()));
    if (!sharedCve) {
      return true;
    }
  }

  const candidateEntities =
    candidate.entities && candidate.entities.length > 0
      ? candidate.entities
      : extractEntities(candidate.headline, candidate.summaryLines.join(' '), candidate.cves);

  const incomingTargets = getSpecificTargetEntities(incomingEntities);
  const candidateTargets = getSpecificTargetEntities(candidateEntities);

  if (incomingTargets.length > 0 && candidateTargets.length > 0) {
    const candidateSet = new Set(candidateTargets);
    const sharedTarget = incomingTargets.some((t) => candidateSet.has(t));
    if (!sharedTarget) {
      return true;
    }
  }

  return false;
}

export function hasEscalationSignal(article: ExtractedArticle): boolean {
  const text = `${article.title} ${article.body.slice(0, 600)}`.toLowerCase();
  return ESCALATION_SIGNALS.some((kw) => text.includes(kw));
}

function scoreCandidateSimilarity(params: {
  readonly titleShingles: ReadonlySet<string>;
  readonly fullShingles: ReadonlySet<string>;
  readonly combinedTokens: readonly string[];
  readonly extraTokens: readonly string[];
  readonly simhash: { readonly hi: number; readonly lo: number };
  readonly candidate: StoredIncident;
  readonly isPostLlm: boolean;
}): { readonly matched: boolean; readonly score: number; readonly matchedBy: 'similarity' } {
  const { titleShingles, fullShingles, combinedTokens, extraTokens, simhash, candidate, isPostLlm } =
    params;

  const candidateSummary = candidate.summaryLines.join(' ');
  const candidateTitleShingles = buildCharacterShingles(candidate.headline);
  const candidateFullShingles = buildCharacterShingles(`${candidate.headline} ${candidateSummary}`);

  const titleDice = computeDiceSimilarity(titleShingles, candidateTitleShingles);
  const fullDice = computeDiceSimilarity(fullShingles, candidateFullShingles);
  const titleVsFullContainment = computeContainmentSimilarity(titleShingles, candidateFullShingles);
  const fullContainment = computeContainmentSimilarity(fullShingles, candidateFullShingles);
  const jaccard = computeJaccardSimilarity(combinedTokens, candidate.tokens);
  const extraJaccard =
    extraTokens.length > 0 ? computeJaccardSimilarity(extraTokens, candidate.tokens) : 0;

  let hamming = 64;
  if (candidate.simhashHi !== null && candidate.simhashHi !== undefined && candidate.simhashLo !== null && candidate.simhashLo !== undefined) {
    hamming = hammingDistance64(simhash, {
      hi: candidate.simhashHi >>> 0,
      lo: candidate.simhashLo >>> 0,
    });
  }

  const simhashScore = hamming <= 64 ? 1 - hamming / 64 : 0;
  const bestLexical = Math.max(titleDice, fullDice, jaccard, extraJaccard);

  if (hamming <= 3 && (titleDice >= 0.48 || fullDice >= 0.45)) {
    return { matched: true, score: Math.max(simhashScore, bestLexical), matchedBy: 'similarity' };
  }

  const titleDiceThreshold = isPostLlm ? 0.56 : 0.66;
  const fullDiceThreshold = isPostLlm ? 0.52 : 0.58;
  const containmentThreshold = isPostLlm ? 0.72 : 0.78;

  if (titleDice >= titleDiceThreshold && Math.min(titleShingles.size, candidateTitleShingles.size) >= 5) {
    return { matched: true, score: titleDice, matchedBy: 'similarity' };
  }

  if (fullDice >= fullDiceThreshold) {
    return { matched: true, score: fullDice, matchedBy: 'similarity' };
  }

  if (
    titleVsFullContainment.minSize >= 6 &&
    titleVsFullContainment.score >= containmentThreshold &&
    titleDice >= 0.42
  ) {
    return { matched: true, score: titleVsFullContainment.score, matchedBy: 'similarity' };
  }

  if (
    fullContainment.minSize >= 8 &&
    fullContainment.score >= 0.80 &&
    fullDice >= 0.45
  ) {
    return { matched: true, score: fullContainment.score, matchedBy: 'similarity' };
  }

  if (Math.max(jaccard, extraJaccard) >= 0.42) {
    return { matched: true, score: Math.max(jaccard, extraJaccard), matchedBy: 'similarity' };
  }

  return { matched: false, score: bestLexical, matchedBy: 'similarity' };
}

function collectCandidatePool(
  repository: NewsRepository,
  tokens: readonly string[],
  entities: readonly string[],
  simhash: { readonly hi: number; readonly lo: number },
): StoredIncident[] {
  const byId = new Map<number, StoredIncident>();

  for (const hit of repository.findIncidentsByEntities(entities, ENTITY_LOOKBACK_DAYS, 20)) {
    byId.set(hit.id, hit);
  }

  for (const hit of repository.findIncidentsBySimHash(simhash.hi, simhash.lo, 6, 15)) {
    if (!byId.has(hit.incident.id)) {
      byId.set(hit.incident.id, hit.incident);
    }
  }

  if (tokens.length > 0) {
    for (const hit of repository.findRecentIncidentCandidates(tokens, CLUSTER_LOOKBACK_HOURS, 25)) {
      if (!byId.has(hit.id)) {
        byId.set(hit.id, hit);
      }
    }
  }

  return [...byId.values()];
}

export function findMatchingIncident(
  repository: NewsRepository,
  article: ExtractedArticle,
  extraCves: readonly string[] = [],
  extraTokens: readonly string[] = [],
  translatedHeadline?: string,
  translatedSummary?: string,
): IncidentMatch | null {
  const allCves = [...new Set([...article.extractedCves, ...extraCves])];
  const probeTitle = translatedHeadline ?? article.title;
  const probeLead = translatedSummary
    ? `${translatedSummary} ${article.body.slice(0, 300)}`
    : article.body.slice(0, 400);
  const incomingEntities = extractEntities(
    `${article.title} ${translatedHeadline ?? ''}`,
    probeLead,
    allCves,
  );

  for (const cve of allCves) {
    const byCve = repository.findRecentIncidentByCve(cve);
    if (byCve) {
      return { incident: byCve, similarity: 1, matchedBy: 'cve' };
    }
  }

  const combinedTokens =
    extraTokens.length > 0 ? [...new Set([...extraTokens, ...article.tokens])] : article.tokens;

  if (combinedTokens.length === 0 && incomingEntities.length === 0) {
    return null;
  }

  const simhash = computeSimHash64(probeTitle, probeLead, incomingEntities);
  const candidates = collectCandidatePool(repository, combinedTokens, incomingEntities, simhash);

  const titleShingles = buildCharacterShingles(probeTitle);
  const fullShingles = buildCharacterShingles(`${probeTitle} ${probeLead.slice(0, 300)}`);
  const isPostLlm = Boolean(translatedHeadline);

  let best: IncidentMatch | null = null;
  for (const candidate of candidates) {
    if (hasConflictingIdentity(allCves, incomingEntities, candidate)) {
      continue;
    }

    const evalResult = scoreCandidateSimilarity({
      titleShingles,
      fullShingles,
      combinedTokens,
      extraTokens,
      simhash,
      candidate,
      isPostLlm,
    });

    if (evalResult.matched && (!best || evalResult.score > best.similarity)) {
      best = {
        incident: candidate,
        similarity: evalResult.score,
        matchedBy: evalResult.matchedBy,
      };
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

  const summaryText = analysis.summaryLines.join(' ');
  const translatedTokens = tokenizeForSimilarity(analysis.headline, summaryText, analysis.cves);
  return findMatchingIncident(
    repository,
    article,
    analysis.cves,
    translatedTokens,
    analysis.headline,
    summaryText,
  );
}

function toDigest(
  incident: StoredIncident,
  matchReason: 'recent' | 'entity' | 'fts' | 'simhash',
): RecentIncidentDigest {
  return {
    id: incident.id,
    headline: incident.headline,
    primaryCve: incident.primaryCve,
    firstSeenAt: incident.firstSeenAt,
    summary: incident.summaryLines[0]?.slice(0, 140),
    dispatchState: incident.dispatchState,
    entities: incident.entities?.slice(0, 6),
    matchReason,
  };
}

export function buildDedupCandidateShortlist(
  repository: NewsRepository,
  article: ExtractedArticle,
): RecentIncidentDigest[] {
  const seenIds = new Set<number>();
  const shortlist: RecentIncidentDigest[] = [];

  const pushDigest = (digest: RecentIncidentDigest): void => {
    if (seenIds.has(digest.id) || shortlist.length >= SHORTLIST_MAX_ITEMS) {
      return;
    }
    seenIds.add(digest.id);
    shortlist.push(digest);
  };

  const recentDigests = repository.listRecentIncidentDigests(RECENT_DIGEST_HOURS, 10);
  for (const item of recentDigests.slice(0, 6)) {
    pushDigest(item);
  }

  const entities = extractEntities(article.title, article.body.slice(0, 400), article.extractedCves);
  const entityHits = repository.findIncidentsByEntities(entities, ENTITY_LOOKBACK_DAYS, 8);
  for (const incident of entityHits.slice(0, 5)) {
    pushDigest(toDigest(incident, 'entity'));
  }

  const ftsHits = repository.findRecentIncidentCandidates(
    article.tokens,
    CLUSTER_LOOKBACK_HOURS,
    10,
  );
  for (const incident of ftsHits.slice(0, 5)) {
    pushDigest(toDigest(incident, 'fts'));
  }

  const simhash = computeSimHash64(article.title, article.body.slice(0, 400), entities);
  const simhashHits = repository.findIncidentsBySimHash(simhash.hi, simhash.lo, 6, 6);
  for (const hit of simhashHits.slice(0, 4)) {
    pushDigest(toDigest(hit.incident, 'simhash'));
  }

  for (const item of recentDigests.slice(6)) {
    pushDigest(item);
  }
  for (const incident of entityHits.slice(5)) {
    pushDigest(toDigest(incident, 'entity'));
  }
  for (const incident of ftsHits.slice(5)) {
    pushDigest(toDigest(incident, 'fts'));
  }

  return shortlist;
}

export function findSentDuplicateForQueuedIncident(
  repository: NewsRepository,
  incident: StoredIncident,
): StoredIncident | null {
  const entities =
    incident.entities && incident.entities.length > 0
      ? incident.entities
      : extractEntities(incident.headline, incident.summaryLines.join(' '), incident.cves);
  const simhash =
    incident.simhashHi !== null &&
    incident.simhashHi !== undefined &&
    incident.simhashLo !== null &&
    incident.simhashLo !== undefined
      ? { hi: incident.simhashHi >>> 0, lo: incident.simhashLo >>> 0 }
      : computeSimHash64(incident.headline, incident.summaryLines.join(' '), entities);

  if (incident.cves.length > 0) {
    const cveEntities = incident.cves.map((cve) => `cve:${cve.toUpperCase()}`);
    const cveHits = repository.findIncidentsByEntities(cveEntities, 3650, 10);
    const sentCveHit = cveHits.find(
      (c) => c.id !== incident.id && c.dispatchState === 'sent' && c.telegramMessageId !== null,
    );
    if (sentCveHit) {
      return sentCveHit;
    }
  }

  const candidates = collectCandidatePool(repository, incident.tokens, entities, simhash).filter(
    (c) => c.id !== incident.id && c.dispatchState === 'sent' && c.telegramMessageId !== null,
  );

  const titleShingles = buildCharacterShingles(incident.headline);
  const fullShingles = buildCharacterShingles(
    `${incident.headline} ${incident.summaryLines.join(' ').slice(0, 300)}`,
  );

  for (const candidate of candidates) {
    if (hasConflictingIdentity(incident.cves, entities, candidate)) {
      continue;
    }
    const evalResult = scoreCandidateSimilarity({
      titleShingles,
      fullShingles,
      combinedTokens: incident.tokens,
      extraTokens: [],
      simhash,
      candidate,
      isPostLlm: true,
    });
    if (evalResult.matched) {
      return candidate;
    }
  }

  return null;
}

export interface DispatchThresholds {
  readonly minSeverityKr?: number;
  readonly minSeverityGlobal?: number;
}

export function decideInitialDispatch(
  analysis: SecurityAnalysis,
  thresholds: DispatchThresholds = {},
): DispatchState | null {
  if (!analysis.isSecurityIncident || analysis.region === 'DROP' || analysis.isStaleRehash) {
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

  if (incoming.isStaleRehash) {
    return false;
  }

  if (incoming.updateType !== undefined) {
    return incoming.updateType !== 'none';
  }

  const becameOfficial =
    existing.verification !== 'official' && incoming.verification === 'official';
  const severitySpiked = incoming.severity >= existing.severity + 2 && incoming.severity >= 7;

  return becameOfficial || severitySpiked;
}
