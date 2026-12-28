import { isWithinFreshnessWindow, parseKoreanOrIsoDate } from '../../domain/dates.js';
import type { RawFeedItem, SourceConfig, SourceSyncState } from '../../domain/entities.js';
import type { FetchResult, SourceFetcher } from '../../domain/ports.js';
import { safeFetchText } from '../http/safe-fetch.js';

interface CisaKevEntry {
  cveID?: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  shortDescription?: string;
  requiredAction?: string;
  dueDate?: string;
  knownRansomwareCampaignUse?: string;
}

interface RansomwareVictimEntry {
  victim?: string;
  post_title?: string;
  group?: string;
  group_name?: string;
  country?: string;
  activity?: string;
  discovered?: string;
  published?: string;
  description?: string;
  post_url?: string;
  website?: string;
}

async function fetchEpssScore(cve: string): Promise<string | null> {
  try {
    const res = await safeFetchText(
      `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cve)}`,
      { timeoutMs: 5000, accept: 'application/json' },
    );
    const data = JSON.parse(res.text) as {
      data?: Array<{ epss?: string; percentile?: string }>;
    };
    const row = data.data?.[0];
    if (!row?.epss) {
      return null;
    }
    const prob = (Number(row.epss) * 100).toFixed(1);
    const pct = row.percentile ? (Number(row.percentile) * 100).toFixed(0) : null;
    return pct ? `EPSS ${prob}% (상위 ${100 - Number(pct)}%)` : `EPSS ${prob}%`;
  } catch {
    return null;
  }
}

export class JsonFeedSourceFetcher implements SourceFetcher {
  private readonly maxArticleAgeHours: number;
  private readonly fetchFn: typeof fetch | undefined;

  constructor(maxArticleAgeHours: number = 24, fetchFn?: typeof fetch) {
    this.maxArticleAgeHours = maxArticleAgeHours;
    this.fetchFn = fetchFn;
  }

  canHandle(source: SourceConfig): boolean {
    return source.kind === 'cisa-kev' || source.kind === 'ransomware-kr';
  }

  async fetch(source: SourceConfig, state: SourceSyncState | null): Promise<FetchResult> {
    let res;
    let usedFallback = false;

    try {
      res = await safeFetchText(source.url, {
        etag: state?.etag ?? null,
        lastModified: state?.lastModified ?? null,
        accept: 'application/json',
        ...(this.fetchFn ? { fetchFn: this.fetchFn, retryDelayMs: 10 } : {}),
      });
    } catch (primaryErr) {
      if (!source.fallbackUrl) {
        throw primaryErr;
      }
      res = await safeFetchText(source.fallbackUrl, {
        accept: 'application/json',
        ...(this.fetchFn ? { fetchFn: this.fetchFn, retryDelayMs: 10 } : {}),
      });
      usedFallback = true;
    }

    if (res.notModified) {
      return {
        items: [],
        etag: res.etag,
        lastModified: res.lastModified,
        notModified: true,
      };
    }

    if (source.kind === 'cisa-kev') {
      const payload = JSON.parse(res.text) as { vulnerabilities?: CisaKevEntry[] };
      const recent = (payload.vulnerabilities ?? [])
        .filter((v) => {
          if (!v.cveID || !v.dateAdded) {
            return false;
          }
          const iso = parseKoreanOrIsoDate(v.dateAdded, Date.now(), 'UTC');
          return iso !== null && isWithinFreshnessWindow(iso, this.maxArticleAgeHours);
        })
        .slice(0, 15);

      const items: RawFeedItem[] = [];
      for (const entry of recent) {
        const cve = entry.cveID ?? '';
        const epss = await fetchEpssScore(cve);
        const title = `[CISA KEV] ${cve} ${entry.vendorProject ?? ''} ${entry.product ?? ''} - ${entry.vulnerabilityName ?? ''}`.trim();
        const parts = [
          `CVE: ${cve}`,
          `제품: ${entry.vendorProject ?? ''} ${entry.product ?? ''}`,
          `설명: ${entry.shortDescription ?? ''}`,
          `권고 조치: ${entry.requiredAction ?? ''}`,
          `조치 기한: ${entry.dueDate ?? ''}`,
          `랜섬웨어 악용 여부: ${entry.knownRansomwareCampaignUse ?? 'Unknown'}`,
          epss ? `악용 예측 점수: ${epss}` : '',
        ].filter(Boolean);

        items.push({
          sourceId: source.id,
          sourceName: source.name,
          sourceTier: source.tier,
          sourceRegion: source.region,
          url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`,
          title,
          snippet: parts.join('\n'),
          publishedAt:
            (entry.dateAdded ? parseKoreanOrIsoDate(entry.dateAdded, Date.now(), 'UTC') : null) ??
            '',
        });
      }

      return {
        items,
        etag: res.etag,
        lastModified: res.lastModified,
        notModified: false,
      };
    }

    const entries = JSON.parse(res.text) as RansomwareVictimEntry[];
    const items: RawFeedItem[] = [];
    const filteredEntries = (Array.isArray(entries) ? entries : []).filter((entry) => {
      if (!usedFallback) {
        return true;
      }
      return (entry.country ?? '').trim().toUpperCase() === 'KR';
    });

    for (const entry of filteredEntries.slice(0, 20)) {
      const victim = (entry.victim ?? entry.post_title ?? '').trim();
      const group = (entry.group ?? entry.group_name ?? 'unknown').trim();
      const discoveredRaw = entry.discovered ?? entry.published ?? '';
      const iso = discoveredRaw ? parseKoreanOrIsoDate(discoveredRaw, Date.now(), 'UTC') : null;
      if (!victim || !iso || !isWithinFreshnessWindow(iso, this.maxArticleAgeHours)) {
        continue;
      }

      const keyUrl = `https://www.ransomware.live/id/${encodeURIComponent(`${group}-${victim}`)}`;
      const snippet = [
        `피해 주장 대상(KR): ${victim}`,
        `랜섬웨어 조직: ${group}`,
        entry.activity ? `업종: ${entry.activity}` : '',
        entry.description ? `주장 내용: ${entry.description}` : '',
        `탐지 시각: ${discoveredRaw}`,
        '주의: 다크웹 유출 사이트 게시 기반 미확인 주장입니다.',
      ]
        .filter(Boolean)
        .join('\n');

      items.push({
        sourceId: source.id,
        sourceName: source.name,
        sourceTier: 'darkweb',
        sourceRegion: 'KR',
        url: keyUrl,
        title: `[다크웹 주장] ${group} 랜섬웨어, 한국 ${victim} 공격 주장`,
        snippet,
        publishedAt: iso,
      });
    }

    return {
      items,
      etag: res.etag,
      lastModified: res.lastModified,
      notModified: false,
    };
  }
}
