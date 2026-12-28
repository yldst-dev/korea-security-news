import { XMLParser } from 'fast-xml-parser';
import {
  type DateTimezone,
  extractDateFromUrl,
  parseKoreanOrIsoDate,
} from '../../domain/dates.js';
import type { RawFeedItem, SourceConfig, SourceSyncState } from '../../domain/entities.js';
import type { FetchResult, SourceFetcher } from '../../domain/ports.js';
import { safeFetchText } from '../http/safe-fetch.js';

const MAX_ITEMS_PER_POLL = 25;

const xmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  trimValues: true,
});

function stripHtml(value: unknown): string {
  if (typeof value !== 'string') {
    return '';
  }
  return value
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function extractText(field: unknown): string {
  if (typeof field === 'string') {
    return field.trim();
  }
  if (typeof field === 'number') {
    return String(field);
  }
  if (field && typeof field === 'object' && '#text' in field) {
    return extractText((field as { '#text': unknown })['#text']);
  }
  return '';
}

function extractLink(entry: Record<string, unknown>, baseUrl: string): string {
  const origLink = extractText(entry['feedburner:origLink']);
  if (origLink) {
    return new URL(origLink, baseUrl).toString();
  }
  const link = entry.link;
  if (typeof link === 'string' && link.trim()) {
    return new URL(link.trim(), baseUrl).toString();
  }
  if (Array.isArray(link)) {
    const alternate = link.find(
      (item) => item && typeof item === 'object' && (item as Record<string, unknown>)['@_rel'] === 'alternate',
    ) ?? link[0];
    if (alternate && typeof alternate === 'object') {
      const href = (alternate as Record<string, unknown>)['@_href'];
      if (typeof href === 'string' && href.trim()) {
        return new URL(href.trim(), baseUrl).toString();
      }
    }
  }
  if (link && typeof link === 'object') {
    const href = (link as Record<string, unknown>)['@_href'];
    if (typeof href === 'string' && href.trim()) {
      return new URL(href.trim(), baseUrl).toString();
    }
  }
  return '';
}

function toIsoDate(raw: unknown, url: string, defaultTz: DateTimezone): string {
  const text = extractText(raw);
  if (text) {
    const parsed = parseKoreanOrIsoDate(text, Date.now(), defaultTz);
    if (parsed) {
      return parsed;
    }
  }
  return extractDateFromUrl(url, Date.now(), defaultTz) ?? '';
}

export class RssSourceFetcher implements SourceFetcher {
  canHandle(source: SourceConfig): boolean {
    return source.kind === 'rss';
  }

  async fetch(source: SourceConfig, state: SourceSyncState | null): Promise<FetchResult> {
    const res = await safeFetchText(source.url, {
      etag: state?.etag ?? null,
      lastModified: state?.lastModified ?? null,
      accept: 'application/rss+xml,application/atom+xml,application/xml,text/xml;q=0.9,*/*;q=0.8',
    });

    if (res.notModified) {
      return {
        items: [],
        etag: res.etag,
        lastModified: res.lastModified,
        notModified: true,
      };
    }

    const parsed = xmlParser.parse(res.text) as Record<string, unknown>;
    const rssChannel = (parsed.rss as Record<string, unknown> | undefined)?.channel as
      | Record<string, unknown>
      | undefined;
    const atomFeed = parsed.feed as Record<string, unknown> | undefined;

    const rawList = rssChannel?.item ?? atomFeed?.entry ?? [];
    const entries: Record<string, unknown>[] = Array.isArray(rawList)
      ? (rawList as Record<string, unknown>[])
      : rawList && typeof rawList === 'object'
        ? [rawList as Record<string, unknown>]
        : [];

    const items: RawFeedItem[] = [];
    for (const entry of entries.slice(0, MAX_ITEMS_PER_POLL)) {
      const title = stripHtml(extractText(entry.title));
      let url = '';
      try {
        url = extractLink(entry, source.url);
      } catch {
        continue;
      }
      if (!title || !url) {
        continue;
      }

      const rawDesc =
        extractText(entry['content:encoded']) ||
        extractText(entry.description) ||
        extractText(entry.summary) ||
        extractText(entry.content);

      const defaultTz: DateTimezone = source.region === 'GLOBAL' ? 'UTC' : 'KST';
      const publishedAt = toIsoDate(
        entry.pubDate ?? entry.published ?? entry.updated ?? entry['dc:date'],
        url,
        defaultTz,
      );

      const entryPublisher = stripHtml(extractText(entry.source));
      const resolvedSourceName =
        source.id === 'google-news-kr-rss' && entryPublisher
          ? entryPublisher
          : source.name;

      items.push({
        sourceId: source.id,
        sourceName: resolvedSourceName,
        sourceTier: source.tier,
        sourceRegion: source.region,
        url,
        title,
        snippet: stripHtml(rawDesc).slice(0, 2000),
        publishedAt,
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
