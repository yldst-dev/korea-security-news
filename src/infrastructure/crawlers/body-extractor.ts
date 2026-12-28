import { Readability } from '@mozilla/readability';
import { load } from 'cheerio';
import { parseHTML } from 'linkedom';
import {
  type DateTimezone,
  extractDateFromText,
  extractDateFromUrl,
  parseKoreanOrIsoDate,
} from '../../domain/dates.js';
import type { RawFeedItem } from '../../domain/entities.js';
import { canonicalizeUrl } from '../../domain/keywords.js';
import type { BodyExtractor } from '../../domain/ports.js';
import { safeFetchText } from '../http/safe-fetch.js';

function cleanText(raw: string): string {
  return raw.replace(/\s+/g, ' ').trim();
}

function getBaseDomain(hostname: string): string {
  const parts = hostname.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) {
    return parts.join('.');
  }
  const lastTwo = parts.slice(-2).join('.');
  if (/^(?:co|or|go|ac|ne|re)\.[a-z]{2}$/.test(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function resolveSafeCanonicalFromHtml(html: string, currentUrl: string): string {
  const $ = load(html);
  const candidates = [
    $('link[rel="canonical"]').first().attr('href'),
    $('meta[property="og:url"]').first().attr('content'),
  ];

  let currentParsed: URL;
  try {
    currentParsed = new URL(currentUrl);
  } catch {
    return currentUrl;
  }
  const currentBase = getBaseDomain(currentParsed.hostname);

  for (const raw of candidates) {
    if (!raw?.trim()) {
      continue;
    }
    try {
      const resolved = new URL(raw.trim(), currentUrl);
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
        continue;
      }
      if (getBaseDomain(resolved.hostname) !== currentBase) {
        continue;
      }
      if (resolved.pathname.length <= 1 && currentParsed.pathname.length > 1) {
        continue;
      }
      return canonicalizeUrl(resolved.toString());
    } catch {
      continue;
    }
  }

  return canonicalizeUrl(currentUrl);
}

function collectJsonLdDates(node: unknown, published: string[], created: string[]): void {
  if (!node || typeof node !== 'object') {
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) {
      collectJsonLdDates(item, published, created);
    }
    return;
  }
  const obj = node as Record<string, unknown>;
  if (typeof obj.datePublished === 'string' && obj.datePublished.trim()) {
    published.push(obj.datePublished.trim());
  }
  if (typeof obj.dateCreated === 'string' && obj.dateCreated.trim()) {
    created.push(obj.dateCreated.trim());
  }
  if (obj['@graph']) {
    collectJsonLdDates(obj['@graph'], published, created);
  }
}

export function extractPublishedAtFromHtml(
  html: string,
  defaultTz: DateTimezone = 'KST',
  nowMs: number = Date.now(),
): string | null {
  const $ = load(html);

  const jsonLdPublished: string[] = [];
  const jsonLdCreated: string[] = [];
  $('script[type="application/ld+json"]').each((_i, el) => {
    const rawJson = $(el).contents().text().trim();
    if (!rawJson) {
      return;
    }
    try {
      const parsed = JSON.parse(rawJson) as unknown;
      collectJsonLdDates(parsed, jsonLdPublished, jsonLdCreated);
    } catch {
      return;
    }
  });

  for (const raw of [...jsonLdPublished, ...jsonLdCreated]) {
    const parsed = parseKoreanOrIsoDate(raw, nowMs, defaultTz);
    if (parsed) {
      return parsed;
    }
  }

  const metaCandidates = [
    $('[data-date-time]').first().attr('data-date-time'),
    $('meta[property="article:published_time"]').first().attr('content'),
    $('meta[name="article:published_time"]').first().attr('content'),
    $('meta[property="og:published_time"]').first().attr('content'),
    $('meta[property="og:regDate"]').first().attr('content'),
    $('meta[name="pubdate"]').first().attr('content'),
    $('meta[name="publish-date"]').first().attr('content'),
    $('meta[itemprop="datePublished"]').first().attr('content'),
    $('meta[name="dcterms.created"]').first().attr('content'),
    $('meta[name="DC.date.issued"]').first().attr('content'),
    $('meta[name="parsely-pub-date"]').first().attr('content'),
    $('meta[name="sailthru.date"]').first().attr('content'),
    $('meta[property="dd:published_time"]').first().attr('content'),
    $('time[datetime]').first().attr('datetime'),
    $('time').first().text().trim(),
  ];

  for (const raw of metaCandidates) {
    if (!raw) {
      continue;
    }
    const parsed = parseKoreanOrIsoDate(raw, nowMs, defaultTz);
    if (parsed) {
      return parsed;
    }
  }

  const bylineSelectors = [
    '.media_end_head_info_datestamp_time',
    '.info_view',
    '.regview',
    '.article_info',
    '.view_info',
    '#news_util01',
    '.board_view_info',
    '.byline',
    '.date',
  ];
  for (const selector of bylineSelectors) {
    const text = cleanText($(selector).first().text());
    if (!text) {
      continue;
    }
    const extracted = extractDateFromText(text, nowMs, defaultTz);
    if (extracted) {
      return extracted;
    }
  }

  return null;
}

function extractBySiteSelector(url: string, html: string): { title: string; body: string } | null {
  const $ = load(html);
  $('script, style, iframe, noscript, aside, nav, footer').remove();

  const hostname = new URL(url).hostname.toLowerCase();

  if (hostname === 'n.news.naver.com') {
    const title = cleanText($('#title_area, h2.media_end_head_headline').first().text());
    const body = cleanText($('#dic_area, #newsct_article').first().text());
    if (body.length >= 60) {
      return { title, body };
    }
  }

  if (hostname.includes('boannews.com') || hostname.includes('dailysecu.com')) {
    const title = cleanText($('h1, h3.heading, #news_title02').first().text());
    const body = cleanText($('#article-view-content-div, #news_content').first().text());
    if (body.length >= 60) {
      return { title, body };
    }
  }

  if (hostname.includes('boho.or.kr') || hostname.includes('pipc.go.kr')) {
    const title = cleanText($('.view_tit, .board_view_tit, h3, h4').first().text());
    const body = cleanText(
      $('.view_cont, .board_view_cont, .content_view, table.board_view').first().text(),
    );
    if (body.length >= 40) {
      return { title, body };
    }
  }

  if (hostname.includes('zdnet.co.kr') || hostname.includes('etnews.com')) {
    const title = cleanText($('h1, .news_head h1, .article_title').first().text());
    const body = cleanText($('#articleBody, .view_cont, .article_txt').first().text());
    if (body.length >= 60) {
      return { title, body };
    }
  }

  return null;
}

function extractByReadability(html: string): { title: string; body: string } | null {
  const { document } = parseHTML(html);
  const reader = new Readability(document as unknown as Document);
  const parsed = reader.parse();
  if (!parsed?.textContent) {
    return null;
  }
  const body = cleanText(parsed.textContent);
  if (body.length < 60) {
    return null;
  }
  return {
    title: cleanText(parsed.title ?? ''),
    body,
  };
}

export class HtmlBodyExtractor implements BodyExtractor {
  async extract(
    item: RawFeedItem,
    shouldFetchBody: boolean,
  ): Promise<{ canonicalUrl: string; title: string; body: string; publishedAt?: string | null }> {
    const fallbackUrl = canonicalizeUrl(item.url);
    const defaultTz: DateTimezone = item.sourceRegion === 'GLOBAL' ? 'UTC' : 'KST';

    if (!shouldFetchBody) {
      return {
        canonicalUrl: fallbackUrl,
        title: item.title,
        body: item.snippet,
        publishedAt: extractDateFromUrl(fallbackUrl, Date.now(), defaultTz),
      };
    }

    const res = await safeFetchText(item.url);
    const resolvedFinal = res.finalUrl || item.url;
    const finalCanonical = resolveSafeCanonicalFromHtml(res.text, resolvedFinal);
    const extractedPublishedAt =
      extractPublishedAtFromHtml(res.text, defaultTz) ??
      extractDateFromUrl(finalCanonical, Date.now(), defaultTz);

    const preferExtractedTitle = !item.title.trim() || item.title.startsWith('네이버 보안 뉴스');

    const bySelector = extractBySiteSelector(finalCanonical, res.text);
    if (bySelector) {
      return {
        canonicalUrl: finalCanonical,
        title: preferExtractedTitle && bySelector.title ? bySelector.title : item.title,
        body: bySelector.body,
        publishedAt: extractedPublishedAt,
      };
    }

    const byReadability = extractByReadability(res.text);
    if (byReadability) {
      return {
        canonicalUrl: finalCanonical,
        title: preferExtractedTitle && byReadability.title ? byReadability.title : item.title,
        body: byReadability.body,
        publishedAt: extractedPublishedAt,
      };
    }

    return {
      canonicalUrl: finalCanonical,
      title: item.title,
      body: item.snippet,
      publishedAt: extractedPublishedAt,
    };
  }
}
