import { Readability } from '@mozilla/readability';
import { load } from 'cheerio';
import { parseHTML } from 'linkedom';
import { parseKoreanOrIsoDate } from '../../domain/dates.js';
import type { RawFeedItem } from '../../domain/entities.js';
import { canonicalizeUrl } from '../../domain/keywords.js';
import type { BodyExtractor } from '../../domain/ports.js';
import { safeFetchText } from '../http/safe-fetch.js';

function cleanText(raw: string): string {
  return raw.replace(/\s+/g, ' ').trim();
}

function extractPublishedAtFromHtml(html: string): string | null {
  const $ = load(html);
  const candidates = [
    $('[data-date-time]').first().attr('data-date-time'),
    $('meta[property="article:published_time"]').first().attr('content'),
    $('meta[name="pubdate"]').first().attr('content'),
    $('meta[name="publish-date"]').first().attr('content'),
    $('time[datetime]').first().attr('datetime'),
  ];

  for (const raw of candidates) {
    if (!raw) {
      continue;
    }
    const parsed = parseKoreanOrIsoDate(raw);
    if (parsed) {
      return parsed;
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
    const body = cleanText($('.view_cont, .board_view_cont, .content_view, table.board_view').first().text());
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

    if (!shouldFetchBody) {
      return {
        canonicalUrl: fallbackUrl,
        title: item.title,
        body: item.snippet,
        publishedAt: null,
      };
    }

    const res = await safeFetchText(item.url);
    const finalCanonical = canonicalizeUrl(res.finalUrl || item.url);
    const extractedPublishedAt = extractPublishedAtFromHtml(res.text);

    const preferExtractedTitle =
      !item.title.trim() || item.title.startsWith('네이버 보안 뉴스');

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
