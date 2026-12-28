import { load } from 'cheerio';
import { extractDateFromText, extractDateFromUrl } from '../../domain/dates.js';
import type { RawFeedItem, SourceConfig, SourceSyncState } from '../../domain/entities.js';
import type { FetchResult, SourceFetcher } from '../../domain/ports.js';
import { safeFetchText } from '../http/safe-fetch.js';

const MAX_BOARD_ITEMS = 20;

export class HtmlBoardSourceFetcher implements SourceFetcher {
  canHandle(source: SourceConfig): boolean {
    return source.kind === 'html-board';
  }

  async fetch(source: SourceConfig, _state: SourceSyncState | null): Promise<FetchResult> {
    const res = await safeFetchText(source.url);
    const $ = load(res.text);
    const seen = new Set<string>();
    const items: RawFeedItem[] = [];
    const defaultTz = source.region === 'GLOBAL' ? 'UTC' : 'KST';

    const addItem = (
      rawHref: string | undefined,
      rawTitle: string,
      publishedAt: string | null = null,
      snippet = '',
    ): void => {
      if (!rawHref || items.length >= MAX_BOARD_ITEMS) {
        return;
      }
      const title = rawTitle.replace(/\s+/g, ' ').trim();
      if (title.length < 5) {
        return;
      }
      let fullUrl: string;
      try {
        fullUrl = new URL(rawHref.trim(), source.url).toString();
      } catch {
        return;
      }
      if (!fullUrl.startsWith('http') || seen.has(fullUrl)) {
        return;
      }
      seen.add(fullUrl);
      items.push({
        sourceId: source.id,
        sourceName: source.name,
        sourceTier: source.tier,
        sourceRegion: source.region,
        url: fullUrl,
        title,
        snippet: snippet.replace(/\s+/g, ' ').trim(),
        publishedAt: publishedAt ?? extractDateFromUrl(fullUrl, Date.now(), defaultTz) ?? '',
      });
    };

    if (source.id === 'boho-board') {
      $('table tbody tr').each((_i, row) => {
        const link = $(row).find('a[href*="view.do"]').first();
        const href = link.attr('href');
        if (href) {
          const rowDate = extractDateFromText($(row).text());
          addItem(href, link.text(), rowDate);
        }
      });
    } else if (source.id === 'pipc-board') {
      $('table tbody tr').each((_i, row) => {
        const link = $(row).find('a').first();
        const href = link.attr('href');
        const onclick = link.attr('onclick') ?? '';
        const rowDate = extractDateFromText($(row).text());
        if (href && href.includes('selectBoardArticle')) {
          addItem(href, link.text(), rowDate);
        } else {
          const idMatch =
            /fn_egov_inqire_notice\(['"]?(\d+)['"]?\)/.exec(onclick) ??
            /['"](\d{4,})['"]/.exec(onclick);
          if (idMatch?.[1]) {
            const viewUrl = `https://www.pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS074&mCode=C020010000&nttId=${idMatch[1]}`;
            addItem(viewUrl, link.text(), rowDate);
          }
        }
      });
    } else if (source.id === 'zdnet-kr-sec') {
      $('.news_box .newsPost, .news_box li').each((_i, post) => {
        const link = $(post).find('a[href*="/view/?no="]').first();
        const href = link.attr('href');
        if (href) {
          const heading = $(post).find('h3, h2').first().text() || link.text();
          const rowDate = extractDateFromText($(post).text());
          addItem(href, heading, rowDate);
        }
      });
    } else {
      $('a[href]').each((_i, el) => {
        const href = $(el).attr('href');
        const text = $(el).text().trim();
        if (href && text.length >= 12) {
          const parentText = $(el).closest('tr, li, article, div').text();
          const inferredDate = extractDateFromText(parentText, Date.now(), defaultTz);
          addItem(href, text, inferredDate);
        }
      });
    }

    return {
      items,
      etag: null,
      lastModified: null,
      notModified: false,
    };
  }
}
