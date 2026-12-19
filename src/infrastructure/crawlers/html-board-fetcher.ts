import { load } from 'cheerio';
import type { RawFeedItem, SourceConfig, SourceSyncState } from '../../domain/entities.js';
import type { FetchResult, SourceFetcher } from '../../domain/ports.js';
import { safeFetchText } from '../http/safe-fetch.js';

const MAX_BOARD_ITEMS = 15;

export class HtmlBoardSourceFetcher implements SourceFetcher {
  canHandle(source: SourceConfig): boolean {
    return source.kind === 'html-board';
  }

  async fetch(source: SourceConfig, _state: SourceSyncState | null): Promise<FetchResult> {
    const res = await safeFetchText(source.url);
    const $ = load(res.text);
    const nowIso = new Date().toISOString();
    const seen = new Set<string>();
    const items: RawFeedItem[] = [];

    const addItem = (rawHref: string | undefined, rawTitle: string, snippet = ''): void => {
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
        publishedAt: nowIso,
      });
    };

    if (source.id === 'boho-board') {
      $('table tbody tr a, .board_list a').each((_i, el) => {
        const href = $(el).attr('href');
        if (href && href.includes('view.do')) {
          addItem(href, $(el).text());
        }
      });
    } else if (source.id === 'pipc-board') {
      $('table tbody tr a, .board-list a').each((_i, el) => {
        const href = $(el).attr('href');
        const onclick = $(el).attr('onclick') ?? '';
        if (href && href.includes('selectBoardArticle')) {
          addItem(href, $(el).text());
        } else {
          const idMatch = /fn_egov_inqire_notice\(['"]?(\d+)['"]?\)/.exec(onclick) ??
            /['"](\d{4,})['"]/.exec(onclick);
          if (idMatch?.[1]) {
            const viewUrl = `https://www.pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS074&mCode=C020010000&nttId=${idMatch[1]}`;
            addItem(viewUrl, $(el).text());
          }
        }
      });
    } else if (source.id === 'zdnet-kr-sec') {
      $('.news_box a, .assetText a, .newsPost a').each((_i, el) => {
        const href = $(el).attr('href');
        if (href && href.includes('/view/?no=')) {
          const heading = $(el).find('h3, h2').first().text() || $(el).text();
          addItem(href, heading);
        }
      });
    } else {
      $('a[href]').each((_i, el) => {
        const href = $(el).attr('href');
        const text = $(el).text().trim();
        if (href && text.length >= 12) {
          addItem(href, text);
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
