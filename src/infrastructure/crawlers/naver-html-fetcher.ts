import { load } from 'cheerio';
import { extractDateFromText } from '../../domain/dates.js';
import type { RawFeedItem, SourceConfig, SourceSyncState } from '../../domain/entities.js';
import type { FetchResult, SourceFetcher } from '../../domain/ports.js';
import { safeFetchText } from '../http/safe-fetch.js';

const MAX_PER_QUERY = 8;
const QUERY_DELAY_MS = 1800;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class NaverHtmlSourceFetcher implements SourceFetcher {
  canHandle(source: SourceConfig): boolean {
    return source.kind === 'naver-html';
  }

  async fetch(source: SourceConfig, _state: SourceSyncState | null): Promise<FetchResult> {
    const queries = source.queries ?? ['"개인정보 유출" | "해킹"'];
    const seenUrls = new Set<string>();
    const items: RawFeedItem[] = [];

    for (let i = 0; i < queries.length; i += 1) {
      const query = queries[i];
      if (!query) {
        continue;
      }
      if (i > 0) {
        const jitter = Math.floor(Math.random() * 500);
        await sleep(QUERY_DELAY_MS + jitter);
      }

      const searchUrl = new URL(source.url);
      searchUrl.searchParams.set('where', 'news');
      searchUrl.searchParams.set('sort', '1');
      searchUrl.searchParams.set('query', query);

      const res = await safeFetchText(searchUrl.toString());
      const $ = load(res.text);

      let addedForQuery = 0;

      $('a[href*="n.news.naver.com/mnews/article/"]').each((_idx, el) => {
        if (addedForQuery >= MAX_PER_QUERY) {
          return false;
        }
        const href = $(el).attr('href')?.trim();
        if (!href) {
          return;
        }
        const cleanMatch = /https:\/\/n\.news\.naver\.com\/mnews\/article\/\d+\/\d+/.exec(href);
        const articleUrl = cleanMatch?.[0];
        if (!articleUrl || seenUrls.has(articleUrl)) {
          return;
        }

        const container = $(el).closest('li, div.news_wrap, div.sds-comps-vertical-layout');
        const headlineCandidate =
          container.find('a.news_tit, a[data-heatmap-target=".tit"], span.sds-comps-text-type-headline1').first().text().trim() ||
          $(el).attr('title')?.trim() ||
          $(el).text().trim();

        const title =
          headlineCandidate && headlineCandidate !== '네이버뉴스'
            ? headlineCandidate
            : `네이버 보안 뉴스 (${query.replaceAll('"', '')})`;

        const snippet = container
          .find('a.api_txt_lines, div.news_dsc, span.sds-comps-text-type-body1')
          .first()
          .text()
          .replace(/\s+/g, ' ')
          .trim();

        const infoText = container
          .find('span.info, div.info_group, span.sds-comps-text-type-body2')
          .text();
        const cardDate = extractDateFromText(infoText) ?? '';

        seenUrls.add(articleUrl);
        items.push({
          sourceId: source.id,
          sourceName: source.name,
          sourceTier: source.tier,
          sourceRegion: source.region,
          url: articleUrl,
          title,
          snippet: snippet || query.replaceAll('"', ''),
          publishedAt: cardDate,
        });
        addedForQuery += 1;
        return;
      });

      if (addedForQuery === 0) {
        const regexLinks = [
          ...res.text.matchAll(/https:\/\/n\.news\.naver\.com\/mnews\/article\/\d+\/\d+/g),
        ].map((m) => m[0]);

        for (const link of new Set(regexLinks)) {
          if (addedForQuery >= MAX_PER_QUERY || seenUrls.has(link)) {
            continue;
          }
          seenUrls.add(link);
          items.push({
            sourceId: source.id,
            sourceName: source.name,
            sourceTier: source.tier,
            sourceRegion: source.region,
            url: link,
            title: `네이버 보안 뉴스 (${query.replaceAll('"', '')})`,
            snippet: query.replaceAll('"', ''),
            publishedAt: '',
          });
          addedForQuery += 1;
        }
      }
    }

    return {
      items,
      etag: null,
      lastModified: null,
      notModified: false,
    };
  }
}
