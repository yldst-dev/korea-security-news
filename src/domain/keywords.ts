import { createHash } from 'node:crypto';
import type { SourceRegion } from './entities.js';

const TRACKING_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'utm_id',
  'utm_name',
  'fbclid',
  'gclid',
  'msclkid',
  'yclid',
  'igshid',
  'mc_cid',
  'mc_eid',
  '_ga',
  '_gl',
  'oc',
  'ref',
  'ref_src',
  'output',
  'from',
  'guccounter',
  'guce_referrer',
  'amp',
  'rss',
  'share',
  'sid',
  'sid1',
  'sid2',
  'lfrom',
  'ntype',
  'n_media',
  'n_rank',
  'n_index',
  'sc_section_code',
  'sc_sub_section_code',
]);

const HOST_CANONICAL_MAP: Record<string, string> = {
  'm.boannews.com': 'www.boannews.com',
  'boannews.com': 'www.boannews.com',
  'm.dailysecu.com': 'www.dailysecu.com',
  'dailysecu.com': 'www.dailysecu.com',
  'm.etnews.com': 'www.etnews.com',
  'etnews.com': 'www.etnews.com',
  'm.zdnet.co.kr': 'zdnet.co.kr',
  'www.zdnet.co.kr': 'zdnet.co.kr',
  'www.therecord.media': 'therecord.media',
  'www.databreaches.net': 'databreaches.net',
  'www.krebsonsecurity.com': 'krebsonsecurity.com',
};

const FORCE_HTTPS_HOSTS = new Set([
  'www.boannews.com',
  'www.dailysecu.com',
  'www.etnews.com',
  'zdnet.co.kr',
  'n.news.naver.com',
  'www.boho.or.kr',
  'www.pipc.go.kr',
  'knvd.krcert.or.kr',
  'www.kisa.or.kr',
  'asec.ahnlab.com',
  'therecord.media',
  'databreaches.net',
  'krebsonsecurity.com',
  'www.securityweek.com',
  'www.darkreading.com',
]);

const KOREAN_SECURITY_KEYWORDS = [
  '해킹',
  '개인정보',
  '유출',
  '랜섬웨어',
  '침해사고',
  '사이버공격',
  '사이버 공격',
  '취약점',
  '제로데이',
  '악성코드',
  '악성앱',
  '디도스',
  'ddos',
  '피싱',
  '스미싱',
  '보안공지',
  '보안패치',
  '긴급 패치',
  '백도어',
  '크리덴셜',
  '계정 탈취',
  '정보탈취',
  '인포스틸러',
  '다크웹',
  '원격코드실행',
  '공급망 공격',
  '북한 해커',
  '라자루스',
  '김수키',
  '안다리엘',
  '개인정보보호위원회',
  '과징금',
  'kisa',
  '보호나라',
  'cve-',
];

const GLOBAL_HIGH_SIGNAL_KEYWORDS = [
  'korea',
  'korean',
  'seoul',
  'lazarus',
  'kimsuky',
  'andariel',
  'dprk',
  'north korea',
  'samsung',
  'kakao',
  'naver',
  'coupang',
  'sk telecom',
  'kt corp',
  'lg uplus',
  'zero-day',
  '0-day',
  'actively exploited',
  'critical vulnerability',
  'remote code execution',
  'rce',
  'ransomware',
  'data breach',
  'supply chain',
  'backdoor',
  'botnet',
  'infostealer',
  'cisa kev',
  'cve-',
  'apache',
  'nginx',
  'spring',
  'fortinet',
  'ivanti',
  'vmware',
  'cisco',
  'palo alto',
  'chrome',
  'windows',
  'linux kernel',
  'openssl',
  'npm',
  'pypi',
];

const NOISE_KEYWORDS = [
  '업무협약',
  'mou 체결',
  'mou',
  '웨비나',
  '세미나 개최',
  '컨퍼런스 개최',
  '채용',
  '인재 영입',
  '수상',
  '특징주',
  '테마주',
  '주가',
  '상한가',
  '신제품 출시',
  '프로모션',
  '할인 이벤트',
  '기념 이벤트',
  '후원',
  '기부',
  '장학금',
  '전시회 참가',
  '부스 운영',
];

const CRITICAL_OVERRIDE_KEYWORDS = [
  '개인정보 유출',
  '고객정보 유출',
  '정보 유출',
  '유출 사고',
  '침해사고',
  '해킹 피해',
  '랜섬웨어',
  '제로데이',
  '긴급 패치',
  'cve-',
  '원격코드실행',
  'actively exploited',
  'zero-day',
  'data breach',
];

const STOP_TOKENS = new Set([
  '보안뉴스',
  '데일리시큐',
  '전자신문',
  '지디넷',
  '단독',
  '속보',
  '종합',
  '기자',
  '뉴스',
  '관련',
  '대한',
  '통해',
  '위해',
  '발생',
  '확인',
  '공개',
  '발표',
  'the',
  'and',
  'for',
  'with',
  'from',
  'that',
  'this',
  'into',
  'over',
  'after',
  'new',
  'security',
  'cyber',
  'news',
  'cve',
]);

const GENERIC_ENTITY_STOPWORDS = new Set([
  ...STOP_TOKENS,
  '개인정보',
  '고객정보',
  '유출',
  '해킹',
  '랜섬웨어',
  '침해사고',
  '침해',
  '사이버',
  '공격',
  '취약점',
  '제로데이',
  '악성코드',
  '피싱',
  '스미싱',
  '보안',
  '긴급',
  '패치',
  '업데이트',
  '권고',
  '공지',
  '보안공지',
  '사고',
  '피해',
  '조사',
  '착수',
  '국내',
  '한국',
  '기업',
  '기관',
  '서비스',
  '시스템',
  '서버',
  '고객',
  '이용자',
  '회원',
  '직원',
  '주의',
  '경고',
  '대응',
  '정황',
  '포착',
  '주장',
  '다크웹',
  '조직',
  '그룹',
  '과징금',
  '처분',
  '제재',
  '미국',
  '법인',
  '영향',
  '발견',
  '감염',
  '파일서버',
  '무단',
  '접속',
  '외부',
  '내부',
  'hack',
  'hacked',
  'hacker',
  'hackers',
  'hacking',
  'breach',
  'breached',
  'data',
  'leak',
  'leaked',
  'attack',
  'attacks',
  'attacker',
  'ransomware',
  'malware',
  'phishing',
  'vulnerability',
  'vulnerabilities',
  'critical',
  'high',
  'zero',
  'day',
  'exploit',
  'exploited',
  'exploitation',
  'active',
  'actively',
  'patch',
  'patched',
  'update',
  'updated',
  'advisory',
  'alert',
  'warning',
  'notice',
  'report',
  'reports',
  'reported',
  'confirmed',
  'confirms',
  'observed',
  'researchers',
  'against',
  'remote',
  'code',
  'execution',
  'rce',
  'server',
  'servers',
  'system',
  'systems',
  'network',
  'cloud',
  'users',
  'user',
  'customers',
  'customer',
  'employees',
  'employee',
  'company',
  'group',
  'gang',
  'campaign',
  'threat',
  'actor',
  'actors',
  'flaw',
  'flaws',
  'bug',
  'bugs',
  'issue',
  'cve',
  'cwe',
  'cisa',
  'kev',
  'kisa',
  'pipc',
  'http',
  'https',
  'www',
  'com',
  'org',
  'net',
  'html',
  'php',
  'are',
  'was',
  'were',
  'has',
  'have',
  'had',
  'not',
  'but',
  'all',
  'its',
  'via',
  'who',
  'more',
  'than',
  'nearly',
  'about',
  'under',
  'using',
  'used',
  'web',
  'app',
  'apps',
  'file',
  'files',
  'info',
  'korean',
  'korea',
  'south',
  'north',
  'global',
  'darkweb',
  'payroll',
  'records',
  'million',
  'thousand',
  'september',
  'october',
  'november',
  'december',
  'january',
  'february',
  'march',
  'april',
  'june',
  'july',
  'august',
]);

const KOREAN_PARTICLES = [
  '으로부터',
  '에서부터',
  '에서는',
  '에서도',
  '에서의',
  '으로는',
  '으로도',
  '에게는',
  '에게도',
  '까지는',
  '부터는',
  '이라는',
  '이라고',
  '에서',
  '에게',
  '으로',
  '부터',
  '까지',
  '조차',
  '마저',
  '처럼',
  '보다',
  '라고',
  '라며',
  '이며',
  '이나',
  '은',
  '는',
  '이',
  '가',
  '을',
  '를',
  '의',
  '에',
  '로',
  '와',
  '과',
  '도',
  '만',
  '께',
];

const ENTITY_ALIAS_MAP: Record<string, string> = {
  sk텔레콤: 'skt',
  에스케이텔레콤: 'skt',
  sktelecom: 'skt',
  lg유플러스: 'lguplus',
  엘지유플러스: 'lguplus',
  카카오: 'kakao',
  카카오페이: 'kakaopay',
  네이버: 'naver',
  삼성: 'samsung',
  삼성전자: 'samsung',
  쿠팡: 'coupang',
  안랩: 'ahnlab',
  라자루스: 'lazarus',
  김수키: 'kimsuky',
  안다리엘: 'andariel',
  포티넷: 'fortinet',
  이반티: 'ivanti',
  시스코: 'cisco',
  팔로알토: 'paloalto',
  브이엠웨어: 'vmware',
  마이크로소프트: 'microsoft',
  애플: 'apple',
  구글: 'google',
  크롬: 'chrome',
  아파치: 'apache',
  오라클: 'oracle',
  시트릭스: 'citrix',
  체크포인트: 'checkpoint',
  주니퍼: 'juniper',
  소닉월: 'sonicwall',
  딜로이트: 'deloitte',
  클롭: 'cl0p',
  락빗: 'lockbit',
  킬린: 'qilin',
  아키라: 'akira',
  블랙캣: 'alphv',
  오픈ssl: 'openssl',
  윈도우: 'windows',
  리눅스: 'linux',
  스프링: 'spring',
  쿠버네티스: 'kubernetes',
};

const BOILERPLATE_VERB_SUFFIXES = [
  '발생했다',
  '확인됐다',
  '드러났다',
  '알려졌다',
  '공개됐다',
  '배포됐다',
  '발표했다',
  '밝혔다',
  '전했다',
  '권고했다',
  '차단했다',
  '적발됐다',
];

export interface SimHash64 {
  readonly hi: number;
  readonly lo: number;
}

function normalizeNaverArticleUrl(parsed: URL): string | null {
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'n.news.naver.com' &&
    !parsed.pathname.includes('/comment') &&
    !parsed.pathname.includes('/ranking')
  ) {
    const match = /\/(?:mnews\/)?(?:hotissue\/)?article\/(?:[^/]+\/)?(\d{3})\/(\d{7,12})/.exec(
      parsed.pathname,
    );
    if (match?.[1] && match[2]) {
      return `https://n.news.naver.com/mnews/article/${match[1]}/${match[2]}`;
    }
  }
  if (
    (host === 'news.naver.com' || host === 'm.news.naver.com') &&
    /read\.(?:naver|nhn)$/i.test(parsed.pathname)
  ) {
    const oid = parsed.searchParams.get('oid');
    const aid = parsed.searchParams.get('aid');
    if (oid && aid && /^\d{3}$/.test(oid) && /^\d{7,12}$/.test(aid)) {
      return `https://n.news.naver.com/mnews/article/${oid}/${aid}`;
    }
  }
  return null;
}

export function canonicalizeUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl.trim());
  parsed.hash = '';

  const naverNormalized = normalizeNaverArticleUrl(parsed);
  if (naverNormalized) {
    return naverNormalized;
  }

  const lowerHost = parsed.hostname.toLowerCase();
  const mappedHost = HOST_CANONICAL_MAP[lowerHost] ?? lowerHost;
  parsed.hostname = mappedHost;
  if (parsed.protocol === 'http:' && FORCE_HTTPS_HOSTS.has(mappedHost)) {
    parsed.protocol = 'https:';
  }

  const hasBoanId = parsed.searchParams.has('idx') || parsed.searchParams.has('idxno');
  const isGovBoard = mappedHost === 'www.boho.or.kr' || mappedHost === 'www.pipc.go.kr';

  const kept: [string, string][] = [];
  for (const [key, value] of parsed.searchParams.entries()) {
    const lowerKey = key.toLowerCase();
    if (TRACKING_PARAMS.has(lowerKey)) {
      continue;
    }
    if (
      mappedHost === 'www.boannews.com' &&
      hasBoanId &&
      ['kind', 'skind', 'page', 'search', 'find'].includes(lowerKey)
    ) {
      continue;
    }
    if (
      isGovBoard &&
      ['menuno', 'mcode', 'pageindex', 'searchcnd', 'searchwrd'].includes(lowerKey)
    ) {
      continue;
    }
    if (mappedHost === 'www.etnews.com' && (lowerKey === 'mc' || lowerKey === 'sns')) {
      continue;
    }
    if (mappedHost === 'zdnet.co.kr' && (lowerKey === 're' || lowerKey === 'reply')) {
      continue;
    }
    kept.push([key, value]);
  }
  kept.sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
  parsed.search = '';
  for (const [key, value] of kept) {
    parsed.searchParams.append(key, value);
  }
  const pathname =
    parsed.pathname.length > 1 && parsed.pathname.endsWith('/')
      ? parsed.pathname.slice(0, -1)
      : parsed.pathname;
  parsed.pathname = pathname;
  return parsed.toString();
}

export function normalizeTitle(title: string): string {
  return title
    .replace(/\[[^\]]{1,16}\]/g, ' ')
    .replace(/\([^)]{1,20}\)\s*$/g, ' ')
    .replace(
      /\s*[-|·]\s*(보안뉴스|데일리시큐|전자신문|지디넷코리아|연합뉴스|매일경제|한국경제|조선일보|중앙일보|동아일보|KBS|MBC|SBS|YTN).*$/i,
      '',
    )
    .replace(/[^\p{L}\p{N}\s-]/gu, ' ')
    .replace(/(?:^|\s)-+(?=\s|$)/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

export function computeContentHash(normalizedTitle: string, body: string): string {
  const cleanBody = body.replace(/\s+/g, ' ').trim().slice(0, 1500).toLowerCase();
  return createHash('sha256').update(`${normalizedTitle}\n${cleanBody}`).digest('hex');
}

export function extractCves(text: string): string[] {
  const matches = text.match(/CVE-\d{4}-\d{4,7}/gi);
  if (!matches) {
    return [];
  }
  const unique = new Set(matches.map((m) => m.toUpperCase()));
  return [...unique].sort();
}

export function stripKoreanParticleAdditive(token: string): string[] {
  const out = [token];
  if (!/[가-힣]$/.test(token) || token.length < 3) {
    return out;
  }
  for (const particle of KOREAN_PARTICLES) {
    if (token.endsWith(particle)) {
      const stem = token.slice(0, token.length - particle.length);
      if (stem.length >= 2) {
        out.push(stem);
      }
      break;
    }
  }
  return out;
}

function splitMixedAlnumHangul(word: string): string[] {
  const parts = word.match(/[a-z0-9]+|[가-힣]+/g);
  if (!parts || parts.length <= 1) {
    return [];
  }
  return parts.filter((p) => p.length >= 2);
}

function resolveAlias(token: string): string | null {
  return ENTITY_ALIAS_MAP[token] ?? null;
}

function addHangulBigrams(token: string, target: Set<string>): void {
  const runs = token.match(/[가-힣]{2,}/g);
  if (!runs) {
    return;
  }
  for (const run of runs) {
    if (run.length === 2) {
      target.add(run);
      continue;
    }
    for (let i = 0; i <= run.length - 2; i += 1) {
      target.add(run.slice(i, i + 2));
    }
  }
}

export function tokenizeTitle(title: string, cves: readonly string[] = []): string[] {
  return tokenizeForSimilarity(title, '', cves);
}

export function tokenizeForSimilarity(
  title: string,
  bodySnippet: string,
  cves: readonly string[],
): string[] {
  const combined = `${normalizeTitle(title)} ${bodySnippet.slice(0, 300)}`.toLowerCase();
  const words = combined.match(/cve-\d{4}-\d{4,7}|[\p{L}\p{N}]{2,}/gu) ?? [];
  const primaryTokens = new Set<string>();
  const bigramTokens = new Set<string>();

  for (const cve of cves) {
    primaryTokens.add(cve.toLowerCase());
  }

  for (const rawWord of words) {
    if (
      STOP_TOKENS.has(rawWord) ||
      /^\d+$/.test(rawWord) ||
      BOILERPLATE_VERB_SUFFIXES.includes(rawWord)
    ) {
      continue;
    }

    const variants = stripKoreanParticleAdditive(rawWord);
    for (const variant of variants) {
      if (STOP_TOKENS.has(variant) || /^\d+$/.test(variant)) {
        continue;
      }
      primaryTokens.add(variant);
      const alias = resolveAlias(variant);
      if (alias) {
        primaryTokens.add(alias);
      }
      if (!variant.startsWith('cve-')) {
        for (const sub of splitMixedAlnumHangul(variant)) {
          if (!STOP_TOKENS.has(sub) && !/^\d+$/.test(sub)) {
            primaryTokens.add(sub);
            const subAlias = resolveAlias(sub);
            if (subAlias) {
              primaryTokens.add(subAlias);
            }
          }
        }
      }
      addHangulBigrams(variant, bigramTokens);
    }
  }

  const merged = [...primaryTokens];
  for (const bg of bigramTokens) {
    if (!primaryTokens.has(bg)) {
      merged.push(bg);
    }
  }
  return merged.slice(0, 80);
}

export function buildCharacterShingles(text: string): Set<string> {
  const normalized = normalizeTitle(text);
  const shingles = new Set<string>();

  const cves = extractCves(normalized);
  for (const cve of cves) {
    shingles.add(cve.toLowerCase());
  }

  const compactHangul = normalized.replace(/[^가-힣]/g, '');
  if (compactHangul.length === 2) {
    shingles.add(compactHangul);
  } else if (compactHangul.length > 2) {
    for (let i = 0; i <= compactHangul.length - 2; i += 1) {
      shingles.add(compactHangul.slice(i, i + 2));
    }
  }

  const asciiWords = normalized.match(/[a-z][a-z0-9_-]{1,}/g) ?? [];
  for (const word of asciiWords) {
    if (STOP_TOKENS.has(word)) {
      continue;
    }
    shingles.add(word);
    const alias = resolveAlias(word);
    if (alias) {
      shingles.add(alias);
    }
    if (word.length >= 4 && !word.startsWith('cve-')) {
      for (let i = 0; i <= word.length - 3; i += 1) {
        shingles.add(word.slice(i, i + 3));
      }
    }
  }

  const hangulWords = normalized.match(/[가-힣]{2,}/g) ?? [];
  for (const hw of hangulWords) {
    for (const v of stripKoreanParticleAdditive(hw)) {
      const alias = resolveAlias(v);
      if (alias) {
        shingles.add(alias);
      }
    }
  }

  return shingles;
}

export function extractEntities(
  title: string,
  bodySnippet: string,
  cves: readonly string[] = [],
): string[] {
  const entities = new Set<string>();
  const allCves = [...new Set([...cves, ...extractCves(`${title} ${bodySnippet}`)])];
  for (const cve of allCves) {
    entities.add(`cve:${cve.toUpperCase()}`);
  }

  const normalizedTitle = normalizeTitle(title);
  const normalizedLead = normalizeTitle(bodySnippet.slice(0, 400));

  const scanText = (sourceText: string, includeHangulNouns: boolean): void => {
    const rawWords = sourceText.match(/[a-z0-9가-힣]{2,}/g) ?? [];
    for (const rawWord of rawWords) {
      if (/^\d+$/.test(rawWord) || /^cwe\d+$/i.test(rawWord)) {
        continue;
      }

      const variants = stripKoreanParticleAdditive(rawWord);
      for (const variant of variants) {
        if (GENERIC_ENTITY_STOPWORDS.has(variant) || /^\d+$/.test(variant)) {
          continue;
        }

        const alias = resolveAlias(variant);
        if (alias) {
          entities.add(alias);
          continue;
        }

        if (/^[a-z][a-z0-9]{2,}$/.test(variant) && !variant.startsWith('cve')) {
          entities.add(variant);
          continue;
        }

        const subParts = splitMixedAlnumHangul(variant);
        if (subParts.length > 0) {
          const fullAlias = resolveAlias(variant);
          if (fullAlias) {
            entities.add(fullAlias);
          } else if (includeHangulNouns && variant.length >= 3) {
            entities.add(variant);
          }
          for (const sub of subParts) {
            if (GENERIC_ENTITY_STOPWORDS.has(sub) || /^\d+$/.test(sub)) {
              continue;
            }
            const subAlias = resolveAlias(sub);
            if (subAlias) {
              entities.add(subAlias);
            } else if (/^[a-z][a-z0-9]{2,}$/.test(sub)) {
              entities.add(sub);
            }
          }
          continue;
        }

        if (
          includeHangulNouns &&
          /^[가-힣]{2,12}$/.test(variant) &&
          !BOILERPLATE_VERB_SUFFIXES.includes(variant) &&
          !/(?:했다|됐다|한다|된다|하는|되는|적인|으로|에서)$/.test(variant)
        ) {
          entities.add(variant);
        }
      }
    }
  };

  scanText(normalizedTitle, true);
  scanText(normalizedLead, false);

  return [...entities].slice(0, 32);
}

export function computeSimHash64(
  title: string,
  bodySnippet: string,
  entities: readonly string[] = [],
): SimHash64 {
  const weights = new Float64Array(64);
  const addFeature = (feature: string, weight: number): void => {
    const digest = createHash('sha256').update(feature).digest();
    const hi = digest.readUInt32BE(0);
    const lo = digest.readUInt32BE(4);
    for (let bit = 0; bit < 32; bit += 1) {
      weights[bit] = (weights[bit] ?? 0) + ((hi >>> (31 - bit)) & 1 ? weight : -weight);
      weights[bit + 32] =
        (weights[bit + 32] ?? 0) + ((lo >>> (31 - bit)) & 1 ? weight : -weight);
    }
  };

  const featureWeights = new Map<string, number>();
  const accumulate = (key: string, weight: number): void => {
    featureWeights.set(key, (featureWeights.get(key) ?? 0) + weight);
  };

  for (const s of buildCharacterShingles(title)) {
    accumulate(`s:${s}`, 2.0);
  }

  for (const s of buildCharacterShingles(bodySnippet.slice(0, 300))) {
    accumulate(`s:${s}`, 0.5);
  }

  for (const entity of entities) {
    accumulate(`e:${entity}`, entity.startsWith('cve:') ? 4.5 : 3.5);
  }

  for (const [feature, weight] of featureWeights) {
    addFeature(feature, weight);
  }

  let hi = 0;
  let lo = 0;
  for (let bit = 0; bit < 32; bit += 1) {
    if ((weights[bit] ?? 0) > 0) {
      hi |= 1 << (31 - bit);
    }
    if ((weights[bit + 32] ?? 0) > 0) {
      lo |= 1 << (31 - bit);
    }
  }

  return { hi: hi >>> 0, lo: lo >>> 0 };
}

export function splitSimHashBands(hash: SimHash64): readonly [number, number, number, number] {
  return [
    (hash.hi >>> 16) & 0xffff,
    hash.hi & 0xffff,
    (hash.lo >>> 16) & 0xffff,
    hash.lo & 0xffff,
  ];
}

function popcount32(value: number): number {
  let x = value >>> 0;
  x = x - ((x >>> 1) & 0x55555555);
  x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
  return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

export function hammingDistance64(a: SimHash64, b: SimHash64): number {
  return popcount32((a.hi ^ b.hi) >>> 0) + popcount32((a.lo ^ b.lo) >>> 0);
}

export function computeJaccardSimilarity(a: readonly string[], b: readonly string[]): number {
  if (a.length === 0 || b.length === 0) {
    return 0;
  }
  const setA = new Set(a);
  const setB = new Set(b);
  let intersection = 0;
  for (const token of setA) {
    if (setB.has(token)) {
      intersection += 1;
    }
  }
  const union = setA.size + setB.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

export function computeDiceSimilarity(
  a: ReadonlySet<string> | readonly string[],
  b: ReadonlySet<string> | readonly string[],
): number {
  const setA = a instanceof Set ? a : new Set(a);
  const setB = b instanceof Set ? b : new Set(b);
  if (setA.size === 0 || setB.size === 0) {
    return 0;
  }
  let intersection = 0;
  const [smaller, larger] = setA.size <= setB.size ? [setA, setB] : [setB, setA];
  for (const item of smaller) {
    if (larger.has(item)) {
      intersection += 1;
    }
  }
  return (2 * intersection) / (setA.size + setB.size);
}

export function computeContainmentSimilarity(
  a: ReadonlySet<string> | readonly string[],
  b: ReadonlySet<string> | readonly string[],
): { readonly score: number; readonly minSize: number } {
  const setA = a instanceof Set ? a : new Set(a);
  const setB = b instanceof Set ? b : new Set(b);
  const minSize = Math.min(setA.size, setB.size);
  if (minSize === 0) {
    return { score: 0, minSize: 0 };
  }
  let intersection = 0;
  const [smaller, larger] = setA.size <= setB.size ? [setA, setB] : [setB, setA];
  for (const item of smaller) {
    if (larger.has(item)) {
      intersection += 1;
    }
  }
  return { score: intersection / minSize, minSize };
}

export function passesKeywordPreFilter(
  title: string,
  bodyOrSnippet: string,
  region: SourceRegion,
  keywordFilterRequired: boolean,
): boolean {
  const titleLower = title.toLowerCase();
  const combinedLower = `${title} ${bodyOrSnippet.slice(0, 1200)}`.toLowerCase();

  const hasCriticalOverride = CRITICAL_OVERRIDE_KEYWORDS.some((kw) => combinedLower.includes(kw));

  if (!hasCriticalOverride && NOISE_KEYWORDS.some((kw) => titleLower.includes(kw))) {
    return false;
  }

  if (!keywordFilterRequired) {
    return true;
  }

  const list = region === 'KR' ? KOREAN_SECURITY_KEYWORDS : GLOBAL_HIGH_SIGNAL_KEYWORDS;
  return list.some((kw) => combinedLower.includes(kw));
}
