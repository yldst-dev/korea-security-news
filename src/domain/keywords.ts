import { createHash } from 'node:crypto';
import type { SourceRegion } from './entities.js';

const TRACKING_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'fbclid',
  'gclid',
  'ref',
  'ref_src',
  'output',
  'from',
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
]);

export function canonicalizeUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl.trim());
  parsed.hash = '';
  const kept: [string, string][] = [];
  for (const [key, value] of parsed.searchParams.entries()) {
    if (!TRACKING_PARAMS.has(key.toLowerCase())) {
      kept.push([key, value]);
    }
  }
  kept.sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
  parsed.search = '';
  for (const [key, value] of kept) {
    parsed.searchParams.append(key, value);
  }
  const pathname = parsed.pathname.length > 1 && parsed.pathname.endsWith('/')
    ? parsed.pathname.slice(0, -1)
    : parsed.pathname;
  parsed.pathname = pathname;
  return parsed.toString();
}

export function normalizeTitle(title: string): string {
  return title
    .replace(/\[[^\]]{1,16}\]/g, ' ')
    .replace(/\([^)]{1,20}\)\s*$/g, ' ')
    .replace(/\s*[-|·]\s*(보안뉴스|데일리시큐|전자신문|지디넷코리아|연합뉴스|매일경제|한국경제|조선일보|중앙일보|동아일보|KBS|MBC|SBS|YTN).*$/i, '')
    .replace(/[^\p{L}\p{N}\s]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

export function computeContentHash(normalizedTitle: string, body: string): string {
  const cleanBody = body.replace(/\s+/g, ' ').trim().slice(0, 1500).toLowerCase();
  return createHash('sha256')
    .update(`${normalizedTitle}\n${cleanBody}`)
    .digest('hex');
}

export function extractCves(text: string): string[] {
  const matches = text.match(/CVE-\d{4}-\d{4,7}/gi);
  if (!matches) {
    return [];
  }
  const unique = new Set(matches.map((m) => m.toUpperCase()));
  return [...unique].sort();
}

export function tokenizeForSimilarity(title: string, bodySnippet: string, cves: readonly string[]): string[] {
  const combined = `${normalizeTitle(title)} ${bodySnippet.slice(0, 300)}`.toLowerCase();
  const words = combined.match(/[\p{L}\p{N}]{2,}/gu) ?? [];
  const tokens = new Set<string>();

  for (const cve of cves) {
    tokens.add(cve.toLowerCase());
  }

  for (const word of words) {
    if (STOP_TOKENS.has(word) || /^\d+$/.test(word)) {
      continue;
    }
    tokens.add(word);
    if (/^[가-힣]{4,}$/.test(word)) {
      for (let i = 0; i <= word.length - 2; i += 1) {
        tokens.add(word.slice(i, i + 2));
      }
    }
  }

  return [...tokens].slice(0, 60);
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

export function passesKeywordPreFilter(
  title: string,
  bodyOrSnippet: string,
  region: SourceRegion,
  keywordFilterRequired: boolean,
): boolean {
  const titleLower = title.toLowerCase();
  const combinedLower = `${title} ${bodyOrSnippet.slice(0, 1200)}`.toLowerCase();

  const hasCriticalOverride = CRITICAL_OVERRIDE_KEYWORDS.some((kw) =>
    combinedLower.includes(kw),
  );

  if (!hasCriticalOverride && NOISE_KEYWORDS.some((kw) => titleLower.includes(kw))) {
    return false;
  }

  if (!keywordFilterRequired) {
    return true;
  }

  const list = region === 'KR' ? KOREAN_SECURITY_KEYWORDS : GLOBAL_HIGH_SIGNAL_KEYWORDS;
  return list.some((kw) => combinedLower.includes(kw));
}
