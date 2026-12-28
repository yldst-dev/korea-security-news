const KST_OFFSET_MS = 9 * 3600 * 1000;
const MAX_FUTURE_SKEW_MS = 24 * 3600 * 1000;

export type DateTimezone = 'KST' | 'UTC';

function toValidIso(ms: number): string | null {
  if (!Number.isFinite(ms)) {
    return null;
  }
  return new Date(ms).toISOString();
}

function isValidCalendarDate(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
): boolean {
  if (
    !Number.isInteger(year) ||
    year < 1990 ||
    year > 2100 ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59
  ) {
    return false;
  }
  const check = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  return (
    check.getUTCFullYear() === year &&
    check.getUTCMonth() === month - 1 &&
    check.getUTCDate() === day
  );
}

function buildTimestamp(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
  tz: DateTimezone,
): string | null {
  if (!isValidCalendarDate(year, month, day, hour, minute, second)) {
    return null;
  }
  const offset = tz === 'KST' ? KST_OFFSET_MS : 0;
  const utcMs = Date.UTC(year, month - 1, day, hour, minute, second) - offset;
  return toValidIso(utcMs);
}

function expandTwoDigitYear(yearText: string): number {
  const num = Number(yearText);
  return yearText.length === 2 ? 2000 + num : num;
}

export function parseRelativeDate(raw: string, nowMs: number = Date.now()): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }

  if (/(?:방금\s*전|just\s+now)/i.test(trimmed)) {
    return toValidIso(nowMs);
  }

  if (/(?:어제|yesterday)/i.test(trimmed)) {
    return toValidIso(nowMs - 24 * 3600 * 1000);
  }

  const koMatch = /(\d{1,3})\s*(초|분|시간|일|주|개월|달|년)\s*전/.exec(trimmed);
  if (koMatch) {
    const amount = Number(koMatch[1]);
    const unit = koMatch[2];
    if (!Number.isFinite(amount) || amount < 0) {
      return null;
    }
    const unitMsMap: Record<string, number> = {
      초: 1000,
      분: 60 * 1000,
      시간: 3600 * 1000,
      일: 86400 * 1000,
      주: 7 * 86400 * 1000,
      개월: 30 * 86400 * 1000,
      달: 30 * 86400 * 1000,
      년: 365 * 86400 * 1000,
    };
    const unitMs = unit ? unitMsMap[unit] : undefined;
    if (unitMs !== undefined) {
      return toValidIso(nowMs - amount * unitMs);
    }
  }

  const enMatch =
    /(\d{1,3})\s*(seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?|months?|years?)\s+ago/i.exec(
      trimmed,
    );
  if (enMatch) {
    const amount = Number(enMatch[1]);
    const unit = (enMatch[2] ?? '').toLowerCase();
    if (!Number.isFinite(amount) || amount < 0) {
      return null;
    }
    let unitMs = 0;
    if (unit.startsWith('sec')) {
      unitMs = 1000;
    } else if (unit.startsWith('min')) {
      unitMs = 60 * 1000;
    } else if (unit.startsWith('h')) {
      unitMs = 3600 * 1000;
    } else if (unit.startsWith('d')) {
      unitMs = 86400 * 1000;
    } else if (unit.startsWith('w')) {
      unitMs = 7 * 86400 * 1000;
    } else if (unit.startsWith('mo')) {
      unitMs = 30 * 86400 * 1000;
    } else if (unit.startsWith('y')) {
      unitMs = 365 * 86400 * 1000;
    }
    if (unitMs > 0) {
      return toValidIso(nowMs - amount * unitMs);
    }
  }

  return null;
}

export function parseKoreanOrIsoDate(
  raw: string,
  nowMs: number = Date.now(),
  defaultTz: DateTimezone = 'KST',
): string | null {
  const cleaned = raw
    .trim()
    .replace(/^(?:입력|등록|승인|작성|발행|게시|기사입력)\s*[:：]?\s*/i, '')
    .replace(/\s*(?:KST|UTC|GMT)\s*$/i, (match) => {
      return match.trim().toUpperCase() === 'KST' ? ' +09:00' : ' Z';
    })
    .trim();

  if (!cleaned) {
    return null;
  }

  const relative = parseRelativeDate(cleaned, nowMs);
  if (relative) {
    return relative;
  }

  const explicitKst = cleaned.endsWith(' +09:00');
  const explicitUtc = cleaned.endsWith(' Z');
  const effectiveTz: DateTimezone = explicitKst ? 'KST' : explicitUtc ? 'UTC' : defaultTz;
  const body = explicitKst
    ? cleaned.slice(0, -7).trim()
    : explicitUtc
      ? cleaned.slice(0, -2).trim()
      : cleaned;

  const koYmdMatch =
    /(\d{4})년\s*(\d{1,2})월\s*(\d{1,2})일(?:\s*(AM|PM|오전|오후)?\s*(\d{1,2}):(\d{2})(?::(\d{2}))?)?/i.exec(
      body,
    );
  if (koYmdMatch) {
    const year = Number(koYmdMatch[1]);
    const month = Number(koYmdMatch[2]);
    const day = Number(koYmdMatch[3]);
    if (koYmdMatch[5] !== undefined && koYmdMatch[6] !== undefined) {
      const meridiem = (koYmdMatch[4] ?? '').toUpperCase();
      let hour = Number(koYmdMatch[5]);
      const minute = Number(koYmdMatch[6]);
      const second = Number(koYmdMatch[7] ?? '0');
      if (meridiem === 'PM' || meridiem === '오후') {
        if (hour < 12) {
          hour += 12;
        }
      } else if ((meridiem === 'AM' || meridiem === '오전') && hour === 12) {
        hour = 0;
      }
      return buildTimestamp(year, month, day, hour, minute, second, effectiveTz);
    }
    const endOfDay = buildTimestamp(year, month, day, 23, 59, 59, effectiveTz);
    return endOfDay ? toValidIso(Math.min(Date.parse(endOfDay), nowMs)) : null;
  }

  const amPmMatch =
    /(\d{2,4})[.\-/](\d{1,2})[.\-/](\d{1,2})\.?\s+(AM|PM|오전|오후)\s+(\d{1,2}):(\d{2})(?::(\d{2}))?/i.exec(
      body,
    );
  if (amPmMatch) {
    const year = expandTwoDigitYear(amPmMatch[1] ?? '');
    const month = Number(amPmMatch[2]);
    const day = Number(amPmMatch[3]);
    const meridiem = (amPmMatch[4] ?? '').toUpperCase();
    let hour = Number(amPmMatch[5]);
    const minute = Number(amPmMatch[6]);
    const second = Number(amPmMatch[7] ?? '0');

    const isPm = meridiem === 'PM' || meridiem === '오후';
    if (isPm && hour < 12) {
      hour += 12;
    } else if (!isPm && hour === 12) {
      hour = 0;
    }
    return buildTimestamp(year, month, day, hour, minute, second, effectiveTz);
  }

  const dateTimeNoTzMatch =
    /^(\d{2,4})[.\-/](\d{1,2})[.\-/](\d{1,2})\.?[\sT](\d{1,2}):(\d{2})(?::(\d{2}))?$/.exec(body);
  if (dateTimeNoTzMatch) {
    return buildTimestamp(
      expandTwoDigitYear(dateTimeNoTzMatch[1] ?? ''),
      Number(dateTimeNoTzMatch[2]),
      Number(dateTimeNoTzMatch[3]),
      Number(dateTimeNoTzMatch[4]),
      Number(dateTimeNoTzMatch[5]),
      Number(dateTimeNoTzMatch[6] ?? '0'),
      effectiveTz,
    );
  }

  const dateOnlyMatch = /^(\d{2,4})[.\-/](\d{1,2})[.\-/](\d{1,2})\.?$/.exec(body);
  if (dateOnlyMatch) {
    const year = expandTwoDigitYear(dateOnlyMatch[1] ?? '');
    const month = Number(dateOnlyMatch[2]);
    const day = Number(dateOnlyMatch[3]);
    const endOfDay = buildTimestamp(year, month, day, 23, 59, 59, effectiveTz);
    return endOfDay ? toValidIso(Math.min(Date.parse(endOfDay), nowMs)) : null;
  }

  const isoWithTzMatch =
    /^(\d{4})-(\d{2})-(\d{2})[T\s](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(Z|[+-]\d{2}:?\d{2})$/i.exec(
      raw.trim(),
    );
  if (isoWithTzMatch) {
    if (
      !isValidCalendarDate(
        Number(isoWithTzMatch[1]),
        Number(isoWithTzMatch[2]),
        Number(isoWithTzMatch[3]),
        Number(isoWithTzMatch[4]),
        Number(isoWithTzMatch[5]),
        Number(isoWithTzMatch[6] ?? '0'),
      )
    ) {
      return null;
    }
    const parsedMs = Date.parse(raw.trim());
    return Number.isNaN(parsedMs) ? null : toValidIso(parsedMs);
  }

  const parsedMs = Date.parse(raw.trim());
  if (!Number.isNaN(parsedMs)) {
    return toValidIso(parsedMs);
  }

  return null;
}

export function extractDateFromText(
  text: string,
  nowMs: number = Date.now(),
  defaultTz: DateTimezone = 'KST',
): string | null {
  const labeledPublish =
    /(?:입력|등록|승인|작성|발행|기사입력)\s*[:：]?\s*(\d{4}[.\-/년]\s*\d{1,2}[.\-/월]\s*\d{1,2}일?\.?(?:\s*(?:AM|PM|오전|오후)?\s*\d{1,2}:\d{2}(?::\d{2})?)?)/i.exec(
      text,
    );
  if (labeledPublish?.[1]) {
    const parsed = parseKoreanOrIsoDate(labeledPublish[1], nowMs, defaultTz);
    if (parsed) {
      return parsed;
    }
  }

  const koYmd =
    /\d{4}년\s*\d{1,2}월\s*\d{1,2}일(?:\s*(?:AM|PM|오전|오후)?\s*\d{1,2}:\d{2}(?::\d{2})?)?/i.exec(
      text,
    );
  if (koYmd?.[0]) {
    const parsed = parseKoreanOrIsoDate(koYmd[0], nowMs, defaultTz);
    if (parsed) {
      return parsed;
    }
  }

  const amPm =
    /\d{4}[.\-/]\d{1,2}[.\-/]\d{1,2}\.?\s+(?:AM|PM|오전|오후)\s+\d{1,2}:\d{2}(?::\d{2})?/i.exec(
      text,
    );
  if (amPm?.[0]) {
    const parsed = parseKoreanOrIsoDate(amPm[0], nowMs, defaultTz);
    if (parsed) {
      return parsed;
    }
  }

  const dateTime = /\d{4}[.\-/]\d{1,2}[.\-/]\d{1,2}\.?\s+\d{1,2}:\d{2}(?::\d{2})?/.exec(text);
  if (dateTime?.[0]) {
    const parsed = parseKoreanOrIsoDate(dateTime[0], nowMs, defaultTz);
    if (parsed) {
      return parsed;
    }
  }

  const dateOnly = /\b\d{4}[.\-/]\d{1,2}[.\-/]\d{1,2}\.?(?=\s|$|[^\d])/.exec(text);
  if (dateOnly?.[0]) {
    const parsed = parseKoreanOrIsoDate(dateOnly[0], nowMs, defaultTz);
    if (parsed) {
      return parsed;
    }
  }

  const relative = parseRelativeDate(text, nowMs);
  if (relative) {
    return relative;
  }

  return null;
}

export function extractDateFromUrl(
  rawUrl: string,
  nowMs: number = Date.now(),
  defaultTz: DateTimezone = 'KST',
): string | null {
  let pathname: string;
  try {
    pathname = new URL(rawUrl).pathname;
  } catch {
    return null;
  }

  const maxYear = new Date(nowMs).getUTCFullYear() + 1;

  const slashMatch = /(?:^|\/)(20\d{2})[/-](\d{2})[/-](\d{2})(?:\/|$|[._-])/.exec(pathname);
  if (slashMatch) {
    const year = Number(slashMatch[1]);
    const month = Number(slashMatch[2]);
    const day = Number(slashMatch[3]);
    if (year >= 2000 && year <= maxYear) {
      const endOfDay = buildTimestamp(year, month, day, 23, 59, 59, defaultTz);
      if (endOfDay) {
        return toValidIso(Math.min(Date.parse(endOfDay), nowMs));
      }
    }
  }

  const compactMatch = /(?:^|\/)(20\d{2})(\d{2})(\d{2})(?:\d{4,8})?(?:\/|$|[._-])/.exec(pathname);
  if (compactMatch) {
    const year = Number(compactMatch[1]);
    const month = Number(compactMatch[2]);
    const day = Number(compactMatch[3]);
    if (year >= 2000 && year <= maxYear) {
      const endOfDay = buildTimestamp(year, month, day, 23, 59, 59, defaultTz);
      if (endOfDay) {
        return toValidIso(Math.min(Date.parse(endOfDay), nowMs));
      }
    }
  }

  return null;
}

export function isWithinFreshnessWindow(
  publishedAtIso: string | null | undefined,
  maxAgeHours: number,
  nowMs: number = Date.now(),
): boolean {
  if (!publishedAtIso || !publishedAtIso.trim()) {
    return false;
  }
  const publishedMs = Date.parse(publishedAtIso);
  if (Number.isNaN(publishedMs)) {
    return false;
  }
  if (publishedMs > nowMs + MAX_FUTURE_SKEW_MS) {
    return false;
  }
  const cutoffMs = nowMs - maxAgeHours * 3600 * 1000;
  return publishedMs >= cutoffMs;
}
