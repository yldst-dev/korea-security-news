const KST_OFFSET_MS = 9 * 3600 * 1000;

function toValidIso(ms: number): string | null {
  if (!Number.isFinite(ms)) {
    return null;
  }
  return new Date(ms).toISOString();
}

function buildKstTimestamp(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
): string | null {
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour < 0 || hour > 23) {
    return null;
  }
  const utcMs = Date.UTC(year, month - 1, day, hour, minute, second) - KST_OFFSET_MS;
  return toValidIso(utcMs);
}

export function parseKoreanOrIsoDate(raw: string, nowMs: number = Date.now()): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }

  const amPmMatch =
    /(\d{4})[.\-/](\d{1,2})[.\-/](\d{1,2})\s+(AM|PM|오전|오후)\s+(\d{1,2}):(\d{2})(?::(\d{2}))?/i.exec(
      trimmed,
    );
  if (amPmMatch) {
    const year = Number(amPmMatch[1]);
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
    return buildKstTimestamp(year, month, day, hour, minute, second);
  }

  const dateTimeNoTzMatch =
    /^(\d{4})[.\-/](\d{1,2})[.\-/](\d{1,2})[\sT](\d{1,2}):(\d{2})(?::(\d{2}))?$/.exec(trimmed);
  if (dateTimeNoTzMatch) {
    return buildKstTimestamp(
      Number(dateTimeNoTzMatch[1]),
      Number(dateTimeNoTzMatch[2]),
      Number(dateTimeNoTzMatch[3]),
      Number(dateTimeNoTzMatch[4]),
      Number(dateTimeNoTzMatch[5]),
      Number(dateTimeNoTzMatch[6] ?? '0'),
    );
  }

  const dateOnlyMatch = /^(\d{4})[.\-/](\d{1,2})[.\-/](\d{1,2})$/.exec(trimmed);
  if (dateOnlyMatch) {
    const endOfKstDay =
      Date.UTC(
        Number(dateOnlyMatch[1]),
        Number(dateOnlyMatch[2]) - 1,
        Number(dateOnlyMatch[3]),
        23,
        59,
        59,
      ) - KST_OFFSET_MS;
    return toValidIso(Math.min(endOfKstDay, nowMs));
  }

  const parsedMs = Date.parse(trimmed);
  if (!Number.isNaN(parsedMs)) {
    return toValidIso(parsedMs);
  }

  return null;
}

export function extractDateFromText(text: string, nowMs: number = Date.now()): string | null {
  const amPm =
    /\d{4}[.\-/]\d{1,2}[.\-/]\d{1,2}\s+(?:AM|PM|오전|오후)\s+\d{1,2}:\d{2}(?::\d{2})?/i.exec(text);
  if (amPm?.[0]) {
    return parseKoreanOrIsoDate(amPm[0], nowMs);
  }

  const dateTime = /\d{4}[.\-/]\d{1,2}[.\-/]\d{1,2}\s+\d{1,2}:\d{2}(?::\d{2})?/.exec(text);
  if (dateTime?.[0]) {
    return parseKoreanOrIsoDate(dateTime[0], nowMs);
  }

  const dateOnly = /\b\d{4}[.\-/]\d{2}[.\-/]\d{2}\b/.exec(text);
  if (dateOnly?.[0]) {
    return parseKoreanOrIsoDate(dateOnly[0], nowMs);
  }

  return null;
}

export function isWithinFreshnessWindow(
  publishedAtIso: string,
  maxAgeHours: number,
  nowMs: number = Date.now(),
): boolean {
  const publishedMs = Date.parse(publishedAtIso);
  if (Number.isNaN(publishedMs)) {
    return true;
  }
  const cutoffMs = nowMs - maxAgeHours * 3600 * 1000;
  return publishedMs >= cutoffMs;
}
