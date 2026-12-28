import type { ChannelHealthResult, NotificationPayload } from '../../domain/entities.js';
import { TelegramDeliveryError } from '../../domain/errors.js';
import type { Notifier } from '../../domain/ports.js';

const MAX_TELEGRAM_TEXT_LENGTH = 4000;
const REQUEST_TIMEOUT_MS = 20_000;
const MAX_INLINE_RETRY_AFTER_MS = 35_000;
const DEFAULT_MIN_SEND_INTERVAL_MS = 1100;
const DEFAULT_RETRY_BASE_DELAY_MS = 1000;
const MAX_TRANSIENT_RETRIES = 3;

const CHANNEL_WIDE_400_PATTERN =
  /chat not found|need administrator rights|not enough rights|have no rights|chat_write_forbidden|channel_private|group chat was deactivated|bot was blocked|bot was kicked|user is deactivated/i;

const HTML_ENTITY_400_PATTERN =
  /can't parse entities|unsupported start tag|wrong http url|entity|button_url_invalid|can't find end of the entity/i;

interface TelegramApiBody {
  readonly ok?: boolean;
  readonly error_code?: number;
  readonly description?: string;
  readonly parameters?: {
    readonly retry_after?: number;
    readonly migrate_to_chat_id?: number;
  };
  readonly result?: Record<string, unknown>;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function sanitizeHttpUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function shortRegionLabel(region: NotificationPayload['region']): string {
  return region === 'KR' ? '국내' : '해외';
}

function shortCategoryLabel(category: NotificationPayload['category']): string {
  switch (category) {
    case '유출/침해':
      return '유출';
    case '랜섬웨어':
      return '랜섬웨어';
    case '취약점/제로데이':
      return '취약점';
    case 'APT/국가배후':
      return 'APT';
    case '악성코드/피싱':
      return '악성코드';
    case '정책/제재':
      return '정책';
  }
}

function verificationSuffix(verification: NotificationPayload['verification']): string | null {
  if (verification === 'official') {
    return '공식';
  }
  if (verification === 'unverified') {
    return '미확인';
  }
  return null;
}

function formatCompactParagraph(summaryLines: readonly string[]): string {
  return summaryLines
    .map((line) => line.replace(/^\s*(?:\d+[.)]|[-•*])\s+/, '').trim())
    .filter(Boolean)
    .join(' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function formatTags(rawTags: readonly string[]): string[] {
  return rawTags
    .map((tag) => `#${tag.replace(/^#+/, '').replace(/[^\p{L}\p{N}_]/gu, '')}`)
    .filter((tag) => tag.length > 1);
}

function isKstQuietHours(
  startHourKst: number,
  endHourKst: number,
  now: Date = new Date(),
): boolean {
  if (startHourKst === endHourKst) {
    return false;
  }
  const kstHour = (now.getUTCHours() + 9) % 24;
  if (startHourKst > endHourKst) {
    return kstHour >= startHourKst || kstHour < endHourKst;
  }
  return kstHour >= startHourKst && kstHour < endHourKst;
}

function buildBracketContent(payload: NotificationPayload): string {
  const labelParts = [
    payload.isUpdate ? '후속' : null,
    shortRegionLabel(payload.region),
    shortCategoryLabel(payload.category),
    verificationSuffix(payload.verification),
  ].filter(Boolean);

  const urgentPrefix = payload.severity >= 8 ? '🚨 ' : '';
  return `${urgentPrefix}${labelParts.join(' · ')}`;
}

function clampSummaryForEnvelope(summary: string, envelopeLength: number): string {
  const maxSummary = Math.max(80, MAX_TELEGRAM_TEXT_LENGTH - envelopeLength);
  if (summary.length <= maxSummary) {
    return summary;
  }
  return `${summary.slice(0, maxSummary - 3).trimEnd()}...`;
}

function clampEscapedSummaryForEnvelope(rawSummary: string, envelopeLength: number): string {
  const maxSummary = Math.max(80, MAX_TELEGRAM_TEXT_LENGTH - envelopeLength);
  const escaped = escapeHtml(rawSummary);
  if (escaped.length <= maxSummary) {
    return escaped;
  }
  let sliceLen = Math.min(rawSummary.length, Math.max(40, maxSummary - 3));
  while (sliceLen > 20) {
    const candidate = `${escapeHtml(rawSummary.slice(0, sliceLen).trimEnd())}...`;
    if (candidate.length <= maxSummary) {
      return candidate;
    }
    sliceLen = Math.floor(sliceLen * 0.85);
  }
  return `${escapeHtml(rawSummary.slice(0, 20))}...`;
}

export function formatTelegramMessage(payload: NotificationPayload): string {
  const bracketContent = buildBracketContent(payload);
  const headerLine = `<b>[${escapeHtml(bracketContent)}] ${escapeHtml(payload.headline)}</b>`;
  const cveLine =
    payload.cves.length > 0
      ? `CVE: <code>${escapeHtml(payload.cves.slice(0, 5).join(', '))}</code>`
      : null;
  const tags = formatTags(payload.tags);
  const tagsLine = tags.length > 0 ? escapeHtml(tags.join(' ')) : null;
  const safeUrl = sanitizeHttpUrl(payload.sourceUrl);
  const footerLine = safeUrl
    ? `${escapeHtml(payload.sourceName)} · <a href="${escapeHtml(safeUrl)}">원문보기</a>`
    : escapeHtml(payload.sourceName);

  const fixedLines = [headerLine, cveLine, tagsLine, footerLine].filter(Boolean) as string[];
  const envelopeLength = fixedLines.join('\n\n').length + 4;
  const summaryParagraph = clampEscapedSummaryForEnvelope(
    formatCompactParagraph(payload.summaryLines),
    envelopeLength,
  );

  const lines: string[] = [headerLine, '', summaryParagraph];
  if (cveLine) {
    lines.push('', cveLine);
  }
  if (tagsLine) {
    lines.push('', tagsLine);
  }
  lines.push('', footerLine);

  return lines.join('\n');
}

export function formatPlainTelegramMessage(payload: NotificationPayload): string {
  const bracketContent = buildBracketContent(payload);
  const headerLine = `[${bracketContent}] ${payload.headline}`;
  const cveLine = payload.cves.length > 0 ? `CVE: ${payload.cves.slice(0, 5).join(', ')}` : null;
  const tags = formatTags(payload.tags);
  const tagsLine = tags.length > 0 ? tags.join(' ') : null;
  const safeUrl = sanitizeHttpUrl(payload.sourceUrl);
  const footerLine = safeUrl ? `${payload.sourceName} · ${safeUrl}` : payload.sourceName;

  const fixedLines = [headerLine, cveLine, tagsLine, footerLine].filter(Boolean) as string[];
  const envelopeLength = fixedLines.join('\n\n').length + 4;
  const summaryParagraph = clampSummaryForEnvelope(
    formatCompactParagraph(payload.summaryLines),
    envelopeLength,
  );

  const lines: string[] = [headerLine, '', summaryParagraph];
  if (cveLine) {
    lines.push('', cveLine);
  }
  if (tagsLine) {
    lines.push('', tagsLine);
  }
  lines.push('', footerLine);

  return lines.join('\n');
}

function sleep(ms: number): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function parseTelegramResponse(res: Response): Promise<TelegramApiBody> {
  const raw = await res.text();
  if (!raw.trim()) {
    return {};
  }
  try {
    return JSON.parse(raw) as TelegramApiBody;
  } catch {
    return { description: raw.slice(0, 240) };
  }
}

function buildDeliveryError(status: number, body: TelegramApiBody): TelegramDeliveryError {
  const description = body.description?.trim() || `HTTP ${status}`;
  const retryAfterSec =
    typeof body.parameters?.retry_after === 'number' && body.parameters.retry_after > 0
      ? body.parameters.retry_after
      : null;

  if (status === 429) {
    return new TelegramDeliveryError({
      message: `Telegram HTTP 429: ${description}`,
      statusCode: 429,
      description,
      retryable: true,
      channelWide: true,
      retryAfterMs: (retryAfterSec ?? 5) * 1000,
    });
  }

  if (status >= 500) {
    return new TelegramDeliveryError({
      message: `Telegram HTTP ${status}: ${description}`,
      statusCode: status,
      description,
      retryable: true,
      channelWide: true,
    });
  }

  if (status === 401 || status === 403) {
    return new TelegramDeliveryError({
      message: `Telegram HTTP ${status}: ${description}`,
      statusCode: status,
      description,
      retryable: false,
      channelWide: true,
    });
  }

  const isChannelWide400 = status === 400 && CHANNEL_WIDE_400_PATTERN.test(description);
  return new TelegramDeliveryError({
    message: `Telegram HTTP ${status}: ${description}`,
    statusCode: status,
    description,
    retryable: false,
    channelWide: isChannelWide400,
  });
}

export class TelegramNotifier implements Notifier {
  private readonly botToken: string;
  private chatId: string;
  private readonly alertChatId: string;
  private readonly quietStartHourKst: number;
  private readonly quietEndHourKst: number;
  private readonly fetchFn: typeof fetch;
  private readonly minSendIntervalMs: number;
  private readonly retryBaseDelayMs: number;
  private lastSendAt = 0;
  private sendChain: Promise<void> = Promise.resolve();

  constructor(options: {
    botToken: string;
    chatId: string;
    adminChatId?: string | null;
    quietStartHourKst?: number;
    quietEndHourKst?: number;
    fetchFn?: typeof fetch;
    minSendIntervalMs?: number;
    retryBaseDelayMs?: number;
  }) {
    this.botToken = options.botToken;
    this.chatId = options.chatId;
    this.alertChatId = options.adminChatId?.trim() || options.chatId;
    this.quietStartHourKst = options.quietStartHourKst ?? 23;
    this.quietEndHourKst = options.quietEndHourKst ?? 7;
    this.fetchFn = options.fetchFn ?? fetch;
    this.minSendIntervalMs = options.minSendIntervalMs ?? DEFAULT_MIN_SEND_INTERVAL_MS;
    this.retryBaseDelayMs = options.retryBaseDelayMs ?? DEFAULT_RETRY_BASE_DELAY_MS;
  }

  async publishIncident(payload: NotificationPayload): Promise<{ messageId: number }> {
    return this.runSerializedSend(async () => {
      const htmlText = formatTelegramMessage(payload);
      const plainText = formatPlainTelegramMessage(payload);
      const disableNotification =
        isKstQuietHours(this.quietStartHourKst, this.quietEndHourKst) && payload.severity < 9;

      const buildBody = (useHtml: boolean): Record<string, unknown> => {
        const body: Record<string, unknown> = {
          chat_id: this.chatId,
          text: useHtml ? htmlText : plainText,
          link_preview_options: { is_disabled: true },
          disable_notification: disableNotification,
        };
        if (useHtml) {
          body.parse_mode = 'HTML';
        }
        if (payload.replyToMessageId !== null && payload.replyToMessageId > 0) {
          body.reply_parameters = {
            message_id: payload.replyToMessageId,
            allow_sending_without_reply: true,
          };
        }
        return body;
      };

      const data = await this.sendMessageWithResilience(buildBody, true);
      const messageId = data.result?.message_id;
      if (typeof messageId !== 'number') {
        throw new TelegramDeliveryError({
          message: 'Telegram API returned invalid response without message_id',
          description: 'Invalid Telegram response payload',
          retryable: true,
          channelWide: false,
        });
      }
      return { messageId };
    });
  }

  async sendOperationalAlert(message: string): Promise<void> {
    const safeText = message.slice(0, MAX_TELEGRAM_TEXT_LENGTH);
    await this.sendMessageWithResilience(
      () => ({
        chat_id: this.alertChatId,
        text: safeText,
        link_preview_options: { is_disabled: true },
        disable_notification: false,
      }),
      false,
    );
  }

  async checkChannelHealth(): Promise<ChannelHealthResult> {
    try {
      const meRes = await this.callTelegramApi('getMe');
      if (!meRes.ok || !meRes.body.ok || typeof meRes.body.result?.id !== 'number') {
        const detail = meRes.body.description ?? `HTTP ${meRes.status}`;
        return {
          ok: false,
          chatId: this.chatId,
          error: `봇 토큰 인증 실패 (${detail})`,
        };
      }
      const botId = meRes.body.result.id;

      const chatRes = await this.callTelegramApi('getChat', { chat_id: this.chatId });
      if (!chatRes.ok || !chatRes.body.ok || !chatRes.body.result) {
        const detail = chatRes.body.description ?? `HTTP ${chatRes.status}`;
        return {
          ok: false,
          chatId: this.chatId,
          error: `대상 채널(${this.chatId}) 조회 실패: ${detail}`,
        };
      }

      const chatType = String(chatRes.body.result.type ?? 'unknown');
      const chatTitle = String(
        chatRes.body.result.title ?? chatRes.body.result.username ?? this.chatId,
      );

      if (chatType === 'channel' || chatType === 'supergroup' || chatType === 'group') {
        const memberRes = await this.callTelegramApi('getChatMember', {
          chat_id: this.chatId,
          user_id: botId,
        });
        if (!memberRes.ok || !memberRes.body.ok || !memberRes.body.result) {
          const detail = memberRes.body.description ?? `HTTP ${memberRes.status}`;
          return {
            ok: false,
            chatId: this.chatId,
            chatType,
            chatTitle,
            error: `채널 내 봇 권한 조회 실패: ${detail}`,
          };
        }

        const status = String(memberRes.body.result.status ?? 'unknown');
        const canPost = memberRes.body.result.can_post_messages;
        const canSend = memberRes.body.result.can_send_messages;

        if (chatType === 'channel') {
          const isAdmin = status === 'administrator' || status === 'creator';
          if (!isAdmin || canPost === false) {
            return {
              ok: false,
              chatId: this.chatId,
              chatType,
              chatTitle,
              botStatus: status,
              error: `봇의 채널 권한이 부족합니다 (현재 상태: ${status}, can_post_messages: ${String(canPost ?? '없음')}). 봇을 채널 관리자로 등록하고 메시지 게시 권한을 켜 주세요.`,
            };
          }
        } else if (
          status === 'left' ||
          status === 'kicked' ||
          (status === 'restricted' && canSend === false)
        ) {
          return {
            ok: false,
            chatId: this.chatId,
            chatType,
            chatTitle,
            botStatus: status,
            error: `봇이 대상 채팅방에 메시지를 보낼 수 없습니다 (현재 상태: ${status}).`,
          };
        }

        return {
          ok: true,
          chatId: this.chatId,
          chatType,
          chatTitle,
          botStatus: status,
        };
      }

      return {
        ok: true,
        chatId: this.chatId,
        chatType,
        chatTitle,
      };
    } catch (err) {
      return {
        ok: false,
        chatId: this.chatId,
        error: `Telegram API 연결 오류: ${this.redactToken(err instanceof Error ? err.message : String(err))}`,
      };
    }
  }

  private runSerializedSend<T>(task: () => Promise<T>): Promise<T> {
    const run = async (): Promise<T> => {
      const waitMs = Math.max(0, this.lastSendAt + this.minSendIntervalMs - Date.now());
      if (waitMs > 0) {
        await sleep(waitMs);
      }
      try {
        return await task();
      } finally {
        this.lastSendAt = Date.now();
      }
    };

    const next = this.sendChain.then(run, run);
    this.sendChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private async sendMessageWithResilience(
    buildBody: (useHtml: boolean) => Record<string, unknown>,
    allowHtmlFallback: boolean,
  ): Promise<TelegramApiBody> {
    let useHtml = allowHtmlFallback;
    let htmlFallbackUsed = false;
    let migrated = false;

    for (let attempt = 0; attempt <= MAX_TRANSIENT_RETRIES; attempt += 1) {
      try {
        const res = await this.callTelegramApi('sendMessage', buildBody(useHtml));
        if (res.ok && res.body.ok) {
          return res.body;
        }

        const migrateId = res.body.parameters?.migrate_to_chat_id;
        if (
          res.status === 400 &&
          typeof migrateId === 'number' &&
          Number.isSafeInteger(migrateId) &&
          !migrated
        ) {
          migrated = true;
          this.chatId = String(migrateId);
          attempt -= 1;
          continue;
        }

        const desc = res.body.description ?? '';
        if (
          res.status === 400 &&
          useHtml &&
          !htmlFallbackUsed &&
          HTML_ENTITY_400_PATTERN.test(desc)
        ) {
          htmlFallbackUsed = true;
          useHtml = false;
          attempt -= 1;
          continue;
        }

        const deliveryError = buildDeliveryError(res.status, res.body);
        if (deliveryError.retryable && attempt < MAX_TRANSIENT_RETRIES) {
          const waitMs =
            deliveryError.retryAfterMs !== null
              ? deliveryError.retryAfterMs
              : this.retryBaseDelayMs * (attempt === 0 ? 1 : attempt === 1 ? 2.5 : 5);
          if (waitMs <= MAX_INLINE_RETRY_AFTER_MS) {
            await sleep(waitMs);
            continue;
          }
        }

        throw deliveryError;
      } catch (err) {
        if (err instanceof TelegramDeliveryError) {
          throw err;
        }
        const message = this.redactToken(this.describeNetworkError(err));
        if (attempt < MAX_TRANSIENT_RETRIES) {
          await sleep(this.retryBaseDelayMs * (attempt === 0 ? 1 : attempt === 1 ? 2.5 : 5));
          continue;
        }
        throw new TelegramDeliveryError({
          message: `Telegram network/timeout error: ${message}`,
          description: message,
          retryable: true,
          channelWide: false,
        });
      }
    }

    throw new TelegramDeliveryError({
      message: 'Telegram sendMessage exhausted retries',
      description: 'Exhausted retries',
      retryable: true,
      channelWide: true,
    });
  }

  private describeNetworkError(err: unknown): string {
    if (!(err instanceof Error)) {
      return String(err);
    }
    const cause = (err as Error & { cause?: unknown }).cause;
    if (cause && typeof cause === 'object') {
      const code = (cause as { code?: unknown }).code;
      const causeMsg = (cause as { message?: unknown }).message;
      const parts = [
        err.message,
        typeof code === 'string' && code ? code : null,
        typeof causeMsg === 'string' && causeMsg && causeMsg !== err.message ? causeMsg : null,
      ].filter(Boolean);
      return parts.join(' - ');
    }
    return err.message;
  }

  private redactToken(text: string): string {
    return this.botToken ? text.replaceAll(this.botToken, '[REDACTED]') : text;
  }

  private async callTelegramApi(
    method: string,
    body?: Record<string, unknown>,
  ): Promise<{ ok: boolean; status: number; body: TelegramApiBody }> {
    const init: RequestInit = body
      ? {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        }
      : {
          method: 'GET',
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        };

    const res = await this.fetchFn(
      `https://api.telegram.org/bot${this.botToken}/${method}`,
      init,
    );
    const parsed = await parseTelegramResponse(res);
    return { ok: res.ok, status: res.status, body: parsed };
  }
}

export class DryRunNotifier implements Notifier {
  private nextMessageId = 1;

  async publishIncident(payload: NotificationPayload): Promise<{ messageId: number }> {
    const messageId = this.nextMessageId;
    this.nextMessageId += 1;
    console.log('\n--- DRY RUN TELEGRAM MESSAGE ---');
    console.log(formatTelegramMessage(payload));
    console.log('--------------------------------\n');
    return { messageId };
  }

  async sendOperationalAlert(message: string): Promise<void> {
    console.log(`[DRY RUN ALERT] ${message}`);
  }

  async checkChannelHealth(): Promise<ChannelHealthResult> {
    return {
      ok: true,
      chatId: 'dry-run',
      chatType: 'dry-run',
      chatTitle: 'dry-run',
    };
  }
}
