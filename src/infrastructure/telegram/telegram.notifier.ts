import type { NotificationPayload } from '../../domain/entities.js';
import type { Notifier } from '../../domain/ports.js';

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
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

export function formatTelegramMessage(payload: NotificationPayload): string {
  const labelParts = [
    payload.isUpdate ? '후속' : null,
    shortRegionLabel(payload.region),
    shortCategoryLabel(payload.category),
    verificationSuffix(payload.verification),
  ].filter(Boolean);

  const urgentPrefix = payload.severity >= 8 ? '🚨 ' : '';
  const bracketContent = `${urgentPrefix}${labelParts.join(' · ')}`;
  const summaryParagraph = formatCompactParagraph(payload.summaryLines);

  const lines: string[] = [
    `<b>[${escapeHtml(bracketContent)}] ${escapeHtml(payload.headline)}</b>`,
    '',
    escapeHtml(summaryParagraph),
  ];

  if (payload.cves.length > 0) {
    lines.push('', `CVE: <code>${escapeHtml(payload.cves.slice(0, 5).join(', '))}</code>`);
  }

  const tags = payload.tags
    .map((tag) => `#${tag.replace(/^#+/, '').replace(/[^\p{L}\p{N}_]/gu, '')}`)
    .filter((tag) => tag.length > 1);

  if (tags.length > 0) {
    lines.push('', escapeHtml(tags.join(' ')));
  }

  lines.push(
    '',
    `${escapeHtml(payload.sourceName)} · <a href="${escapeHtml(payload.sourceUrl)}">원문보기</a>`,
  );

  return lines.join('\n');
}

export class TelegramNotifier implements Notifier {
  private readonly botToken: string;
  private readonly chatId: string;
  private readonly alertChatId: string;
  private readonly quietStartHourKst: number;
  private readonly quietEndHourKst: number;
  private readonly fetchFn: typeof fetch;

  constructor(options: {
    botToken: string;
    chatId: string;
    adminChatId?: string | null;
    quietStartHourKst?: number;
    quietEndHourKst?: number;
    fetchFn?: typeof fetch;
  }) {
    this.botToken = options.botToken;
    this.chatId = options.chatId;
    this.alertChatId = options.adminChatId?.trim() || options.chatId;
    this.quietStartHourKst = options.quietStartHourKst ?? 23;
    this.quietEndHourKst = options.quietEndHourKst ?? 7;
    this.fetchFn = options.fetchFn ?? fetch;
  }

  async publishIncident(payload: NotificationPayload): Promise<{ messageId: number }> {
    const text = formatTelegramMessage(payload);
    const body: Record<string, unknown> = {
      chat_id: this.chatId,
      text,
      parse_mode: 'HTML',
      link_preview_options: { is_disabled: true },
      disable_notification:
        isKstQuietHours(this.quietStartHourKst, this.quietEndHourKst) && payload.severity < 9,
    };

    if (payload.replyToMessageId !== null) {
      body.reply_parameters = {
        message_id: payload.replyToMessageId,
        allow_sending_without_reply: true,
      };
    }

    const res = await this.fetchFn(
      `https://api.telegram.org/bot${this.botToken}/sendMessage`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(10_000),
      },
    );

    if (!res.ok) {
      throw new Error(`Telegram sendMessage failed with HTTP ${res.status}`);
    }

    const data = (await res.json()) as { ok?: boolean; result?: { message_id?: number } };
    if (!data.ok || typeof data.result?.message_id !== 'number') {
      throw new Error('Telegram API returned invalid response');
    }

    return { messageId: data.result.message_id };
  }

  async sendOperationalAlert(message: string): Promise<void> {
    const res = await this.fetchFn(
      `https://api.telegram.org/bot${this.botToken}/sendMessage`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: this.alertChatId,
          text: message,
          link_preview_options: { is_disabled: true },
          disable_notification: false,
        }),
        signal: AbortSignal.timeout(10_000),
      },
    );

    if (!res.ok) {
      throw new Error(`Telegram alert failed with HTTP ${res.status}`);
    }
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
}
