import type { AdminAgentUseCase } from '../../application/admin-agent.usecase.js';
import type { Logger } from '../../domain/ports.js';

const POLL_TIMEOUT_SECONDS = 25;
const MAX_MESSAGE_LENGTH = 3900;

interface TelegramUpdate {
  update_id: number;
  message?: {
    message_id: number;
    chat: {
      id: number;
      type: string;
    };
    text?: string;
  };
}

function splitMessage(text: string): string[] {
  if (text.length <= MAX_MESSAGE_LENGTH) {
    return [text];
  }
  const chunks: string[] = [];
  let remaining = text;
  while (remaining.length > MAX_MESSAGE_LENGTH) {
    let cut = remaining.lastIndexOf('\n', MAX_MESSAGE_LENGTH);
    if (cut < MAX_MESSAGE_LENGTH / 2) {
      cut = MAX_MESSAGE_LENGTH;
    }
    chunks.push(remaining.slice(0, cut).trim());
    remaining = remaining.slice(cut).trim();
  }
  if (remaining) {
    chunks.push(remaining);
  }
  return chunks;
}

export class TelegramAdminPoller {
  private readonly botToken: string;
  private readonly adminChatId: string;
  private readonly adminAgent: AdminAgentUseCase;
  private readonly logger: Logger;
  private readonly fetchFn: typeof fetch;
  private abortController: AbortController | null = null;
  private running = false;
  private offset = 0;

  constructor(options: {
    botToken: string;
    adminChatId: string;
    adminAgent: AdminAgentUseCase;
    logger: Logger;
    fetchFn?: typeof fetch;
  }) {
    this.botToken = options.botToken;
    this.adminChatId = options.adminChatId;
    this.adminAgent = options.adminAgent;
    this.logger = options.logger;
    this.fetchFn = options.fetchFn ?? fetch;
  }

  async start(): Promise<void> {
    if (this.running) {
      return;
    }
    this.running = true;
    this.abortController = new AbortController();

    await this.registerAdminCommands();
    this.logger.info('Telegram admin agent poller started', {
      adminChatConfigured: true,
    });

    while (this.running) {
      try {
        const updates = await this.fetchUpdates();
        for (const update of updates) {
          this.offset = Math.max(this.offset, update.update_id + 1);
          await this.processUpdate(update);
        }
      } catch (err) {
        if (!this.running) {
          break;
        }
        this.logger.warn('Telegram getUpdates error', {
          error: err instanceof Error ? err.message : String(err),
        });
        await this.sleepInterruptible(3000);
      }
    }
  }

  stop(): void {
    this.running = false;
    this.abortController?.abort();
  }

  async processUpdate(update: TelegramUpdate): Promise<void> {
    const message = update.message;
    if (!message?.text) {
      return;
    }

    if (String(message.chat.id) !== this.adminChatId) {
      return;
    }

    await this.sendTypingAction();

    const reply = await this.adminAgent.handleMessage(
      `admin:${this.adminChatId}`,
      message.text,
    );

    if (!reply) {
      return;
    }

    for (const chunk of splitMessage(reply)) {
      await this.sendReply(chunk, message.message_id);
    }
  }

  private async fetchUpdates(): Promise<TelegramUpdate[]> {
    const url = new URL(`https://api.telegram.org/bot${this.botToken}/getUpdates`);
    url.searchParams.set('timeout', String(POLL_TIMEOUT_SECONDS));
    url.searchParams.set('allowed_updates', JSON.stringify(['message']));
    if (this.offset > 0) {
      url.searchParams.set('offset', String(this.offset));
    }

    const timeoutSignal = AbortSignal.timeout((POLL_TIMEOUT_SECONDS + 10) * 1000);
    const signal = this.abortController
      ? AbortSignal.any([this.abortController.signal, timeoutSignal])
      : timeoutSignal;

    const res = await this.fetchFn(url.toString(), {
      method: 'GET',
      signal,
    });

    if (!res.ok) {
      throw new Error(`Telegram getUpdates failed with HTTP ${res.status}`);
    }

    const payload = (await res.json()) as { ok?: boolean; result?: TelegramUpdate[] };
    if (!payload.ok || !Array.isArray(payload.result)) {
      return [];
    }
    return payload.result;
  }

  private async registerAdminCommands(): Promise<void> {
    try {
      await this.fetchFn(`https://api.telegram.org/bot${this.botToken}/setMyCommands`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scope: { type: 'chat', chat_id: this.adminChatId },
          commands: [
            { command: 'crawl', description: '보안 뉴스 지금 즉시 크롤링' },
            { command: 'status', description: '게이트웨이·대기열·출처 상태 확인' },
            { command: 'recent', description: '최근 수집된 보안 사건 조회' },
            { command: 'held', description: '보류 중인 다크웹 미확인 제보 확인' },
            { command: 'approve', description: '보류 사건을 공개 채널에 발행' },
            { command: 'sources', description: '등록된 수집 출처 ID 목록' },
            { command: 'memory', description: '개인화 프로필(USER.md) 및 메모리 보기' },
            { command: 'new', description: '에이전트 대화 세션 초기화' },
            { command: 'help', description: '명령어 및 자연어 에이전트 도움말' },
          ],
        }),
        signal: AbortSignal.timeout(8000),
      });
    } catch (err) {
      this.logger.warn('Failed to register Telegram admin commands', {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private async sendTypingAction(): Promise<void> {
    try {
      await this.fetchFn(`https://api.telegram.org/bot${this.botToken}/sendChatAction`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: this.adminChatId,
          action: 'typing',
        }),
        signal: AbortSignal.timeout(5000),
      });
    } catch {
      return;
    }
  }

  private async sendReply(text: string, replyToMessageId: number): Promise<void> {
    const res = await this.fetchFn(`https://api.telegram.org/bot${this.botToken}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: this.adminChatId,
        text,
        link_preview_options: { is_disabled: true },
        reply_parameters: {
          message_id: replyToMessageId,
          allow_sending_without_reply: true,
        },
      }),
      signal: AbortSignal.timeout(10_000),
    });

    if (!res.ok) {
      throw new Error(`Telegram admin reply failed with HTTP ${res.status}`);
    }
  }

  private sleepInterruptible(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const timer = setTimeout(resolve, ms);
      this.abortController?.signal.addEventListener(
        'abort',
        () => {
          clearTimeout(timer);
          resolve();
        },
        { once: true },
      );
    });
  }
}
